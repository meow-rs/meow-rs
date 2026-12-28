use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
};

// An elevated token can default to the Administrators group as owner. The
// same user's unelevated process still needs to read the new signing identity.
fn process_user_sid() -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidA;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = std::ptr::null_mut();
    // SAFETY: the process pseudo-handle is valid and token points to writable storage.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded and returned a fresh handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    #[repr(C)]
    struct UserInfo {
        user: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut info = std::mem::MaybeUninit::<UserInfo>::uninit();
    let mut size = 0;
    // SAFETY: info is aligned for TOKEN_USER with room for its variable-length SID.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<UserInfo>() as u32,
            &mut size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: the initialized TOKEN_USER points into info, still live here.
    if unsafe { ConvertSidToStringSidA((*info.as_ptr()).user.User.Sid, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the returned SID is a NUL-terminated ASCII string allocated with LocalAlloc.
    let sid = unsafe { std::ffi::CStr::from_ptr(raw.cast()) }
        .to_string_lossy()
        .into_owned();
    unsafe { windows_sys::Win32::Foundation::LocalFree(raw.cast()) };
    Ok(sid)
}

/// Owner-only Windows security attributes shared by controller pipes and private files.
pub struct OwnerSecurity {
    attrs: windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
    /// The `LocalAlloc`'d security descriptor `attrs` points at.
    sd: *mut std::ffi::c_void,
}

// SAFETY: `sd` is an immutable kernel-owned descriptor read only inside
// synchronous Win32 create calls; no interior mutability crosses
// the send boundary.
unsafe impl Send for OwnerSecurity {}
unsafe impl Sync for OwnerSecurity {}

impl OwnerSecurity {
    /// Grant full access to the object owner and block inherited permissions.
    pub fn new() -> io::Result<Self> {
        Self::from_sddl("D:P(A;;GA;;;OW)")
    }

    fn from_sddl(descriptor: &str) -> io::Result<Self> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        let sddl: Vec<u16> = descriptor.encode_utf16().chain([0]).collect();
        let mut sd = std::ptr::null_mut();
        // SAFETY: `sddl` is a valid NUL-terminated UTF-16 string; `sd`
        // receives a LocalAlloc'd descriptor on success.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            attrs: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
            sd,
        })
    }

    /// Create a new file with a protected DACL before the first secret byte is written.
    pub fn create_file(path: &Path) -> io::Result<File> {
        let user = process_user_sid()?;
        let security = Self::from_sddl(&format!("O:{user}D:P(A;;GA;;;{user})"))?;
        let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in file path",
            ));
        }
        name.push(0);
        // SAFETY: name is NUL-terminated. Both buffers outlive the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                0,
                &security.attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a new handle now owned by this File.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Borrow the attributes for a synchronous Win32 call such as CreateNamedPipeW.
    pub fn as_raw(&self) -> *mut std::ffi::c_void {
        &self.attrs as *const _ as *mut std::ffi::c_void
    }
}

impl Drop for OwnerSecurity {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            // SAFETY: `sd` came from ConvertSDDL's LocalAlloc.
            unsafe { windows_sys::Win32::Foundation::LocalFree(self.sd) };
        }
    }
}
