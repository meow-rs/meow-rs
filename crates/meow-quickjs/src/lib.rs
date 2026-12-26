//! A synchronous QuickJS-NG embedding with a fresh runtime per call.
//!
//! The caller supplies JSON data, a bootstrap, guest code and an expression
//! that retrieves a string after Promise jobs finish. The only host binding
//! accepts a string and returns JSON. All callbacks run on the caller's thread.
#![cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos")
))]

use std::ffi::{c_char, c_int, c_void, CString};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::time::Instant;

#[cfg(test)]
mod tests;

/// Per-runtime limits. The deadline includes any time spent in host calls.
/// A host doing blocking work must enforce that deadline itself.
pub struct Limits {
    pub deadline: Instant,
    pub memory_bytes: usize,
    /// Maximum UTF-16 code units in a guest message or result.
    pub max_string_units: usize,
}

/// Opaque failures keep request data and guest exceptions out of logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Initialization,
    Deadline,
    Syntax,
    Input,
    Execution,
    Output,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Initialization => "cannot initialize QuickJS",
            Self::Deadline => "script deadline exceeded",
            Self::Syntax => "invalid JavaScript syntax",
            Self::Input => "invalid script input",
            Self::Execution => "script exception or resource limit",
            Self::Output => "expected a bounded script string",
        })
    }
}

impl std::error::Error for Error {}

impl Limits {
    fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }

    /// Compile a global script without evaluating it or invoking host code.
    pub fn validate(&self, source: &str) -> Result<(), Error> {
        let vm = Vm::new(self)?;
        vm.eval(source, true)
    }

    /// Install __meowInput and __meowHost, evaluate bootstrap and source as
    /// separate scripts, drain pending jobs, then evaluate the result expression.
    /// Returning None gives the guest a JavaScript null. Invalid JSON throws
    /// a JavaScript exception. An unwinding host panic also returns null, so
    /// the callback must remain usable after a panic.
    pub fn run(
        &self,
        input: &str,
        bootstrap: &str,
        source: &str,
        result: &str,
        mut host: impl FnMut(&str) -> Option<String>,
    ) -> Result<String, Error> {
        self.check()?;
        let input = CString::new(input).map_err(|_| Error::Input)?;
        let mut state = Host {
            callback: &mut host,
            limits: self,
        };
        let mut bridge = Bridge {
            max_string_units: self.max_string_units,
            data: ptr::from_mut(&mut state).cast(),
            call,
            free_reply,
        };
        let vm = Vm::new(self)?;
        // SAFETY: state and bridge outlive vm, including its destructor. The
        // context invokes the callback synchronously and cannot escape run.
        let installed =
            unsafe { meow_qjs_install(vm.context, ptr::from_mut(&mut bridge), input.as_ptr()) };
        drop(input);
        self.check()?;
        if !installed {
            return Err(Error::Input);
        }
        vm.eval(bootstrap, false)?;
        vm.eval(source, false)?;
        vm.drain_jobs()?;
        vm.result(result)
    }
}

struct Host<'a> {
    callback: &'a mut dyn FnMut(&str) -> Option<String>,
    limits: &'a Limits,
}

#[repr(C)]
struct Bridge {
    max_string_units: usize,
    data: *mut c_void,
    call: unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> *mut c_char,
    free_reply: unsafe extern "C" fn(*mut c_char),
}

unsafe extern "C" fn call(data: *mut c_void, bytes: *const c_char, len: usize) -> *mut c_char {
    // SAFETY: bridge.c passes the live Host from run and exactly len readable
    // bytes. A host has no handle to this VM, so it cannot re-enter it.
    let state = unsafe { &mut *data.cast::<Host<'_>>() };
    let message = unsafe { std::slice::from_raw_parts(bytes.cast(), len) };
    catch_unwind(AssertUnwindSafe(|| {
        // A Promise executor can turn an interrupt into a rejection and
        // run more guest statements before the next interpreter poll.
        let message = std::str::from_utf8(message).ok()?;
        state.limits.check().ok()?;
        let reply = (state.callback)(message)?;
        state.limits.check().ok()?;
        CString::new(reply).ok()
    }))
    .unwrap_or_default()
    .map_or(ptr::null_mut(), CString::into_raw)
}

unsafe extern "C" fn free_reply(reply: *mut c_char) {
    // SAFETY: bridge.c returns each non-null pointer from call exactly
    // once, unmodified, after JS_ParseJSON finishes borrowing it.
    drop(unsafe { CString::from_raw(reply) });
}

unsafe extern "C" fn interrupt(ctx: *mut Context, data: *mut c_void) -> c_int {
    // SAFETY: Vm borrows this deadline until after JS_FreeRuntime returns.
    let deadline = unsafe { &*data.cast::<Instant>() };
    if Instant::now() < *deadline {
        return 0;
    }
    // SAFETY: QuickJS invokes the handler synchronously on the live context.
    unsafe { meow_qjs_latch_interrupt(ctx) };
    1
}

struct Vm<'a> {
    limits: &'a Limits,
    runtime: *mut Runtime,
    context: *mut Context,
}

impl<'a> Vm<'a> {
    fn new(limits: &'a Limits) -> Result<Self, Error> {
        limits.check()?;
        // QuickJS interprets a zero limit as unlimited.
        if limits.memory_bytes == 0 {
            return Err(Error::Initialization);
        }
        // SAFETY: the runtime has a single owner on this thread. Set resource
        // limits before allocating the context and free partial state on error.
        unsafe {
            let runtime = JS_NewRuntime();
            if runtime.is_null() {
                return Err(Error::Initialization);
            }
            JS_SetMemoryLimit(runtime, limits.memory_bytes);
            JS_SetMaxStackSize(runtime, 512 * 1024);
            JS_SetCanBlock(runtime, false);
            let deadline = ptr::from_ref(&limits.deadline).cast_mut().cast();
            JS_SetInterruptHandler(runtime, interrupt, deadline);
            let context = JS_NewContext(runtime);
            if context.is_null() {
                JS_FreeRuntime(runtime);
                return Err(Error::Initialization);
            }
            Ok(Self {
                limits,
                runtime,
                context,
            })
        }
    }

    fn eval(&self, source: &str, check_only: bool) -> Result<(), Error> {
        self.limits.check()?;
        let error = if check_only {
            Error::Syntax
        } else {
            Error::Execution
        };
        let text = CString::new(source).map_err(|_| error)?;
        // SAFETY: the source lives through evaluation. Null output skips
        // conversion, including for the compile-only bytecode object.
        let ok = unsafe {
            meow_qjs_eval(
                self.context,
                text.as_ptr(),
                check_only,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        self.limits.check()?;
        if !ok {
            return Err(error);
        }
        Ok(())
    }

    fn drain_jobs(&self) -> Result<(), Error> {
        loop {
            // A self-queuing Promise can run forever without any single job
            // executing enough instructions to trigger the VM interrupt.
            self.limits.check()?;
            let mut context = ptr::null_mut();
            // SAFETY: QuickJS writes a borrowed context to the out parameter.
            let status = unsafe { JS_ExecutePendingJob(self.runtime, &mut context) };
            self.limits.check()?;
            match status {
                0 => return Ok(()),
                1 => continue,
                _ => return Err(Error::Execution),
            }
        }
    }

    fn result(&self, expression: &str) -> Result<String, Error> {
        self.limits.check()?;
        let text = CString::new(expression).map_err(|_| Error::Output)?;
        let mut output = ptr::null();
        let mut len = 0;
        // SAFETY: a successful conversion returns a QuickJS string with len
        // readable bytes. Release it after copying, including on invalid UTF-8.
        unsafe {
            if !meow_qjs_eval(self.context, text.as_ptr(), false, &mut output, &mut len) {
                self.limits.check()?;
                return Err(Error::Output);
            }
            let bytes = std::slice::from_raw_parts(output.cast(), len);
            let value = std::str::from_utf8(bytes).map(str::to_owned);
            JS_FreeCString(self.context, output);
            self.limits.check()?;
            value.map_err(|_| Error::Output)
        }
    }
}

impl Drop for Vm<'_> {
    fn drop(&mut self) {
        // SAFETY: creation succeeded, and no C values escape the context.
        unsafe {
            JS_FreeContext(self.context);
            JS_FreeRuntime(self.runtime);
        }
    }
}

enum Runtime {}
enum Context {}

unsafe extern "C" {
    fn JS_NewRuntime() -> *mut Runtime;
    fn JS_FreeRuntime(rt: *mut Runtime);
    fn JS_SetMemoryLimit(rt: *mut Runtime, limit: usize);
    fn JS_SetMaxStackSize(rt: *mut Runtime, limit: usize);
    fn JS_SetCanBlock(rt: *mut Runtime, can_block: bool);
    fn JS_SetInterruptHandler(
        rt: *mut Runtime,
        handler: unsafe extern "C" fn(*mut Context, *mut c_void) -> c_int,
        opaque: *mut c_void,
    );
    fn JS_NewContext(rt: *mut Runtime) -> *mut Context;
    fn JS_FreeContext(ctx: *mut Context);
    fn JS_FreeCString(ctx: *mut Context, text: *const c_char);
    fn JS_ExecutePendingJob(rt: *mut Runtime, context: *mut *mut Context) -> c_int;
    fn meow_qjs_latch_interrupt(ctx: *mut Context);
    fn meow_qjs_install(ctx: *mut Context, bridge: *mut Bridge, json: *const c_char) -> bool;
    fn meow_qjs_eval(
        ctx: *mut Context,
        source: *const c_char,
        check_only: bool,
        output: *mut *const c_char,
        len: *mut usize,
    ) -> bool;
}
