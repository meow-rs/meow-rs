//! One JavaScriptCore VM per invocation, confined to one blocking worker.
//! Metadata uses JSON. Bodies are copied directly as strings or byte views.
use super::host::{Reply, Session};
use anyhow::{ensure, Context as _, Result};
use javascriptcore_sys::*;
use std::cell::RefCell;
use std::ptr::null_mut;
use std::time::Duration;

// WebKit JSContextRefPrivate.h. A null callback unconditionally interrupts
// synchronous JS (including infinite loops). A Tokio timeout alone cannot.
unsafe extern "C" {
    fn JSContextGroupSetExecutionTimeLimit(
        group: JSContextGroupRef,
        seconds: f64,
        callback: Option<unsafe extern "C" fn(JSContextRef, *mut std::ffi::c_void) -> bool>,
        data: *mut std::ffi::c_void,
    );
}

struct Text(JSStringRef);

impl Text {
    fn new(text: &str) -> Self {
        let units: Vec<u16> = text.encode_utf16().collect();
        // SAFETY: JavaScriptCore copies the UTF-16 units during the call.
        Self(unsafe { JSStringCreateWithCharacters(units.as_ptr(), units.len()) })
    }

    fn copy(&self, limit: usize) -> Result<String> {
        // SAFETY: self owns the backing JSString until after the copy.
        unsafe {
            let len = JSStringGetLength(self.0);
            ensure!(len <= limit, "script output too large");
            if len == 0 {
                return Ok(String::new());
            }
            let units = std::slice::from_raw_parts(JSStringGetCharactersPtr(self.0), len);
            Ok(String::from_utf16(units)?)
        }
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: balanced with Create or Copy.
        unsafe { JSStringRelease(self.0) };
    }
}

struct Vm(JSGlobalContextRef);

impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: the VM and its global object are worker-local.
        unsafe { JSGlobalContextRelease(self.0) };
    }
}

impl Vm {
    fn new(timeout: Duration) -> Self {
        // SAFETY: a null class creates an independent VM with a standard global.
        unsafe {
            let ctx = JSGlobalContextCreate(null_mut());
            JSContextGroupSetExecutionTimeLimit(
                JSContextGetGroup(ctx),
                timeout.as_secs_f64(),
                None,
                null_mut(),
            );
            Self(ctx)
        }
    }

    fn remaining() -> Result<Duration> {
        SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .context("missing session")?
                .remaining()
        })
    }

    fn eval(&self, source: &str) -> Result<JSValueRef> {
        let script = Text::new(source);
        // All entries, including the result reader, share the execution budget.
        let remaining = Self::remaining()?;
        // SAFETY: this group belongs to the current thread's live context.
        unsafe {
            JSContextGroupSetExecutionTimeLimit(
                JSContextGetGroup(self.0),
                remaining.as_secs_f64(),
                None,
                null_mut(),
            );
        }
        // SAFETY: this context owns the returned value. Exceptions are
        // deliberately opaque because they can contain data from a request.
        let value =
            unsafe { JSEvaluateScript(self.0, script.0, null_mut(), null_mut(), 1, null_mut()) };
        if value.is_null() {
            Self::remaining()?;
            anyhow::bail!("script exception or execution limit");
        }
        Ok(value)
    }

    fn install(&self, input: &str) -> Result<()> {
        // SAFETY: these properties are installed before any JS has run.
        unsafe {
            let global = JSContextGetGlobalObject(self.0);
            let name = Text::new("__meowHost");
            let function = JSObjectMakeFunctionWithCallback(self.0, name.0, Some(call));
            JSObjectSetProperty(self.0, global, name.0, function, 0, null_mut());
            let data = Text::new(input);
            let name = Text::new("__meowInput");
            let value = JSValueMakeFromJSONString(self.0, data.0);
            ensure!(!value.is_null(), "invalid script input");
            JSObjectSetProperty(self.0, global, name.0, value, 0, null_mut());
        }
        Ok(())
    }

    fn result(&self) -> Result<String> {
        let value = self.eval("__meowResult()")?;
        // SAFETY: only primitive strings can cross this boundary.
        unsafe { read_string(self.0, value, super::MAX_MESSAGE) }
    }
}

unsafe fn read_string(ctx: JSContextRef, value: JSValueRef, limit: usize) -> Result<String> {
    // SAFETY: caller supplies a live value belonging to ctx.
    unsafe {
        ensure!(JSValueIsString(ctx, value), "expected a script string");
        let text = JSValueToStringCopy(ctx, value, null_mut());
        ensure!(!text.is_null(), "invalid script string");
        Text(text).copy(limit)
    }
}

unsafe fn read_body(ctx: JSContextRef, value: JSValueRef) -> Result<Vec<u8>> {
    // SAFETY: value belongs to this context. Take a private snapshot before
    // the host can block or any further JS API call can invalidate the view.
    unsafe {
        if JSValueIsString(ctx, value) {
            let text = read_string(ctx, value, super::MAX_BODY)?;
            ensure!(text.len() <= super::MAX_BODY, "script body too large");
            return Ok(text.into_bytes());
        }
        ensure!(
            JSValueGetTypedArrayType(ctx, value, null_mut()) == JSTypedArrayType::Uint8Array,
            "expected Uint8Array"
        );
        let array = JSValueToObject(ctx, value, null_mut());
        ensure!(!array.is_null(), "invalid byte view");
        let len = JSObjectGetTypedArrayByteLength(ctx, array, null_mut());
        ensure!(len <= super::MAX_BODY, "script body too large");
        let offset = JSObjectGetTypedArrayByteOffset(ctx, array, null_mut());
        let buffer = JSObjectGetTypedArrayBuffer(ctx, array, null_mut());
        ensure!(!buffer.is_null(), "missing backing buffer");
        let capacity = JSObjectGetArrayBufferByteLength(ctx, buffer, null_mut());
        ensure!(
            offset <= capacity && len <= capacity - offset,
            "invalid byte view"
        );
        if len == 0 {
            return Ok(Vec::new());
        }
        let ptr = JSObjectGetArrayBufferBytesPtr(ctx, buffer, null_mut()).cast::<u8>();
        ensure!(!ptr.is_null(), "missing array bytes");
        Ok(std::slice::from_raw_parts(ptr.add(offset), len).to_vec())
    }
}

unsafe fn make_reply(ctx: JSContextRef, reply: Reply) -> Result<JSValueRef> {
    // SAFETY: the context is live. Both strings and buffers are copied into
    // VM storage, so guest mutations never alias the wire replay.
    unsafe {
        let value = match reply {
            Reply::Json(json) => JSValueMakeFromJSONString(ctx, Text::new(&json).0),
            Reply::Text(text) => JSValueMakeString(ctx, Text::new(&text).0),
            Reply::Binary(bytes) => {
                let array = JSObjectMakeTypedArray(
                    ctx,
                    JSTypedArrayType::Uint8Array,
                    bytes.len(),
                    null_mut(),
                );
                ensure!(!array.is_null(), "cannot allocate byte view");
                if !bytes.is_empty() {
                    let ptr = JSObjectGetTypedArrayBytesPtr(ctx, array, null_mut()).cast::<u8>();
                    ensure!(!ptr.is_null(), "missing array bytes");
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
                }
                array.cast_const()
            }
        };
        ensure!(!value.is_null(), "invalid host reply");
        Ok(value)
    }
}

// Native callbacks run synchronously on the evaluating thread. No Rust
// pointers are attached to a JS object or made available to the guest.
thread_local! {
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
}

unsafe extern "C" fn call(
    ctx: JSContextRef,
    _: JSObjectRef,
    _: JSObjectRef,
    count: usize,
    args: *const JSValueRef,
    _: *mut JSValueRef,
) -> JSValueRef {
    let response = std::panic::catch_unwind(|| -> Result<_> {
        ensure!(matches!(count, 1 | 2), "invalid host call");
        // SAFETY: JSC supplies count arguments for the duration of this call.
        let input = unsafe { read_string(ctx, *args, super::MAX_MESSAGE)? };
        let body = if count == 2 {
            // SAFETY: the second argument is live until the callback returns.
            Some(unsafe { read_body(ctx, *args.add(1))? })
        } else {
            None
        };
        let reply = SESSION.with(|session| {
            session
                .try_borrow_mut()?
                .as_mut()
                .context("missing session")?
                .call(&input, body)
        })?;
        // SAFETY: this callback owns the reply and borrows the live context.
        unsafe { make_reply(ctx, reply) }
    });
    match response {
        Ok(Ok(value)) => value,
        // SAFETY: ctx is live for the whole callback.
        _ => unsafe { JSValueMakeNull(ctx) },
    }
}

pub(super) fn validate(source: &str) -> Result<()> {
    let vm = Vm::new(Duration::from_secs(1));
    let text = Text::new(source);
    // SAFETY: syntax checking borrows the context and script only.
    ensure!(
        unsafe { JSCheckScriptSyntax(vm.0, text.0, null_mut(), 1, null_mut()) },
        "invalid JavaScript syntax"
    );
    Ok(())
}

pub(super) fn run(source: &str, input: &str, session: Session) -> Result<super::Output> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SESSION.take();
        }
    }

    let vm = Vm::new(session.remaining()?);
    SESSION.set(Some(session));
    let _reset = Reset;
    vm.install(input)?;
    vm.eval(include_str!("globals.js"))?;
    vm.eval(source)?;
    while SESSION.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .context("missing session")?
            .next_turn()
    })? {
        vm.eval("__meowDispatch()")?;
    }
    let json = vm.result()?;
    SESSION.with(|session| session.take().context("missing session")?.finish(&json))
}
