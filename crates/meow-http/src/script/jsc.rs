//! One JavaScriptCore VM per invocation, confined to one blocking worker.
//! Only JSON data and a narrow host function cross the boundary.
use super::host::Session;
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

    fn eval(&self, source: &str) -> Result<JSValueRef> {
        let script = Text::new(source);
        // SAFETY: this context owns the returned value. Exceptions are
        // deliberately opaque because they can contain data from a request.
        let value =
            unsafe { JSEvaluateScript(self.0, script.0, null_mut(), null_mut(), 1, null_mut()) };
        ensure!(!value.is_null(), "script exception or execution limit");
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
        ensure!(count == 1, "invalid host call");
        // SAFETY: JSC supplies count arguments for the duration of this call.
        let input = unsafe { read_string(ctx, *args, super::MAX_MESSAGE)? };
        let json = SESSION.with(|session| {
            session
                .try_borrow_mut()?
                .as_mut()
                .context("missing session")?
                .call(&input)
        })?;
        let text = Text::new(&json);
        // SAFETY: JSON is parsed as data, never evaluated as code.
        let value = unsafe { JSValueMakeFromJSONString(ctx, text.0) };
        ensure!(!value.is_null(), "invalid host reply");
        Ok(value)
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

pub(super) fn run(source: &str, input: &str, session: Session) -> Result<String> {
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
    vm.result()
}
