//! A synchronous QuickJS-NG embedding with a fresh runtime per call.
//!
//! The caller supplies JSON data, a bootstrap, guest code and an expression
//! that retrieves a string after Promise jobs finish. The only host binding
//! exchanges JSON metadata and optional native strings or Uint8Arrays.
//! Callbacks run on the caller's thread.
#![cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos")
))]

use std::cell::{Cell, RefCell};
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

/// A host reply is parsed as JSON only when explicitly requested.
pub enum Reply {
    Json(String),
    Text(String),
    Binary(Vec<u8>),
}

/// Host events are delivered on the VM's thread, between complete batches
/// of Promise jobs. Only trusted, static dispatch code is evaluated.
pub trait EventHandler {
    type Error: From<Error>;
    fn call(&mut self, message: &str, body: Option<Vec<u8>>) -> Option<Reply>;
    /// An optional tighter limit for active execution. Sampled at startup and
    /// after each next_turn, including the final wait before reading the result.
    /// The absolute runtime deadline always takes precedence if earlier.
    fn execution_deadline(&self) -> Option<Instant> {
        None
    }

    fn next_turn(&mut self) -> Result<Option<&'static str>, Self::Error> {
        Ok(None)
    }
}

impl<F: FnMut(&str, Option<Vec<u8>>) -> Option<Reply>> EventHandler for F {
    type Error = Error;
    fn call(&mut self, message: &str, body: Option<Vec<u8>>) -> Option<Reply> {
        self(message, body)
    }
}

// Stable storage shared by the interrupt handler and all synchronous checks.
struct Deadline(Cell<Instant>);

impl Deadline {
    fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.0.get() {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

impl Limits {
    /// Compile a global script without evaluating it or invoking host code.
    pub fn validate(&self, source: &str) -> Result<(), Error> {
        let deadline = Deadline(Cell::new(self.deadline));
        let vm = Vm::new(self, &deadline)?;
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
        self.run_with_bytes(input, bootstrap, source, result, 0, |message, _| {
            host(message).map(Reply::Json)
        })
    }

    /// Like run, with an optional second host argument. The host receives a
    /// private byte snapshot of a Uint8Array view or the UTF-8 of a string.
    /// A zero byte limit disables the extra argument. An empty body is
    /// distinct from an absent argument.
    pub fn run_with_bytes(
        &self,
        input: &str,
        bootstrap: &str,
        source: &str,
        result: &str,
        max_bytes: usize,
        host: impl FnMut(&str, Option<Vec<u8>>) -> Option<Reply>,
    ) -> Result<String, Error> {
        self.run_with_events(input, bootstrap, source, result, max_bytes, host)
    }

    /// Poll for host events only after draining all pending jobs. The handler
    /// must bound its own waits by the same deadline as the runtime.
    pub fn run_with_events<H: EventHandler>(
        &self,
        input: &str,
        bootstrap: &str,
        source: &str,
        result: &str,
        max_bytes: usize,
        events: H,
    ) -> Result<String, H::Error> {
        let effective_deadline = |handler: &H| {
            handler
                .execution_deadline()
                .map_or(self.deadline, |end| end.min(self.deadline))
        };
        let deadline = Deadline(Cell::new(effective_deadline(&events)));
        deadline.check()?;
        let events = RefCell::new(events);
        let mut host = |message: &str, body| events.borrow_mut().call(message, body);
        let input = CString::new(input).map_err(|_| Error::Input)?;
        let mut state = Host {
            callback: &mut host,
            deadline: &deadline,
            max_bytes,
        };
        let mut bridge = Bridge {
            max_string_units: self.max_string_units,
            max_bytes,
            data: ptr::from_mut(&mut state).cast(),
            call,
            free_reply,
        };
        let vm = Vm::new(self, &deadline)?;
        // SAFETY: state and bridge outlive vm, including its destructor. The
        // context invokes the callback synchronously and cannot escape run.
        let installed =
            unsafe { meow_qjs_install(vm.context, ptr::from_mut(&mut bridge), input.as_ptr()) };
        drop(input);
        deadline.check()?;
        if !installed {
            return Err(Error::Input.into());
        }
        vm.eval(bootstrap, false)?;
        vm.eval(source, false)?;
        loop {
            vm.drain_jobs()?;
            let next = events.borrow_mut().next_turn()?;
            deadline.0.set(effective_deadline(&events.borrow()));
            let Some(dispatch) = next else { break };
            vm.eval(dispatch, false)?;
        }
        vm.result(result).map_err(Into::into)
    }
}

type Callback<'a> = dyn FnMut(&str, Option<Vec<u8>>) -> Option<Reply> + 'a;

struct Host<'a> {
    callback: &'a mut Callback<'a>,
    deadline: &'a Deadline,
    max_bytes: usize,
}

#[repr(C)]
struct Bridge {
    max_string_units: usize,
    max_bytes: usize,
    data: *mut c_void,
    call:
        unsafe extern "C" fn(*mut c_void, *const c_char, usize, *const u8, usize, bool) -> Payload,
    free_reply: unsafe extern "C" fn(Payload),
}

// Match struct payload in bridge.c. JSON includes a trailing NUL for JS_ParseJSON.
// A null pointer signals failure, even an empty successful slice is non-null.
#[repr(C)]
#[derive(Default)]
struct Payload {
    data: *mut u8,
    len: usize,
    kind: u8,
}

unsafe extern "C" fn call(
    data: *mut c_void,
    bytes: *const c_char,
    len: usize,
    body: *const u8,
    body_len: usize,
    is_text: bool,
) -> Payload {
    // SAFETY: the bridge calls the live Host synchronously. Neither the host
    // nor another thread can enter this VM while its arguments are borrowed.
    let state = unsafe { &mut *data.cast::<Host<'_>>() };
    let message = unsafe { std::slice::from_raw_parts(bytes.cast(), len) };
    catch_unwind(AssertUnwindSafe(|| {
        let message = std::str::from_utf8(message).ok()?;
        state.deadline.check().ok()?;
        let body = if body.is_null() {
            None
        } else {
            if body_len > state.max_bytes {
                return None;
            }
            // SAFETY: bridge.c supplies exactly the live view's byte range.
            let bytes = unsafe { std::slice::from_raw_parts(body, body_len) };
            // JS_ToCStringLen emits WTF-8 for unpaired UTF-16 surrogates.
            if is_text {
                std::str::from_utf8(bytes).ok()?;
            }
            Some(bytes.to_vec())
        };
        let reply = (state.callback)(message, body)?;
        state.deadline.check().ok()?;
        let (kind, bytes) = match reply {
            Reply::Json(json) => (0, CString::new(json).ok()?.into_bytes_with_nul()),
            Reply::Text(text) if text.len() <= state.max_bytes => (1, text.into_bytes()),
            Reply::Binary(bytes) if bytes.len() <= state.max_bytes => (2, bytes),
            _ => return None,
        };
        let len = bytes.len();
        let data = Box::into_raw(bytes.into_boxed_slice()).cast();
        Some(Payload { data, len, kind })
    }))
    .unwrap_or_default()
    .unwrap_or_default()
}

unsafe extern "C" fn free_reply(reply: Payload) {
    // SAFETY: C returns the original non-null boxed slice exactly once
    // after QuickJS has parsed or copied it, including on engine errors.
    let bytes = ptr::slice_from_raw_parts_mut(reply.data, reply.len);
    drop(unsafe { Box::from_raw(bytes) });
}

unsafe extern "C" fn interrupt(ctx: *mut Context, data: *mut c_void) -> c_int {
    // SAFETY: Vm borrows this deadline until after JS_FreeRuntime returns.
    let deadline = unsafe { &*data.cast::<Deadline>() };
    if deadline.check().is_ok() {
        return 0;
    }
    // SAFETY: QuickJS invokes the handler synchronously on the live context.
    unsafe { meow_qjs_latch_interrupt(ctx) };
    1
}

struct Vm<'a> {
    deadline: &'a Deadline,
    runtime: *mut Runtime,
    context: *mut Context,
}

impl<'a> Vm<'a> {
    fn new(limits: &Limits, deadline: &'a Deadline) -> Result<Self, Error> {
        deadline.check()?;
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
            JS_SetInterruptHandler(
                runtime,
                interrupt,
                ptr::from_ref(deadline).cast_mut().cast(),
            );
            let context = JS_NewContext(runtime);
            if context.is_null() {
                JS_FreeRuntime(runtime);
                return Err(Error::Initialization);
            }
            Ok(Self {
                deadline,
                runtime,
                context,
            })
        }
    }

    fn eval(&self, source: &str, check_only: bool) -> Result<(), Error> {
        self.deadline.check()?;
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
        self.deadline.check()?;
        if !ok {
            return Err(error);
        }
        Ok(())
    }

    fn drain_jobs(&self) -> Result<(), Error> {
        loop {
            // A self-queuing Promise can run forever without any single job
            // executing enough instructions to trigger the VM interrupt.
            self.deadline.check()?;
            let mut context = ptr::null_mut();
            // SAFETY: QuickJS writes a borrowed context to the out parameter.
            let status = unsafe { JS_ExecutePendingJob(self.runtime, &mut context) };
            self.deadline.check()?;
            match status {
                0 => return Ok(()),
                1 => continue,
                _ => return Err(Error::Execution),
            }
        }
    }

    fn result(&self, expression: &str) -> Result<String, Error> {
        self.deadline.check()?;
        let text = CString::new(expression).map_err(|_| Error::Output)?;
        let mut output = ptr::null();
        let mut len = 0;
        // SAFETY: a successful conversion returns a QuickJS string with len
        // readable bytes. Release it after copying, including on invalid UTF-8.
        unsafe {
            if !meow_qjs_eval(self.context, text.as_ptr(), false, &mut output, &mut len) {
                self.deadline.check()?;
                return Err(Error::Output);
            }
            let bytes = std::slice::from_raw_parts(output.cast(), len);
            let value = std::str::from_utf8(bytes).map(str::to_owned);
            JS_FreeCString(self.context, output);
            self.deadline.check()?;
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
