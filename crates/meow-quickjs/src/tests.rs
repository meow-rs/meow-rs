use super::*;
use std::time::Duration;

fn limits() -> Limits {
    Limits {
        deadline: Instant::now() + Duration::from_secs(3),
        memory_bytes: 8 * 1024 * 1024,
        max_string_units: 1024,
    }
}

fn eval(source: &str) -> Result<String, Error> {
    limits().run("null", "", source, "result", |_| None)
}

#[test]
fn host_event_errors_reach_the_caller_before_result_evaluation() {
    struct Cancelled;
    impl EventHandler for Cancelled {
        type Error = Box<dyn std::error::Error>;
        fn call(&mut self, _: &str, _: Option<Vec<u8>>) -> Option<Reply> {
            None
        }
        fn next_turn(&mut self) -> Result<Option<&'static str>, Self::Error> {
            Err("session cancelled".into())
        }
    }
    let error = limits()
        .run_with_events("null", "", "", "throw Error()", 0, Cancelled)
        .unwrap_err();
    assert_eq!(error.to_string(), "session cancelled");
}

#[test]
fn host_events_follow_nested_promises() {
    struct Turns(u8);
    impl EventHandler for Turns {
        type Error = Error;
        fn call(&mut self, _: &str, _: Option<Vec<u8>>) -> Option<Reply> {
            Some(Reply::Json(self.0.to_string()))
        }

        fn next_turn(&mut self) -> Result<Option<&'static str>, Error> {
            self.0 += 1;
            Ok((self.0 <= 2).then_some("dispatch()"))
        }
    }
    let value = limits().run_with_events(
        "null",
        "let order = ''; const dispatch = () => Promise.resolve().then(async () => { await 0; order += __meowHost('') })",
        "dispatch()",
        "order",
        0,
        Turns(0),
    ).unwrap();
    assert_eq!(value, "012");
}

#[test]
fn active_deadlines_bound_initial_code_callbacks_jobs_and_results() {
    struct Events {
        deadline: Instant,
        dispatch: Option<&'static str>,
    }
    impl EventHandler for Events {
        type Error = Error;

        fn call(&mut self, _: &str, _: Option<Vec<u8>>) -> Option<Reply> {
            None
        }

        fn execution_deadline(&self) -> Option<Instant> {
            Some(self.deadline)
        }

        fn next_turn(&mut self) -> Result<Option<&'static str>, Error> {
            self.deadline = Instant::now() + Duration::from_millis(50);
            Ok(self.dispatch.take())
        }
    }

    let expired = Events {
        deadline: Instant::now(),
        dispatch: None,
    };
    assert_eq!(
        limits().run_with_events("null", "", "throw Error()", "''", 0, expired),
        Err(Error::Deadline)
    );

    for (dispatch, result) in [
        (Some("for (;;) {}"), "''"),
        (
            Some("function spin(){ Promise.resolve().then(spin) } spin()"),
            "''",
        ),
        (None, "for (;;) {}"),
    ] {
        let limits = limits();
        let events = Events {
            deadline: limits.deadline,
            dispatch,
        };
        let outcome = limits.run_with_events("null", "", "", result, 0, events);
        assert_eq!(outcome, Err(Error::Deadline));
        assert!(Instant::now() < limits.deadline);
    }

    let events = Events {
        deadline: limits().deadline,
        dispatch: None,
    };
    let expired = Limits {
        deadline: Instant::now(),
        ..limits()
    };
    assert_eq!(
        expired.run_with_events("null", "", "", "''", 0, events),
        Err(Error::Deadline)
    );
}

#[test]
fn validation_never_runs_source_and_rejects_truncated_input() {
    limits().validate("throw Error('never executed')").unwrap();
    limits().validate("while (true) {}").unwrap();
    for invalid in ["const =", "return 3;", "1;\0throw 1"] {
        assert_eq!(limits().validate(invalid), Err(Error::Syntax));
    }
    assert_eq!(eval("throw Error('private')"), Err(Error::Execution));
    assert_eq!(eval("let result = {}"), Err(Error::Output));
    assert_eq!(eval("let result = 'ok'").unwrap(), "ok");
}

#[test]
fn json_data_and_host_replies_are_never_evaluated_as_source() {
    let mut calls = Vec::new();
    let value = limits()
        .run(
            r#"{"a":"');throw 0;//\u0000🦀"}"#,
            "const call = __meowHost, data = __meowInput;",
            "let result; (async () => { await 0; result = (await call(data.a)).value })()",
            "result",
            |message| {
                calls.push(message.to_owned());
                Some(r#"{"value":"\u0000你好🦀"}"#.to_owned())
            },
        )
        .unwrap();
    assert_eq!(calls, ["');throw 0;//\0🦀"]);
    assert_eq!(value, "\0你好🦀");
    assert_eq!(
        limits().run("null; throw 0", "", "", "''", |_| None),
        Err(Error::Input)
    );
    assert_eq!(
        limits().run("null", "", "__meowHost('')", "''", |_| Some(
            "1; throw 0".into()
        )),
        Err(Error::Execution)
    );
}

#[test]
fn both_directions_enforce_utf16_limits_before_copying() {
    let mut calls = 0;
    let limits = Limits {
        max_string_units: 2,
        ..limits()
    };
    let output = limits
        .run(
            "null",
            "",
            r#"
        if (__meowHost("🦀!") !== null || __meowHost({}) !== null ||
            __meowHost("x","y") !== null) throw Error();
        const value = __meowHost("🦀");
    "#,
            "value",
            |s| {
                calls += 1;
                Some(format!("\"{s}\""))
            },
        )
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(output, "🦀");
    assert_eq!(
        limits.run("null", "", "", "'🦀!'", |_| None),
        Err(Error::Output)
    );
}

#[test]
fn exceptions_and_exhausted_limits_do_not_poison_later_runtimes() {
    for script in [
        "let result = new ArrayBuffer(16 * 1024 * 1024); result = 'unexpected'",
        "function recurse() { return 1 + recurse() } recurse()",
        "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100)",
    ] {
        assert_eq!(eval(script), Err(Error::Execution));
    }
    for memory_bytes in [0, 1024] {
        let tiny = Limits {
            memory_bytes,
            ..limits()
        };
        assert_eq!(tiny.validate("1"), Err(Error::Initialization));
    }
    assert_eq!(eval("const result = 'recovered'").unwrap(), "recovered");
}

#[test]
fn synchronous_loops_and_requeued_jobs_share_the_deadline() {
    for source in [
        "try { for (;;) {} } catch {}",
        "function next() { Promise.resolve().then(next) } next()",
        "Promise.resolve().then(() => { for (;;) {} })",
        "new Promise(() => { for (;;) {} }); __meowHost('late')",
        "Promise.resolve({ then() { for (;;) {} } }).catch(() => __meowHost('late'))",
    ] {
        let limits = Limits {
            deadline: Instant::now() + Duration::from_millis(50),
            ..limits()
        };
        let mut calls = 0;
        let result = limits.run("null", "", source, "''", |_| {
            calls += 1;
            None
        });
        assert_eq!(result, Err(Error::Deadline));
        assert_eq!(calls, 0, "{source}");
    }
    let expired = Limits {
        deadline: Instant::now(),
        ..limits()
    };
    assert_eq!(expired.validate("1"), Err(Error::Deadline));
}

#[test]
fn repeated_promise_rejections_cannot_keep_a_worker_running() {
    for source in [
        "for (;;) new Promise(() => { for (;;) {} });",
        "for (;;) Promise.try(() => { for (;;) {} });",
        "for (;;) Promise.resolve({get then() { for (;;) {} }});",
    ] {
        // Bound the test itself if a future engine update swallows interrupts.
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let limits = Limits {
                deadline: Instant::now() + Duration::from_millis(50),
                ..limits()
            };
            let result = limits.run("null", "", source, "''", |_| None);
            sender.send(result).unwrap();
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(3)),
            Ok(Err(Error::Deadline)),
            "{source}"
        );
        worker.join().unwrap();
    }
}

#[test]
fn expired_host_return_interrupts_instead_of_running_the_failure_callback() {
    use std::cell::Cell;

    // Simulate expiry inside the host so the test observes the JS exception
    // directly, independently of the Rust deadline check after evaluation.
    unsafe extern "C" fn expire(
        data: *mut c_void,
        _: *const c_char,
        _: usize,
        _: *const u8,
        _: usize,
        _: bool,
    ) -> Payload {
        // SAFETY: the bridge borrows the flag for this synchronous call.
        unsafe { &*data.cast::<Cell<bool>>() }.set(true);
        Payload::default()
    }
    unsafe extern "C" fn expired(_: *mut Context, data: *mut c_void) -> c_int {
        // SAFETY: the flag lives until after the VM is dropped.
        c_int::from(unsafe { &*data.cast::<Cell<bool>>() }.get())
    }

    let flag = Cell::new(false);
    let mut bridge = Bridge {
        max_bytes: 0,
        max_string_units: 1024,
        data: ptr::from_ref(&flag).cast_mut().cast(),
        call: expire,
        free_reply,
    };
    let limits = limits();
    let deadline = Deadline(Cell::new(limits.deadline));
    let vm = Vm::new(&limits, &deadline).unwrap();
    // SAFETY: both pointers stay valid for the lifetime of this VM.
    unsafe {
        JS_SetInterruptHandler(vm.runtime, expired, bridge.data);
        assert!(meow_qjs_install(vm.context, &mut bridge, c"null".as_ptr()));
    }
    let result = vm.eval("try { __meowHost('slow') } catch {}", false);
    assert!(flag.get());
    assert_eq!(result, Err(Error::Execution));
}

#[test]
fn blocking_host_work_and_result_evaluation_use_the_same_budget() {
    let limits = Limits {
        deadline: Instant::now() + Duration::from_millis(50),
        ..limits()
    };
    let mut calls = 0;
    let result = limits.run(
        "null",
        "",
        "__meowHost('slow'); __meowHost('late')",
        "'late'",
        |_| {
            calls += 1;
            std::thread::sleep(Duration::from_millis(60));
            None
        },
    );
    assert_eq!(calls, 1);
    assert_eq!(result, Err(Error::Deadline));
    let limits = Limits {
        deadline: Instant::now() + Duration::from_millis(50),
        ..limits
    };
    assert_eq!(
        limits.run("null", "", "", "for (;;) {}", |_| None),
        Err(Error::Deadline)
    );
}

#[test]
fn runtime_globals_and_host_state_are_isolated() {
    let source = r#"
        if (typeof marker !== 'undefined' || typeof Atomics !== 'undefined' ||
            typeof std !== 'undefined' ||
            typeof os !== 'undefined' || typeof process !== 'undefined' ||
            typeof require !== 'undefined') throw Error();
        globalThis.marker = __meowHost('id');
    "#;
    std::thread::scope(|scope| {
        for id in 0..4 {
            scope.spawn(move || {
                for _ in 0..8 {
                    let result = limits().run("null", "", source, "String(marker)", |_| {
                        Some(id.to_string())
                    });
                    assert_eq!(result.unwrap(), id.to_string());
                }
            });
        }
    });
}

#[test]
fn host_failure_becomes_null_and_callbacks_can_nest_independent_vms() {
    let mut calls = 0;
    let result = limits().run(
        "null",
        "",
        r#"
        if (__meowHost("fail") !== null) throw Error();
        const result = __meowHost("nested");
    "#,
        "result",
        |_| {
            calls += 1;
            if calls == 1 {
                panic!("host panic");
            }
            eval(r#"let result = '"nested"'"#).ok()
        },
    );
    assert_eq!(calls, 2);
    assert_eq!(result.unwrap(), "nested");
}

#[test]
fn native_host_values_preserve_offsets_empty_data_nuls_and_byte_limits() {
    let mut received = Vec::new();
    let output = limits()
        .run_with_bytes(
            "null",
            "",
            r#"
        const call = __meowHost;
        const bytes = call("get");
        if (!(bytes instanceof Uint8Array)) throw Error();
        const text = call("view", bytes.subarray(1, 3));
        bytes.fill(9);
        call("text", text);
        if (call("empty", new Uint8Array(0)).length !== 0) throw Error();
        if (call("empty-text", "") !== "") throw Error();
        if (call("surrogate", "\uD800") !== null) throw Error();
        call("raw", new Uint8Array([0xed, 0xa0, 0x80]));
        if (call("large", new Uint8Array(6)) !== null) throw Error();
        if (call("large", "🦀🦀") !== null) throw Error();
        if (call("large-reply") !== null) throw Error();
        "#,
            "text",
            5,
            |name, body| {
                received.push((name.to_string(), body));
                Some(match name {
                    "get" => Reply::Binary(vec![1, 0, 255, 2]),
                    "view" => Reply::Text("\0🦀".into()),
                    "empty-text" => Reply::Text(String::new()),
                    "large-reply" => Reply::Binary(vec![0; 6]),
                    _ => Reply::Binary(Vec::new()),
                })
            },
        )
        .unwrap();
    assert_eq!(output, "\0🦀");
    assert_eq!(
        received,
        vec![
            ("get".into(), None),
            ("view".into(), Some(vec![0, 255])),
            ("text".into(), Some(output.into_bytes())),
            ("empty".into(), Some(Vec::new())),
            ("empty-text".into(), Some(Vec::new())),
            ("raw".into(), Some(vec![0xed, 0xa0, 0x80])),
            ("large-reply".into(), None),
        ]
    );
}
