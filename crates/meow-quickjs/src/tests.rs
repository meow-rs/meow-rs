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
