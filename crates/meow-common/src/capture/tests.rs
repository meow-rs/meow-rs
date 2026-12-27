use super::*;

#[test]
fn bounded_filtered_capture_isolated_across_restart_and_clear() {
    let c = Capture::default();
    assert!(!c.active());
    assert!(c.begin("a.test", "GET", "http://a.test/").is_none());
    let first = c
        .start(Options {
            host: "A.test".into(),
            keyword: "/probe".into(),
            limit: 1,
            body_bytes: 3,
            ..Default::default()
        })
        .unwrap();
    assert!(c.start(Options::default()).is_err());
    assert!(c
        .begin("other.test", "GET", "http://other.test/probe")
        .is_none());
    assert!(c.begin("a.test", "GET", "http://a.test/x").is_none());
    let exchange = c.begin("a.test.", "GET", "http://a.test/probe").unwrap();
    assert!(c.begin("a.test", "GET", "http://a.test/probe").is_none());
    exchange.head(
        Stage::Request,
        None,
        None,
        [
            ("Cookie", b"secret".as_slice()),
            ("Authorization", b"secret"),
            ("Proxy-Authorization", b"secret"),
            ("X-Api-Key", b"secret"),
            ("X-Test", b"one"),
            ("X-Test", b"two"),
        ],
    );
    exchange.head(
        Stage::Response,
        None,
        Some(200),
        [("SET-COOKIE", b"secret".as_slice())],
    );
    exchange.data(Stage::Response, &[0xff, 0, 42]);
    exchange.data(Stage::Response, &[1, 2, 3]);
    exchange.finish(Stage::Response);
    let view = c.overview().unwrap();
    assert_eq!(view.stopped, Some("count"));
    let record = c.record(first.id, 0).unwrap();
    assert_eq!(record.request.headers.len(), 6);
    let json = serde_json::to_value(&record).unwrap();
    assert_eq!(json["response"]["body_base64"], "/wAq");
    assert_eq!(json["response"]["bytes"], 6);
    assert_eq!(json["response"]["truncated"], true);
    assert!(!json.to_string().contains("secret"));
    assert!(!serde_json::to_string(&view)
        .unwrap()
        .contains("body_base64"));
    let second = c.start(Options::default()).unwrap();
    assert!(c.record(first.id, 0).is_none());
    assert!(!c.clear(first.id));
    let next = c.begin("b.test", "GET", "http://b.test/").unwrap();
    exchange.data(Stage::Request, b"stale");
    c.stop(second.id).unwrap();
    next.data(Stage::Request, b"too late");
    assert_eq!(c.record(second.id, 0).unwrap().request.bytes, 0);
    assert!(c.clear(second.id));
    assert!(c.overview().is_none());
}

#[test]
fn concurrent_messages_share_a_budget_and_expire_without_new_requests() {
    let c = Capture::default();
    assert!(c
        .start(Options {
            limit: 0,
            ..Default::default()
        })
        .is_err());
    let view = c
        .start(Options {
            max_bytes: 1024,
            ..Default::default()
        })
        .unwrap();
    let a = c.begin("a", "GET", "http://a").unwrap();
    let b = c.begin("b", "POST", "http://b").unwrap();
    a.data(Stage::Response, &[1; 900]);
    b.data(Stage::Request, &[2; 4096]);
    let frozen = c.overview().unwrap();
    assert_eq!(frozen.bytes, 1024);
    assert_eq!(frozen.stopped, Some("bytes"));
    assert!(c.record(view.id, 1).unwrap().request.truncated);
    c.start(Options {
        seconds: 1,
        ..Default::default()
    })
    .unwrap();
    c.0.lock().as_mut().unwrap().start -= Duration::from_secs(2);
    assert_eq!(c.overview().unwrap().stopped, Some("time"));
}

#[test]
fn archive_transactions_survive_reopen_and_evict_oldest_sessions() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("capture");
    let c = Capture::default();
    let mut ids = Vec::new();
    for _ in 0..6 {
        let mut db = Archive::open(&dir).unwrap();
        let id = c.start(Options::default()).unwrap().id;
        ids.push(id);
        c.begin("local", "GET", "http://local/")
            .unwrap()
            .finish(Stage::Response);
        assert!(db.save(&c, id).is_err());
        c.stop(id).unwrap();
        db.save(&c, id).unwrap();
        db.save(&c, id).unwrap();
        c.clear(id);
    }
    let db = Archive::open(&dir).unwrap();
    assert_eq!(db.list().unwrap().len(), 5);
    assert!(db.get(ids[0], Some(0)).unwrap().is_none());
    assert!(db.get(ids[5], None).unwrap().is_some());
    assert!(db
        .get(ids[5], Some(0))
        .unwrap()
        .unwrap()
        .contains("http://local/"));
    assert!(db.delete(ids[5]).unwrap());
    assert!(db.get(ids[5], Some(0)).unwrap().is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(
            dir.join("sessions.db")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
}

#[test]
fn cancellation_releases_the_last_slot_without_faking_completion() {
    let capture = Capture::default();
    let view = capture
        .start(Options {
            limit: 2,
            body_bytes: 0,
            ..Default::default()
        })
        .unwrap();
    let a = capture.begin("t", "GET", "http://t/1").unwrap();
    let b = capture.begin("t", "GET", "http://t/2").unwrap();
    let observer = Arc::clone(&a);
    drop(a);
    b.data(Stage::Response, b"headers only");
    b.finish(Stage::Response);
    b.finish(Stage::Response);
    drop(b);
    assert!(capture.active());
    drop(observer);
    let overview = capture.overview().unwrap();
    assert_eq!(overview.stopped, Some("count"));
    assert!(!overview.entries[0].complete);
    assert!(overview.entries[1].complete);
    let message = capture.record(view.id, 1).unwrap().response.unwrap();
    assert!(message.body.is_empty());
    assert_eq!(message.bytes, 12);
    assert!(message.truncated);
}

#[cfg(unix)]
#[test]
fn archive_rejects_public_and_linked_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("capture");
    assert!(!Archive::exists(&dir).unwrap());
    assert!(!dir.exists());
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Archive::open(&dir).is_err());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let target = root.path().join("target");
    std::fs::write(&target, b"original").unwrap();
    symlink(&target, dir.join("sessions.db")).unwrap();
    assert!(Archive::open(&dir).is_err());
    assert_eq!(std::fs::read(target).unwrap(), b"original");
}
