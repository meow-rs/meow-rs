//! Exercise the mihomo launcher contract against an isolated daemon.
//! Synthetic groups only. No TUN device, OS proxy or external network access.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn request(
    mut stream: impl Read + Write,
    method: &str,
    path: &str,
    auth: &str,
    payload: &str,
) -> (u16, Value) {
    write!(stream, "{method} /{path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).unwrap()
    };
    (status, value)
}

fn local(sock: &Path, method: &str, path: &str, auth: &str, body: &str) -> (u16, Value) {
    let stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    request(stream, method, path, auth, body)
}

fn websocket_status(sock: &Path, target: &str) -> u16 {
    use std::io::{BufRead, BufReader};
    let mut peer = UnixStream::connect(sock).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        peer,
        "GET /{target} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    .unwrap();
    let mut status = String::new();
    BufReader::new(peer).read_line(&mut status).unwrap();
    status.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn exercise(compatibility: bool, cli_socket: bool) {
    // macOS sun_path is short. Keep temporary file names short, too.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let file = dir.path().join("config.yaml");
    let sock = dir.path().join("control socket");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let yaml_socket = if cli_socket {
        dir.path().join("yaml.sock")
    } else {
        sock.clone()
    };
    let config = format!(
        "secret: mock-token\nexternal-controller: {addr}\nexternal-controller-unix: {}\n\
         proxy-groups:\n  - name: Pick\n    type: select\n    proxies: [REJECT, DIRECT]\n\
         rules:\n  - MATCH,REJECT\n",
        yaml_socket.display()
    );
    std::fs::write(&file, &config).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_meow"));
    cmd.current_dir(dir.path())
        .arg("-d")
        .arg(dir.path())
        .arg("-f")
        .arg(&file);
    if compatibility {
        cmd.arg("--mihomo-compat");
    }
    if cli_socket {
        cmd.arg(if compatibility {
            "-ext-ctl-unix"
        } else {
            "--ext-ctl-unix"
        })
        .arg(&sock);
    }
    drop(tcp);
    let mut daemon = Daemon(cmd.stdout(Stdio::null()).spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "core exited before IPC was ready"
        );
        assert!(Instant::now() < deadline, "timed out waiting for IPC");
        std::thread::sleep(Duration::from_millis(25));
    }
    if cli_socket {
        assert!(!yaml_socket.exists(), "the CLI path must take precedence");
    }
    let tcp_get = |path, auth| {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        request(stream, "GET", path, auth, "")
    };
    let token = "Authorization: Bearer mock-token\r\n";
    assert_eq!(tcp_get("version", "").0, 401);
    assert_eq!(tcp_get("version", token).0, 200);
    assert!(tcp_get("group", token).1["proxies"].is_object());
    let get = |path| local(&sock, "GET", path, "", "");
    assert_eq!(
        local(&sock, "GET", "version", "Authorization: Bearer bad\r\n", "").0,
        401
    );
    if !compatibility || !cli_socket {
        assert_eq!(get("version").0, 401);
        assert!(local(&sock, "GET", "group", token, "").1["proxies"].is_object());
        return;
    }
    assert_eq!(get("version").0, 200);
    assert_eq!(websocket_status(&sock, "traffic"), 101);
    assert_eq!(websocket_status(&sock, "traffic?token=wrong"), 401);
    assert_eq!(websocket_status(&sock, "traffic?token=%ZZ"), 401);
    assert_eq!(websocket_status(&sock, "traffic?token=mock-token"), 101);
    assert_eq!(get("api/subscriptions").0, 401);
    #[cfg(feature = "http-capture")]
    {
        assert_eq!(get("capture").0, 401);
        assert_eq!(local(&sock, "GET", "capture", token, "").0, 200);
    }
    assert_eq!(get("traffic/ledger").0, 401);
    assert_eq!(get("rules").0, 200);
    assert_eq!(local(&sock, "POST", "rules", "", "[]").0, 401);
    assert_eq!(get("version?token=wrong").0, 401);
    assert_eq!(
        local(&sock, "GET", "version", "Authorization: Basic bad\r\n", "").0,
        401
    );
    assert_eq!(
        local(
            &sock,
            "GET",
            "version",
            "Origin: https://invalid.example\r\n",
            ""
        )
        .0,
        403
    );
    assert!(get("group").1["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["name"] == "Pick"));
    assert_eq!(
        local(&sock, "PUT", "proxies/Pick", "", r#"{"name":"DIRECT"}"#).0,
        204
    );
    assert_eq!(get("proxies").1["proxies"]["Pick"]["now"], "DIRECT");
    assert_eq!(
        local(&sock, "PATCH", "configs", "", r#"{"mode":"global"}"#).0,
        204
    );
    assert_eq!(get("configs").1["mode"], "global");
    std::fs::write(&file, config.replace("Pick", "AfterReload")).unwrap();
    let body = json!({"path":file}).to_string();
    assert_eq!(local(&sock, "PUT", "configs?force=true", "", &body).0, 204);
    assert!(get("proxies").1["proxies"]["AfterReload"].is_object());
    assert!(get("group").1["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["name"] == "AfterReload"));
    assert_eq!(tcp_get("version", "").0, 401);
    // Relaxed file permissions must not authorize even an otherwise valid peer.
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert_rejected(&sock);
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(get("version").0, 200);
    let moved = dir.path().join("moved.sock");
    std::fs::rename(&sock, &moved).unwrap();
    std::fs::write(&sock, "replacement").unwrap();
    assert_rejected(&moved);
}

fn assert_rejected(sock: &Path) {
    let mut peer = UnixStream::connect(sock).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ =
        peer.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let mut byte = [0];
    match peer.read(&mut byte) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected peer rejection, got {other:?}"),
    }
}

#[test]
fn mihomo_socket_uses_peer_credentials_and_keeps_tcp_authenticated() {
    exercise(true, true);
}

#[test]
fn mihomo_yaml_alone_cannot_opt_in_to_peer_auth() {
    exercise(true, false);
    exercise(false, true);
}

#[test]
fn launcher_validation_is_offline_and_requires_an_explicit_opt_in() {
    use std::os::unix::process::CommandExt;
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let file = dir.path().join("a profile.yaml");
    let socket = dir.path().join("a controller.sock");
    let yaml = "rules:\n  - MATCH,DIRECT\n";
    std::fs::write(&file, yaml).unwrap();
    let regular = Path::new(env!("CARGO_BIN_EXE_meow"));
    let check = |exe: &Path, argv0: &str, flags: &[&str]| {
        Command::new(exe)
            .arg0(argv0)
            .args(["-t", "-d"])
            .arg(dir.path())
            .arg("-f")
            .arg(&file)
            .args(flags)
            .output()
            .unwrap()
            .status
            .success()
    };
    let go = format!("-ext-ctl-unix={}", socket.display());
    assert!(check(regular, "meow", &["--mihomo-compat", &go]));
    assert!(check(regular, "meow", &[&go, "--compatibility"]));
    assert!(!check(regular, "mihomo", &[&go]));
    assert!(!check(
        regular,
        "meow",
        &["--mihomo-compat", "--ext-ctl-unix", "relative.sock"]
    ));
    assert!(check(regular, "meow", &["--ext-ctl-unix", "relative.sock"]));
    let mut staged = dir.path().join("meow");
    std::fs::copy(regular, &staged).unwrap();
    for name in ["mihomo", "verge-mihomo", "verge-mihomo-alpha"] {
        let renamed = dir.path().join(name);
        std::fs::rename(staged, &renamed).unwrap();
        staged = renamed;
        assert_eq!(
            check(&staged, "meow", &[&go]),
            cfg!(feature = "mihomo-bundle")
        );
    }
    assert_eq!(std::fs::read_to_string(file).unwrap(), yaml);
    assert!(!socket.exists());
}

#[test]
fn requested_socket_bind_failure_stops_startup_without_replacing_the_file() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = dir.path().join("occupied");
    std::fs::write(&path, b"keep").unwrap();
    std::fs::write(dir.path().join("config.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_meow"))
            .arg("-d")
            .arg(dir.path())
            .args(["--mihomo-compat", "--ext-ctl-unix"])
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let limit = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < limit,
            "started without the requested socket"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(!status.success());
    let mut stderr = String::new();
    daemon
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(
        stderr.contains("cannot start the requested mihomo Unix controller"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(path).unwrap(), b"keep");
}
