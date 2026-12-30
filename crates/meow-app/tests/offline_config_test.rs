//! Config validation invoked by LuCI must not fetch remote subscriptions.

const OFFLINE_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(feature = "dns-encrypted")]
#[tokio::test]
async fn mihomo_dns_proxy_tags_are_opt_in_and_skip_bootstrap_pools() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let verify = |enabled: bool| {
        let mut cmd = offline_command();
        cmd.arg("-d").arg(dir.path()).arg("-f").arg(&path);
        if enabled {
            cmd.arg("--mihomo-dns-proxy-tags");
        }
        async move {
            tokio::time::timeout(OFFLINE_CMD_TIMEOUT, cmd.output())
                .await
                .unwrap()
                .unwrap()
        }
    };
    // A dotted name is also a valid SNI alongside an explicit proxy.
    let base = "proxy-groups:\n  - { name: edge.test, type: select, proxies: [DIRECT] }\ndns:\n  enable: true\n";
    let url = "https://192.0.2.1/dns-query?proxy=DIRECT#edge.test";
    for pool in [
        "nameserver",
        "fallback",
        "direct-nameserver",
        "nameserver-policy",
    ] {
        let entry = if pool == "nameserver-policy" {
            format!("{{'example.test': '{url}'}}")
        } else {
            format!("['{url}']")
        };
        let main = if pool == "nameserver" {
            ""
        } else {
            "  nameserver: [192.0.2.53]\n"
        };
        let yaml = format!("{base}{main}  {pool}: {entry}\n");
        std::fs::write(&path, &yaml).unwrap();
        let normal = verify(false).await;
        assert!(normal.status.success(), "{pool}: {normal:?}");
        let tagged = verify(true).await;
        assert!(!tagged.status.success(), "{pool}");
        assert!(
            String::from_utf8_lossy(&tagged.stderr).contains("duplicate DNS proxy tag"),
            "{tagged:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), yaml);
    }
    std::fs::write(&path, format!(
        "{base}  nameserver: ['https://192.0.2.2/dns-query#edge.test']\n  proxy-server-nameserver: ['{url}']\n"
    )).unwrap();
    let valid = verify(true).await;
    assert!(valid.status.success(), "{valid:?}");
}

#[tokio::test]
async fn config_test_does_not_contact_remote_providers() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "proxy-providers:\n  remote:\n    type: http\n    url: http://{}/subscription\n    path: ./remote.yaml\n    interval: 3600\nproxy-groups:\n  - name: PROXY\n    type: select\n    use: [remote]\nrule-providers:\n  remote-rules:\n    type: http\n    behavior: domain\n    url: http://{}/rules\n    path: ./rules.yaml\n    interval: 0\nrules: ['RULE-SET,remote-rules,PROXY', 'MATCH,PROXY']\n",
            server.local_addr().unwrap(),
            server.local_addr().unwrap()
        ),
    )
    .unwrap();
    let mut command = offline_command();
    command
        .arg("-d")
        .arg(directory.path())
        .arg("-f")
        .arg(&config);
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must not wait for a subscription response")
        .unwrap();
    assert!(
        output.status.success(),
        "config test failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        server.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "config validation must not contact the provider"
    );
}

/// A remote-derived rule-provider cache is remote content at rest: under
/// `strict` a corrupt cache degrades — `-t` warns and goes green, matching
/// what the next boot does (register empty + refetch) — while a valid cache
/// still validates. The asymmetry is pinned by the `file:` legs in
/// [`config_test_file_provider_payload_parity`], which stay fatal.
#[tokio::test]
async fn config_test_validates_cached_rules_without_refreshing() {
    for (payload, corrupt) in [("payload: [example.test]\n", false), ("payload: [", true)] {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("rules.yaml"), payload).unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(&config, format!(
            "strict: true\nrule-providers:\n  cached:\n    type: http\n    behavior: domain\n    format: yaml\n    url: http://{}/rules\n    path: ./rules.yaml\n    interval: 0\nrules: ['RULE-SET,cached,DIRECT']\n",
            server.local_addr().unwrap()
        )).unwrap();
        let output = run_offline(directory.path(), &config).await;
        assert!(output.status.success(), "{output:?}");
        if corrupt {
            let logs = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                logs.contains("payload unavailable") && logs.contains("no longer parses"),
                "the corrupt cache must surface a warning: {logs}"
            );
        }
        assert_eq!(
            server.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

/// `-t` must give the same verdict as boot for `file:` proxy-provider
/// payloads: a strict content defect fails, a valid payload passes, and a
/// missing file stays a warning (acquisition failures are never strict
/// errors). The `http:` sibling proves no network I/O happens at all.
#[tokio::test]
async fn config_test_file_provider_payload_parity() {
    for (payload, valid) in [
        // Malformed local payload → strict fatal, exactly like boot.
        (Some("proxies:\n  - {name: bad, type: nosuchtype}\n"), false),
        // Valid payload → green.
        (Some("proxies:\n  - {name: ok, type: direct}\n"), true),
        // Missing file → warn + green (acquisition stays lenient).
        (None, true),
    ] {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let directory = tempfile::tempdir().unwrap();
        if let Some(payload) = payload {
            std::fs::write(directory.path().join("nodes.yaml"), payload).unwrap();
        }
        let config = directory.path().join("config.yaml");
        std::fs::write(&config, format!(
            "strict: true\nproxy-providers:\n  local:\n    type: file\n    path: ./nodes.yaml\n  remote:\n    type: http\n    url: http://{}/proxies.yaml\n    path: ./remote.yaml\n    interval: 3600\nproxy-groups:\n  - name: G\n    type: select\n    use: [local, remote]\nrules: ['MATCH,G']\n",
            server.local_addr().unwrap()
        )).unwrap();
        let output = run_offline(directory.path(), &config).await;
        assert_eq!(
            output.status.success(),
            valid,
            "payload {payload:?}: {output:?}"
        );
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        match payload {
            None => assert!(
                logs.contains("initial provider load failed"),
                "the missing file must surface the acquisition warning: {logs}"
            ),
            Some("proxies:\n  - {name: bad, type: nosuchtype}\n") => assert!(
                logs.contains("nosuchtype"),
                "the strict failure must name the defect: {logs}"
            ),
            _ => {}
        }
        assert_eq!(
            server.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "offline validation must not contact the remote provider"
        );
    }
}

#[tokio::test]
async fn config_test_does_not_download_missing_geodata() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(&config, format!(
        "geodata:\n  mmdb-path: '{}'\n  url:\n    mmdb: http://{}/country.mmdb\nrules: ['GEOIP,US,DIRECT']\n",
        directory.path().join("missing.mmdb").display(), server.local_addr().unwrap()
    )).unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(
        output.status.success(),
        "first-start configs must validate before geodata is downloaded: {output:?}"
    );
    assert_eq!(
        server.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

/// The flat `geo-*` aliases (mihomo compat, issue #974) change nothing
/// about that contract: `geo-auto-update` enables the *daemon's* periodic
/// schedule, which `-t` never starts — validation must neither fetch nor
/// fail on the alias spellings, and the unsupported selectors warn
/// without erroring even under `strict: true`.
#[tokio::test]
async fn config_test_flat_geo_aliases_stay_offline() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(&config, format!(
        "strict: true\ngeo-auto-update: true\ngeo-update-interval: 6\ngeodata-loader: memconservative\ngeosite-matcher: succinct\ngeox-url:\n  mmdb: http://{}/country.mmdb\nrules: ['MATCH,DIRECT']\n",
        server.local_addr().unwrap()
    )).unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(
        output.status.success(),
        "flat geo aliases must validate warn-only under strict: {output:?}"
    );
    assert_eq!(
        server.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "the aliases must not introduce a fetch of their own"
    );
}

/// `find-process-mode` end-to-end through `-t` (issue #974): every
/// spelling parses unquoted and case-insensitively, an unknown spelling
/// fails validation outright, and `off` plus PROCESS/UID rules validates
/// under both strictness settings — `off` suppresses the runtime lookup,
/// not the rules.
#[tokio::test]
async fn config_test_find_process_mode_spellings() {
    for (mode, ok) in [
        ("always", true),
        ("strict", true),
        ("off", true),
        ("ALWAYS", true),
        ("Strict", true),
        ("sometimes", false),
        ("offx", false),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(
            &config,
            format!("find-process-mode: {mode}\nrules: ['MATCH,DIRECT']\n"),
        )
        .unwrap();
        let output = run_offline(directory.path(), &config).await;
        assert_eq!(
            output.status.success(),
            ok,
            "find-process-mode {mode:?}: {output:?}"
        );
    }

    // `off` is not a rule filter: PROCESS-NAME, PROCESS-PATH and UID
    // rules still parse and validate under either `strict:` setting.
    for strict in ["false", "true"] {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(&config, format!(
            "strict: {strict}\nfind-process-mode: off\nrules:\n  - PROCESS-NAME,curl,REJECT\n  - UID,1000,DIRECT\n  - MATCH,DIRECT\n"
        )).unwrap();
        let output = run_offline(directory.path(), &config).await;
        assert!(
            output.status.success(),
            "off + process rules must validate under strict: {strict}: {output:?}"
        );
    }
}

/// A `meow -t` command hardened the way this suite requires: kills the
/// child on drop, strips inherited proxy env vars, and is meant to run
/// under a timeout — offline validation must never hang on network I/O.
fn offline_command() -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_meow"));
    command.arg("-t").kill_on_drop(true);
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(variable);
    }
    command
}

async fn run_offline(
    directory: &std::path::Path,
    config: &std::path::Path,
) -> std::process::Output {
    let mut command = offline_command();
    command.args(["-d"]).arg(directory).arg("-f").arg(config);
    tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must finish without network access")
        .unwrap()
}

#[tokio::test]
async fn config_test_never_starts_external_plugins() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("plugin.yaml");
    // This executable deliberately does not exist. Adapter construction must
    // validate the proxy without even attempting to spawn it during -t.
    std::fs::write(&config, format!(
        "strict: true\nproxies:\n  - name: plugin\n    type: ss\n    server: 127.0.0.1\n    port: 1234\n    cipher: aes-128-gcm\n    password: test\n    plugin: '{}'\nrules: ['MATCH,plugin']\n",
        directory.path().join("never-execute").display()
    )).unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(output.status.success(), "{output:?}");
    let mut command = offline_command();
    command.arg("--no-external-plugins").arg("-f").arg(&config);
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must finish without network access")
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("external plugins are disabled")
            || String::from_utf8_lossy(&output.stderr).contains("external plugins are disabled")
    );
}

#[tokio::test]
async fn config_test_defers_dns_sourced_ech() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("ech.yaml");
    std::fs::write(&config,
        "proxies:\n  - name: tls\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n    password: test\n    ech-opts: {enable: true, query-server-name: offline-validation.invalid}\nrules: ['MATCH,tls']\n"
    ).unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(output.status.success(), "{output:?}");
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !logs.contains("ech-dns:"),
        "ECH lookup must not run: {logs}"
    );
}

/// Regression for issue #711: `-t` used to validate `-f` even when
/// `--config-string` was given. Both directions are discriminating:
/// a broken string must fail `-t` even with a valid file present, and a
/// valid string must pass `-t` even when the file does not exist.
#[tokio::test]
async fn config_test_uses_config_string_over_file() {
    use base64::Engine;
    let b64 = |yaml: &str| base64::engine::general_purpose::STANDARD.encode(yaml);

    // (a) broken --config-string + valid -f file → must FAIL (previously
    // the file's validity leaked into the result).
    let directory = tempfile::tempdir().unwrap();
    let good_file = directory.path().join("good.yaml");
    std::fs::write(&good_file, "mixed-port: 0\nrules: ['MATCH,DIRECT']\n").unwrap();
    let mut command = offline_command();
    command
        .arg("-f")
        .arg(&good_file)
        .arg("--config-string")
        .arg(b64("rules: [this is not a valid rule: [}}"));
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must finish without network access")
        .unwrap();
    assert!(
        !output.status.success(),
        "broken --config-string must fail -t even with a valid -f file: {output:?}"
    );
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        logs.contains("--config-string"),
        "error must blame the string source: {logs}"
    );

    // (b) valid --config-string + nonexistent -f → must PASS.
    let missing = directory.path().join("does-not-exist.yaml");
    let mut command = offline_command();
    command
        .arg("-f")
        .arg(&missing)
        .arg("--config-string")
        .arg(b64("mixed-port: 0\nrules: ['MATCH,DIRECT']\n"));
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must finish without network access")
        .unwrap();
    assert!(
        output.status.success(),
        "valid --config-string must pass -t despite missing -f file: {output:?}"
    );

    // (c) BOM parity: a front-end that base64-encodes a BOM'd file must
    // get the same result as -f on that file (load_raw_config strips it).
    let mut command = offline_command();
    command
        .arg("--config-string")
        .arg(b64("\u{feff}mixed-port: 0\nrules: ['MATCH,DIRECT']\n"));
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must finish without network access")
        .unwrap();
    assert!(
        output.status.success(),
        "BOM'd --config-string must parse like a BOM'd file: {output:?}"
    );
}

/// Regression for issue #716: `-t` used to run real DNS bootstrap for
/// hostname-bearing upstreams (`udp://name`, DoH/DoT, `nameserver-policy`,
/// `proxy-server-nameserver`) — network I/O during "offline" validation,
/// and on an isolated host a structurally valid config failed with
/// `CannotResolve`. Point `default-nameserver` at a bound UDP socket that
/// never answers: pre-fix the bootstrap query hits it (and `-t` fails);
/// post-fix the socket must receive nothing and `-t` must pass.
#[tokio::test]
async fn config_test_does_not_run_dns_bootstrap() {
    let sentinel = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sentinel.set_nonblocking(true).unwrap();
    let sentinel_addr = sentinel.local_addr().unwrap();

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("dns-bootstrap.yaml");
    std::fs::write(
        &config,
        format!(
            "dns:\n  enable: true\n  default-nameserver: ['{sentinel_addr}']\n  nameserver: ['udp://bootstrap-must-not-run.invalid:53']\n  proxy-server-nameserver: ['udp://psn-must-not-run.invalid:53']\n  nameserver-policy: {{'+.internal.example': 'udp://policy-must-not-run.invalid:53'}}\nrules: ['MATCH,DIRECT']\n"
        ),
    )
    .unwrap();

    let output = run_offline(directory.path(), &config).await;
    assert!(
        output.status.success(),
        "offline -t must pass for hostname-bearing dns upstreams: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Any pre-fix bootstrap datagram is already queued (loopback delivery
    // is synchronous) — a nonblocking recv decides immediately.
    let err = sentinel
        .recv_from(&mut [0u8; 2048])
        .expect_err("offline validation sent a real DNS bootstrap query");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}");

    // Verdict parity: a hostname policy entry with NO IP-literal
    // bootstrap source (default-nameserver absent, nameserver hostname-
    // only) is statically unservable — runtime warn-skips it into a "no
    // valid nameservers" error, and `-t` must reproduce that verdict
    // rather than green-light a config that cannot start.
    let bad = directory.path().join("dns-no-bootstrap-src.yaml");
    std::fs::write(
        &bad,
        "dns:\n  enable: true\n  nameserver: ['udp://bootstrap-must-not-run.invalid:53']\n  nameserver-policy: {'+.internal.example': 'udp://policy-must-not-run.invalid:53'}\nrules: ['MATCH,DIRECT']\n",
    )
    .unwrap();
    let output = run_offline(directory.path(), &bad).await;
    assert!(
        !output.status.success(),
        "-t must reject a nameserver-policy that has no bootstrap source: {output:?}"
    );
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        logs.contains("no valid nameservers"),
        "failure must come from the unbootstrappable policy, not an earlier error: {logs}"
    );
}

/// Regression for issue #717: `meow install --config-string …` used to
/// silently install a service unit pointing at the default `-f` path —
/// resurrecting whatever `config.yaml` happened to sit in the launch
/// directory. The combination must now fail fast and tell the user to
/// write a real file.
#[tokio::test]
async fn install_rejects_config_string() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD
        .encode("mixed-port: 0\nrules: ['MATCH,DIRECT']\n");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_meow"));
    command
        .arg("--config-string")
        .arg(b64)
        .arg("install")
        .kill_on_drop(true);
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(variable);
    }
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("install rejection must not block")
        .unwrap();
    assert!(
        !output.status.success(),
        "install --config-string must fail instead of baking a phantom -f path: {output:?}"
    );
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        logs.contains("--config-string") && logs.contains("-f"),
        "the error must name the flag and point at -f: {logs}"
    );
}

/// Issue #717 end-to-end: a daemon started from `--config-string` has no
/// backing file — `POST /api/config/save` must refuse (400) and the launch
/// directory must NOT gain a phantom `config.yaml`. The `-f` leg is the
/// positive control: the same endpoint succeeds and rewrites the file.
#[tokio::test]
async fn config_string_run_never_writes_phantom_config() {
    use base64::Engine;

    let yaml_for = |port: u16| {
        format!("mixed-port: 0\nexternal-controller: '127.0.0.1:{port}'\nrules: ['MATCH,DIRECT']\n")
    };

    // (a) string-backed run → save refused, no phantom file in the launch dir.
    let workdir = tempfile::tempdir().unwrap();
    let api_port = free_port();
    let b64 = base64::engine::general_purpose::STANDARD.encode(yaml_for(api_port));
    let mut child = spawn_meow(&["--config-string".to_string(), b64], workdir.path());
    wait_api(api_port, &mut child).await;

    let response =
        tokio::time::timeout(std::time::Duration::from_secs(10), raw_http_save(api_port))
            .await
            .expect("save request must not hang")
            .expect("save request failed");
    assert_eq!(
        response, 400,
        "save on a --config-string daemon must be refused, got {response}"
    );
    child.kill().await.unwrap();
    assert!(
        !workdir.path().join("config.yaml").exists(),
        "a --config-string run must not create ./config.yaml"
    );

    // (b) file-backed positive control → save succeeds and rewrites the file.
    let filedir = tempfile::tempdir().unwrap();
    let api_port = free_port();
    let config_file = filedir.path().join("real.yaml");
    std::fs::write(&config_file, yaml_for(api_port)).unwrap();
    let mut child = spawn_meow(
        &["-f".to_string(), config_file.to_string_lossy().into_owned()],
        filedir.path(),
    );
    wait_api(api_port, &mut child).await;
    let response =
        tokio::time::timeout(std::time::Duration::from_secs(10), raw_http_save(api_port))
            .await
            .expect("save request must not hang")
            .expect("save request failed");
    assert_eq!(response, 200, "file-backed save must succeed");
    child.kill().await.unwrap();
    // `.bak` is only created by an actual write — its existence proves the
    // save rewrote the file (the input already contained the same keys, so
    // asserting on the body alone could not discriminate a skipped write).
    let bak = std::path::PathBuf::from(format!("{}.bak", config_file.display()));
    assert!(
        bak.exists(),
        "a real save must rotate the previous file to .bak"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn pin_routing_mark_survives_reload_without_tproxy() {
    for (pinned, startup_mark) in [(false, ""), (true, ""), (true, "routing-mark: 17")] {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port();
        let config = format!(
            "mixed-port: 0\nexternal-controller: 127.0.0.1:{port}\nrules: ['MATCH,DIRECT']\n"
        );
        let original = format!("{config}{startup_mark}\n");
        std::fs::write(dir.path().join("config.yaml"), &original).unwrap();
        let args = if pinned {
            vec!["--pin-routing-mark".into()]
        } else {
            vec![]
        };
        let mut child = spawn_meow(&args, dir.path());
        wait_api(port, &mut child).await;

        // A successful reload must leave the startup pin in force for the next one.
        let changed = format!("{config}routing-mark: 23\n");
        for (yaml, expected) in [(&original, 204), (&changed, if pinned { 400 } else { 204 })] {
            std::fs::write(dir.path().join("reload.yaml"), yaml).unwrap();
            let status = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                raw_http_status(port, "PUT /configs", r#"{"path":"reload.yaml"}"#),
            )
            .await
            .expect("reload timed out")
            .unwrap();
            assert_eq!(status, expected, "pinned={pinned}, candidate={yaml}");
        }
        child.kill().await.unwrap();
    }
}

fn free_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

fn spawn_meow(args: &[String], cwd: &std::path::Path) -> tokio::process::Child {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_meow"));
    child
        .args(args)
        // `-d` pins the resolved home dir inside the tempdir so the
        // spawned daemon's geodata/fake-ip writes never touch the real
        // $HOME — this test exists to prove there are no stray writes.
        .arg("-d")
        .arg(cwd)
        .current_dir(cwd)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        // Piped so a startup failure can be surfaced by `wait_api`.
        .stderr(std::process::Stdio::piped());
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        child.env_remove(variable);
    }
    child.spawn().expect("spawn meow")
}

/// Wait for the API port to accept a connection; on timeout, kill the
/// daemon and panic with its stderr so startup failures are diagnosable.
async fn wait_api(port: u16, child: &mut tokio::process::Child) {
    let ready = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, async {
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await;
    if ready.is_err() {
        let _ = child.kill().await;
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            use tokio::io::AsyncReadExt;
            let _ = pipe.read_to_string(&mut stderr).await;
        }
        panic!(
            "api server did not come up within {}s; daemon stderr: {stderr}",
            OFFLINE_CMD_TIMEOUT.as_secs()
        );
    }
}

async fn raw_http_save(port: u16) -> std::io::Result<u16> {
    raw_http_status(port, "POST /api/config/save", "").await
}

/// Send a loopback controller request and read its HTTP status.
async fn raw_http_status(port: u16, request: &str, body: &str) -> std::io::Result<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let request = format!(
        "{request} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let head = String::from_utf8_lossy(&buf);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok(status)
}

/// A provider payload this build cannot fully parse must not stop the daemon
/// from starting (issue #625). Every official `full` release is built without
/// `--features trusttunnel`, so a payload-level rejection would brick startup
/// on a config its operator cannot repair by editing anything — and because a
/// third-party payload is refetched on a timer, it would also hand that
/// payload's operator a daemon-wide kill switch. The unparseable node keeps
/// its slot as a dead placeholder instead (covered in
/// `meow-config`'s `trusttunnel_config_test`), and the fetch stays detached
/// and behind the listeners.
#[tokio::test]
async fn deferred_trusttunnel_provider_does_not_block_startup_or_listeners() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let served = std::sync::Arc::new(AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&served);
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut buffer = [0; 2048];
            let _ = stream.read(&mut buffer).await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let body = "proxies:\n  - {name: invalid, type: trusttunnel, server: vpn.example.test, port: 443, username: fixture, password: test-only, quic: true}\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    let port = free_port();
    std::fs::write(&config, format!(
        "mixed-port: {port}\nallow-lan: false\ndns: {{enable: false}}\nproxies: [{{name: front, type: direct}}]\nproxy-providers:\n  p:\n    type: http\n    url: http://{address}/proxies.yaml\n    proxy: front\nproxy-groups: [{{name: G, type: select, use: [p]}}]\nrules: ['MATCH,G']\n"
    )).unwrap();
    let mut child = spawn_meow(
        &["-f".into(), config.to_string_lossy().into_owned()],
        directory.path(),
    );
    wait_api(port, &mut child).await;
    let fetched = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while served.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        fetched.is_ok(),
        "the detached acquisition must still fetch through the configured front"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "one unparseable provider node must not abort the daemon"
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok(),
        "the listener must keep serving"
    );
    let _ = child.kill().await;
    server.abort();
}

/// Option C e2e: `strict: true` + an http proxy-provider serving a payload
/// the strict parser rejects wholesale (`type: nosuchtype` is not a
/// placeholderable trusttunnel node — the whole ingest fails). The daemon
/// must still come up, the listener must serve, the provider registers
/// empty and the background retry keeps hitting the origin — remote bytes
/// are a degradable feed, not a kill switch.
#[tokio::test]
async fn strict_remote_provider_payload_degrades_at_boot() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let served = std::sync::Arc::new(AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&served);
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut buffer = [0; 2048];
            let _ = stream.read(&mut buffer).await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let body = "proxies:\n  - {name: bad, type: nosuchtype}\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    let port = free_port();
    std::fs::write(&config, format!(
        "strict: true\nmixed-port: {port}\nallow-lan: false\ndns: {{enable: false}}\nproxy-providers:\n  p:\n    type: http\n    url: http://{address}/proxies.yaml\n    path: ./provider_p.yaml\nproxy-groups: [{{name: G, type: select, use: [p]}}]\nrules: ['MATCH,G']\n"
    )).unwrap();
    let mut child = spawn_meow(
        &["-f".into(), config.to_string_lossy().into_owned()],
        directory.path(),
    );
    // Pre-fix this config aborted startup: the strict payload rejection
    // propagated out of `load_proxy_providers` and `load_config` failed.
    wait_api(port, &mut child).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "a remote payload defect must not abort the daemon under strict"
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok(),
        "the listener must keep serving"
    );
    // The degraded provider owes a background retry — the origin sees the
    // startup fetch plus retries.
    let retried = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while served.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        retried.is_ok(),
        "the degraded provider must keep retrying in the background"
    );
    // The rejected payload must not have been persisted as the cache.
    assert!(
        !directory.path().join("provider_p.yaml").exists(),
        "rejected remote bytes must not be written to the provider cache"
    );
    let _ = child.kill().await;
    server.abort();
}

/// A `listeners:` `type: tun` entry (spec §3) must validate green under
/// `-t`: nothing in the flat named form touches a device, routes, or the
/// network at load. The bad-stack leg proves the entry is actually
/// checked rather than skipped. Without `listener-tun` the build refuses
/// the type outright at the feature gate, so the green leg cannot run.
#[cfg(feature = "listener-tun")]
#[tokio::test]
async fn config_test_named_tun_validates_offline() {
    for (entry, ok) in [
        ("    type: tun\n", true),
        ("    type: tun\n    stack: turbo\n", false),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(
            &config,
            format!("listeners:\n  - name: edge\n{entry}rules: ['MATCH,DIRECT']\n"),
        )
        .unwrap();
        let output = run_offline(directory.path(), &config).await;
        assert_eq!(
            output.status.success(),
            ok,
            "named-tun entry {entry:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn config_test_rejects_static_bad_ss_cipher_even_when_lenient() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("bad-static-ss.yaml");
    std::fs::write(
        &config,
        "strict: false\nproxies:\n  - name: ssout\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: definitely-not-a-cipher\n    password: test-secret\nrules: ['MATCH,ssout']\n",
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(
        !output.status.success(),
        "a terminal static leaf parse failure must fail -t: {output:?}"
    );
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(logs.contains("ssout"), "{logs}");
    assert!(logs.contains("cipher"), "{logs}");
    assert!(!logs.contains("Configuration test passed"), "{logs}");
    assert!(!logs.contains("test-secret"), "{logs}");
}

/// Trojan WS validation errors are terminal static-leaf failures under
/// `-t` as well, and the field-path diagnostic must not echo the password,
/// request target, or custom header material (issue #1034/#1047).
#[cfg(feature = "trojan")]
#[tokio::test]
async fn config_test_rejects_static_bad_trojan_ws_without_leaks() {
    const PASSWORD: &str = "pX7qZ9mK2vQw";
    const PATH_SECRET: &str = "uR8tY4xN6qwe";
    const HEADER_SECRET: &str = "zM5vB1xC7asd";
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("bad-trojan-ws.yaml");
    std::fs::write(
        &config,
        format!(
            "strict: false\nproxies:\n  - name: bad-trojan-ws\n    type: trojan\n    server: trojan.test\n    port: 443\n    password: {PASSWORD}\n    network: ws\n    ws-opts:\n      path: '/ws?token={PATH_SECRET}'\n      headers:\n        X-Test: \"a\\r\\n{HEADER_SECRET}\"\nrules: ['MATCH,bad-trojan-ws']\n"
        ),
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success(),
        "a terminal Trojan WS static-leaf failure must fail validation: {logs}"
    );
    assert!(logs.contains("bad-trojan-ws"), "{logs}");
    assert!(logs.contains("ws-opts.headers"), "{logs}");
    assert!(
        !logs.contains("Configuration test passed"),
        "a failed validation must not print the success banner: {logs}"
    );
    for secret in [PASSWORD, PATH_SECRET, HEADER_SECRET] {
        assert!(
            !logs.contains(secret),
            "validation leaks {secret:?}: {logs}"
        );
        for window in secret.as_bytes().windows(4) {
            let fragment = std::str::from_utf8(window).unwrap();
            assert!(
                !logs.contains(fragment),
                "validation leaks fragment {fragment:?}: {logs}"
            );
        }
    }
}

/// The default Trojan WS Host is derived from `sni` (or `server`): a value
/// carrying a path would rewrite the upgrade request target, so `-t` must
/// reject it exactly like an invalid explicit `headers.Host` (issue #1034).
#[cfg(feature = "trojan")]
#[tokio::test]
async fn config_test_rejects_trojan_ws_derived_host_injection() {
    for (server, sni_line, needle) in [
        ("trojan.test", "    sni: front.example/path\n", "sni"),
        ("trojan.test/x", "", "server"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("bad-trojan-ws-host.yaml");
        std::fs::write(
            &config,
            format!(
                "strict: false\nproxies:\n  - name: bad-trojan-ws\n    type: trojan\n    server: {server}\n    port: 443\n    password: test\n{sni_line}    network: ws\n    ws-opts:\n      path: /ws\nrules: ['MATCH,bad-trojan-ws']\n"
            ),
        )
        .unwrap();
        let output = run_offline(directory.path(), &config).await;
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.status.success(),
            "a derived-Host injection must fail validation: {logs}"
        );
        assert!(logs.contains("bad-trojan-ws"), "{logs}");
        assert!(logs.contains(needle), "{logs}");
        assert!(
            !logs.contains("Configuration test passed"),
            "a failed validation must not print the success banner: {logs}"
        );
    }

    // A valid derived Host still validates green, proving the authority
    // check rejects malformed values rather than the derivation itself.
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("good-trojan-ws-host.yaml");
    std::fs::write(
        &config,
        "strict: true\nproxies:\n  - name: good-trojan-ws\n    type: trojan\n    server: trojan.test\n    port: 443\n    password: test\n    sni: cdn.example.org\n    network: ws\n    ws-opts:\n      path: /ws\nrules: ['MATCH,good-trojan-ws']\n",
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(
        output.status.success(),
        "a valid derived Host must validate: {output:?}"
    );
}

#[cfg(feature = "listener-shadowsocks")]
#[tokio::test]
async fn config_test_rejects_ss_listener_cipher_and_key_material() {
    for (cipher, password) in [
        ("definitely-not-a-cipher", "test-secret"),
        ("2022-blake3-aes-128-gcm", "not-valid-base64-key"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("bad-ss-listener.yaml");
        std::fs::write(
            &config,
            format!("listeners:\n  - name: edge-ss\n    type: shadowsocks\n    listen: 127.0.0.1\n    port: 0\n    cipher: {cipher}\n    password: {password}\nrules: ['MATCH,DIRECT']\n"),
        )
        .unwrap();
        let output = run_offline(directory.path(), &config).await;
        assert!(
            !output.status.success(),
            "{cipher}/{password} must fail -t: {output:?}"
        );
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(logs.contains("edge-ss"), "{logs}");
        assert!(!logs.contains("test-secret"), "{logs}");
        assert!(!logs.contains("not-valid-base64-key"), "{logs}");
        assert!(!logs.contains("Configuration test passed"), "{logs}");
    }
}

#[cfg(feature = "listener-anytls")]
#[tokio::test]
async fn config_test_rejects_anytls_missing_pem_material() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("bad-anytls.yaml");
    std::fs::write(
        &config,
        "listeners:\n  - name: edge-anytls\n    type: anytls\n    listen: 127.0.0.1\n    port: 0\n    certificate: missing-cert.pem\n    private-key: missing-key.pem\n    users: {alice: test-secret}\nrules: ['MATCH,DIRECT']\n",
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    assert!(
        !output.status.success(),
        "missing AnyTLS PEM files must fail -t: {output:?}"
    );
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(logs.contains("edge-anytls"), "{logs}");
    assert!(logs.contains("certificate"), "{logs}");
    assert!(!logs.contains("test-secret"), "{logs}");
    assert!(!logs.contains("Configuration test passed"), "{logs}");
}

#[cfg(feature = "listener-anytls")]
#[tokio::test]
async fn config_test_never_leaks_anytls_path_shaped_private_key() {
    const PRIVATE_KEY: &str = "ak7A9f2Qm8Zx4Lw1Vc6N3y";
    let directory = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(directory.path().join("cert.pem"), cert.cert.pem()).unwrap();
    let config = directory.path().join("bad-anytls-key.yaml");
    std::fs::write(
        &config,
        format!(
            "listeners:
  - name: edge-anytls
    type: anytls
    listen: 127.0.0.1
    port: 0
    certificate: cert.pem
    private-key: {PRIVATE_KEY}
    users: {{alice: test-secret}}
rules: ['MATCH,DIRECT']
"
        ),
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{logs}");
    assert!(logs.contains("edge-anytls"), "{logs}");
    assert!(logs.contains("private-key"), "{logs}");
    assert!(!logs.contains(PRIVATE_KEY), "{logs}");
    for window in PRIVATE_KEY.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !logs.contains(fragment),
            "-t leaks fragment {fragment:?}: {logs}"
        );
    }
}

/// With `SKIP_SAFE_PATH_CHECK=1` the containment exemption warns loudly —
/// and that warning is the one surface the sanitized read errors cannot
/// cover: a private key mistaken for an out-of-root path must not be echoed
/// through it (codex r3). The exemption itself, the path verdict, and the
/// failure of `-t` all stay exactly as without the redaction.
#[cfg(feature = "listener-anytls")]
#[tokio::test]
async fn config_test_skip_safe_path_never_leaks_anytls_path_shaped_private_key() {
    const PRIVATE_KEY: &str = "ak7A9f2Qm8Zx4Lw1Vc6N3y";
    let directory = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(directory.path().join("cert.pem"), cert.cert.pem()).unwrap();
    let config = directory.path().join("bad-anytls-key.yaml");
    // The traversal prefix carries the input outside every safe root on any
    // platform, so the exemption warning is the only way it can surface.
    std::fs::write(
        &config,
        format!(
            "listeners:
  - name: edge-anytls
    type: anytls
    listen: 127.0.0.1
    port: 0
    certificate: cert.pem
    private-key: ../../../../../../{PRIVATE_KEY}
    users: {{alice: test-secret}}
rules: ['MATCH,DIRECT']
"
        ),
    )
    .unwrap();
    let mut command = offline_command();
    command
        .env("SKIP_SAFE_PATH_CHECK", "1")
        .args(["-d"])
        .arg(directory.path())
        .arg("-f")
        .arg(&config);
    let output = tokio::time::timeout(OFFLINE_CMD_TIMEOUT, command.output())
        .await
        .expect("offline validation must finish without network access")
        .unwrap();
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{logs}");
    assert!(
        logs.contains("SKIP_SAFE_PATH_CHECK"),
        "the exemption warning must still fire: {logs}"
    );
    assert!(logs.contains("private-key"), "{logs}");
    assert!(!logs.contains(PRIVATE_KEY), "{logs}");
    for window in PRIVATE_KEY.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !logs.contains(fragment),
            "-t leaks fragment {fragment:?}: {logs}"
        );
    }
}

#[cfg(feature = "gost-plugin")]
#[tokio::test]
async fn config_test_never_leaks_sip003_string_private_key() {
    const PRIVATE_KEY: &str = "pk7A9f2Qm8Zx4Lw1Vc6N3y";
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("bad-gost.yaml");
    std::fs::write(
        &config,
        format!("proxies:\n  - name: gost-mtls\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: ordinary-password\n    plugin: gost-plugin\n    plugin-opts: \"mode=websocket;tls=true;private-key={PRIVATE_KEY};certificate=missing-cert\"\nrules: ['MATCH,gost-mtls']\n"),
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{logs}");
    assert!(logs.contains("gost-mtls"), "{logs}");
    assert!(logs.contains("private-key"), "{logs}");
    assert!(!logs.contains(PRIVATE_KEY), "{logs}");
    for window in PRIVATE_KEY.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !logs.contains(fragment),
            "-t leaks fragment {fragment:?}: {logs}"
        );
    }
}

/// The same malformed GOST WebSocket path fixture as the runtime tests:
/// `-t` renders the terminal parse error, which must keep the field and
/// failure class without echoing the credential-bearing query string.
#[cfg(feature = "gost-plugin")]
#[tokio::test]
async fn config_test_never_leaks_gost_path_query_credential() {
    const PATH_TOKEN: &str = "q7X9vB2mK8pR4tZ6nL3w";
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("bad-gost-path.yaml");
    std::fs::write(
        &config,
        format!("connection-notes: true\nproxies:\n  - name: gost-path\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: ordinary-password\n    plugin: gost-plugin\n    plugin-opts: \"mode=websocket;path=/ws?token={PATH_TOKEN}&label=bad value\"\nrules:\n  - MATCH,gost-path\n"),
    )
    .unwrap();
    let output = run_offline(directory.path(), &config).await;
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{logs}");
    assert!(logs.contains("gost-path"), "{logs}");
    assert!(
        logs.contains("'path' contains an invalid character"),
        "{logs}"
    );
    assert!(
        !logs.contains("Configuration test passed"),
        "a failed validation must not print the success banner: {logs}"
    );
    assert!(!logs.contains(PATH_TOKEN), "{logs}");
    for window in PATH_TOKEN.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !logs.contains(fragment),
            "-t leaks fragment {fragment:?}: {logs}"
        );
    }
}

/// `-t` shares the static-leaf diagnostic surface with the runtime
/// placeholder path: credential material in a failing node must never
/// reach validation output — it lands in CI logs and config-management
/// pipelines. Matrix per codex r1: SS AEAD-2022 key material (base64
/// decode errors carry byte/offset details — a single-byte leak in
/// decimal form), iPSK lists, mappings misfiled under `smux`, and UUIDs.
/// The scan hunts full values, 4-byte fragments, and the base64 artifact
/// words through which single bytes leak.
#[tokio::test]
async fn config_test_never_leaks_node_credentials() {
    const SS_KEY: &str = "q8uVZ3kcmE9xT2pwNzR1Qa!!";
    const IPSK: &str = "c2VjcmV0LWlwc2t!";
    const UPSK: &str = "MTIzNDU2Nzg5MDEyMzQ1Ng==";
    const SMUX_PASSWORD: &str = "pwX7q9Zm2vK4wQ";
    const SMUX_KEY: &str = "kR3t8Bw5yN1pLz";
    const BAD_UUID: &str = "zz31381d-6324-4d53-ad4f-8cda48b30811";
    const TROJAN_PASSWORD: &str = "trJ9x4Qw7vZ2mP";
    const SECRETS: &[&str] = &[
        SS_KEY,
        IPSK,
        UPSK,
        SMUX_PASSWORD,
        SMUX_KEY,
        BAD_UUID,
        TROJAN_PASSWORD,
    ];

    // `-t` exits at the first terminal failure, so each failure mode gets
    // its own one-node document — every run scans the full output.
    let nodes = [
        format!(
            "  - name: ss-key\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: 2022-blake3-aes-128-gcm\n    password: \"{SS_KEY}\"\n"
        ),
        format!(
            "  - name: ss-ipsk\n    type: ss\n    server: 127.0.0.1\n    port: 8389\n    cipher: 2022-blake3-aes-128-gcm\n    password: \"{IPSK}:{UPSK}\"\n"
        ),
        format!(
            "  - name: badmux\n    type: vless\n    server: vless.test\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    smux:\n      enabled:\n        password: {SMUX_PASSWORD}\n        private-key: {SMUX_KEY}\n"
        ),
        format!("  - name: baduuid\n    type: vless\n    server: vless.test\n    port: 443\n    uuid: \"{BAD_UUID}\"\n"),
        format!(
            "  - name: badtrojan\n    type: trojan\n    server: trojan.test\n    port: 443\n    password: {TROJAN_PASSWORD}\n    smux: \"{TROJAN_PASSWORD}\"\n"
        ),
    ];
    for node in nodes {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(
            &config,
            format!("proxies:\n{node}rules:\n  - MATCH,DIRECT\n"),
        )
        .unwrap();
        let output = run_offline(directory.path(), &config).await;
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.status.success(),
            "a terminal static-leaf failure must fail validation: {logs}"
        );
        assert!(
            !logs.contains("Configuration test passed"),
            "a failed validation must not print the success banner: {logs}"
        );
        for secret in SECRETS {
            assert!(
                !logs.contains(secret),
                "the validation output leaks the full secret {secret:?}: {logs}"
            );
            if secret.len() > 4 {
                for window in secret.as_bytes().windows(4) {
                    let fragment = std::str::from_utf8(window).unwrap();
                    assert!(
                        !logs.contains(fragment),
                        "the validation output leaks fragment {fragment:?} of {secret:?}: {logs}"
                    );
                }
            }
        }
        for artifact in ["symbol", "offset", "Invalid input length"] {
            assert!(
                !logs.contains(artifact),
                "the validation output carries a base64 byte/offset artifact ({artifact}): {logs}"
            );
        }
    }
}

#[cfg(all(
    feature = "listener-mixed",
    feature = "logbook",
    feature = "traffic-ledger"
))]
mod headless_persistence_defaults {
    use std::path::Path;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    struct RunningDaemon {
        child: tokio::process::Child,
        stdout_task: tokio::task::JoinHandle<String>,
        stderr_task: tokio::task::JoinHandle<String>,
    }

    async fn start_daemon(args: &[String], home_dir: &Path) -> RunningDaemon {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_meow"));
        cmd.args(args)
            .arg("-d")
            .arg(home_dir)
            .current_dir(home_dir)
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .kill_on_drop(true)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        for variable in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env_remove(variable);
        }
        let mut child = cmd.spawn().expect("spawn meow");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let stdout_task = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            let mut collected = String::new();
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("meow-rs is running") {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                }
                collected.push_str(&line);
                collected.push('\n');
            }
            collected
        });
        let stderr_task = tokio::spawn(async move {
            let mut collected = String::new();
            let mut reader = BufReader::new(stderr);
            let _ = reader.read_to_string(&mut collected).await;
            collected
        });

        let ready = tokio::time::timeout(super::OFFLINE_CMD_TIMEOUT, ready_rx).await;
        if !matches!(ready, Ok(Ok(()))) {
            let _ = child.kill().await;
            let out = stdout_task.await.unwrap_or_default();
            let err = stderr_task.await.unwrap_or_default();
            panic!("daemon did not reach ready state; stdout:\n{out}\nstderr:\n{err}");
        }

        RunningDaemon {
            child,
            stdout_task,
            stderr_task,
        }
    }

    async fn stop_daemon(mut daemon: RunningDaemon) -> String {
        #[cfg(unix)]
        if let Some(pid) = daemon.child.id() {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            tokio::time::timeout(std::time::Duration::from_secs(10), daemon.child.wait())
                .await
                .expect("daemon must exit cleanly on SIGTERM")
                .expect("wait on daemon");
        }
        #[cfg(not(unix))]
        {
            let _ = daemon.child.kill().await;
        }
        let mut logs = daemon.stdout_task.await.expect("stdout task");
        logs.push_str(&daemon.stderr_task.await.expect("stderr task"));
        logs
    }

    async fn http_get_json(port: u16, path: &str) -> serde_json::Value {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect controller");
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).expect("utf-8 response");
        let (head, body) = text.split_once("\r\n\r\n").expect("http head/body split");
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "expected 200 from {path}, got: {head}\n{body}"
        );
        serde_json::from_str(body).expect("json body")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn headless_daemon_on_readonly_home_emits_no_persistence_warnings() {
        use std::os::unix::fs::PermissionsExt as _;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root bypasses 0o555 directory permissions");
            return;
        }

        struct RestorePerms(std::path::PathBuf);
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let ro_home = temp.path().join("ro-home");
        std::fs::create_dir(&ro_home).unwrap();
        std::fs::set_permissions(&ro_home, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = RestorePerms(ro_home.clone());

        let config = temp.path().join("headless.yaml");
        std::fs::write(
            &config,
            "mixed-port: 0\ndns:\n  enable: false\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();

        let daemon = start_daemon(&["-f".into(), config.to_string_lossy().into()], &ro_home).await;
        let logs = stop_daemon(daemon).await;

        assert!(logs.contains("meow-rs is running"), "{logs}");
        assert!(
            !logs.contains("logbook:") && !logs.contains("traffic ledger:"),
            "headless daemon on read-only home must not touch or warn on persistence stores:\n{logs}"
        );
        assert!(!logs.contains("cannot open"), "{logs}");
        assert!(!ro_home.join("logbook").exists());
        assert!(!ro_home.join("traffic").exists());
    }

    #[tokio::test]
    async fn headless_daemon_defaults_off_and_honors_independent_explicit_enable() {
        for (extra_yaml, expect_logbook, expect_ledger) in [
            ("", false, false),
            ("logbook:\n  enable: true\n", true, false),
            ("traffic-ledger:\n  enable: true\n", false, true),
            (
                "logbook:\n  enable: true\ntraffic-ledger:\n  enable: true\n",
                true,
                true,
            ),
        ] {
            let home = tempfile::tempdir().unwrap();
            let config = home.path().join("config.yaml");
            std::fs::write(
                &config,
                format!(
                    "mixed-port: 0\ndns:\n  enable: false\n{extra_yaml}rules: ['MATCH,DIRECT']\n"
                ),
            )
            .unwrap();

            let daemon =
                start_daemon(&["-f".into(), config.to_string_lossy().into()], home.path()).await;
            let _logs = stop_daemon(daemon).await;

            assert_eq!(
                home.path().join("logbook/logbook.db").exists(),
                expect_logbook,
                "logbook mismatch for {extra_yaml:?}"
            );
            assert_eq!(
                home.path().join("traffic/traffic.db").exists(),
                expect_ledger,
                "traffic-ledger mismatch for {extra_yaml:?}"
            );
            if !expect_logbook {
                assert!(!home.path().join("logbook").exists(), "{extra_yaml:?}");
            }
            if !expect_ledger {
                assert!(!home.path().join("traffic").exists(), "{extra_yaml:?}");
            }
        }
    }

    #[tokio::test]
    async fn controller_daemon_defaults_on_including_cli_ext_ctl_and_honors_explicit_disable() {
        // (a) Controller supplied solely via `--ext-ctl` with YAML omitting
        // `external-controller*`, `logbook`, and `traffic-ledger` → both on.
        let home_on = tempfile::tempdir().unwrap();
        let config_on = home_on.path().join("config.yaml");
        std::fs::write(
            &config_on,
            "mixed-port: 0\ndns:\n  enable: false\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let port_on = super::free_port();
        let daemon_on = start_daemon(
            &[
                "-f".into(),
                config_on.to_string_lossy().into(),
                "--ext-ctl".into(),
                format!("127.0.0.1:{port_on}"),
            ],
            home_on.path(),
        )
        .await;
        assert_eq!(
            http_get_json(port_on, "/logbook").await["enabled"],
            serde_json::Value::Bool(true)
        );
        assert_eq!(
            http_get_json(port_on, "/traffic/ledger").await["enabled"],
            serde_json::Value::Bool(true)
        );
        let _ = stop_daemon(daemon_on).await;
        assert!(home_on.path().join("logbook/logbook.db").exists());
        assert!(home_on.path().join("traffic/traffic.db").exists());

        // (b) Explicit `enable: false` overrides the controller-present default.
        let home_off = tempfile::tempdir().unwrap();
        let config_off = home_off.path().join("config.yaml");
        let port_off = super::free_port();
        std::fs::write(
            &config_off,
            format!(
                "mixed-port: 0\nexternal-controller: 127.0.0.1:{port_off}\ndns:\n  enable: false\nlogbook:\n  enable: false\ntraffic-ledger:\n  enable: false\nrules: ['MATCH,DIRECT']\n"
            ),
        )
        .unwrap();
        let daemon_off = start_daemon(
            &["-f".into(), config_off.to_string_lossy().into()],
            home_off.path(),
        )
        .await;
        assert_eq!(
            http_get_json(port_off, "/logbook").await["enabled"],
            serde_json::Value::Bool(false)
        );
        assert_eq!(
            http_get_json(port_off, "/traffic/ledger").await["enabled"],
            serde_json::Value::Bool(false)
        );
        let _ = stop_daemon(daemon_off).await;
        assert!(!home_off.path().join("logbook").exists());
        assert!(!home_off.path().join("traffic").exists());
    }
}
