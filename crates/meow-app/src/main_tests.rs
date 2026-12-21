use super::*;

/// F09/F11: a multi-address AnyTLS listener is all-or-nothing — a
/// bind failure on a LATER address must return the error AND release
/// the sockets already bound (the returned `Vec` drops them), never
/// leaving a half-bound group holding ports.
#[cfg(feature = "listener-anytls")]
#[tokio::test]
async fn anytls_partial_bind_failure_releases_the_whole_group() {
    let blocked = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked_port = blocked.local_addr().unwrap().port();
    // A port verified free, then released for the listener to take.
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free_port = probe.local_addr().unwrap().port();
    drop(probe);

    let addrs = [
        meow_config::ListenerBind {
            listen: "127.0.0.1".into(),
            port: free_port,
        },
        meow_config::ListenerBind {
            listen: "127.0.0.1".into(),
            port: blocked_port,
        },
    ];
    let err = bind_multi_tcp_sockets("t", &addrs, None)
        .await
        .expect_err("second address is occupied");
    assert!(err.to_string().contains(&blocked_port.to_string()), "{err}");
    // The first bind was rolled back: its port binds again.
    tokio::net::TcpListener::bind(("127.0.0.1", free_port))
        .await
        .expect("first address stayed bound — group not released");
}

/// `--pin-routing-mark` exists only where `routing-mark` does.
#[test]
fn pin_routing_mark_flag_is_linux_only() {
    let parsed = Args::try_parse_from(["meow", "--pin-routing-mark"]);
    #[cfg(target_os = "linux")]
    assert!(parsed.is_ok());
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        parsed.err().expect("Linux-only flag").kind(),
        clap::error::ErrorKind::UnknownArgument
    );
}

#[test]
fn api_secret_file_requires_a_valid_single_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("controller-secret");
    assert!(read_api_secret(&path).is_err());

    for contents in [
        "synthetic token",
        "synthetic token\n",
        "synthetic token\r\n",
    ] {
        std::fs::write(&path, contents).unwrap();
        assert_eq!(read_api_secret(&path).unwrap(), "synthetic token");
    }

    for contents in [
        b"".as_slice(),
        b"\n",
        b"synthetic token \n",
        b"synthetic token\n\n",
        b"synthetic\r token",
        b"synthetic\ttoken",
        b"synthetic token\0",
        b"synthetic token\xff",
    ] {
        std::fs::write(&path, contents).unwrap();
        assert!(read_api_secret(&path).is_err());
    }
}

#[test]
fn api_secret_file_conflicts_with_inline_secret() {
    let result = Args::try_parse_from([
        "meow",
        "--secret",
        "synthetic-token",
        "--secret-file",
        "controller-secret",
    ]);
    assert!(matches!(result, Err(e) if e.kind() == clap::error::ErrorKind::ArgumentConflict));
}

#[test]
fn empty_ext_ctl_overrides_keep_yaml_endpoints() {
    // `--ext-ctl-tls ''` is an empty override: applied verbatim it
    // would erase a configured endpoint — upstream skips empties
    // (issue #974).
    let args = Args::try_parse_from([
        "meow",
        "--ext-ctl-tls",
        "",
        "--ext-ctl-unix",
        "",
        "--ext-ctl-pipe",
        "",
    ])
    .unwrap();
    let mut api = meow_config::ApiConfig {
        external_controller: None,
        external_controller_tls: Some("127.0.0.1:9443".into()),
        external_controller_unix: Some("/tmp/meow.sock".into()),
        external_controller_pipe: Some(r"\\.\pipe\meow".into()),
        tls_certificate: None,
        tls_private_key: None,
        cors: Default::default(),
        secret: None,
        external_ui: None,
        external_ui_name: None,
        external_ui_url: None,
    };
    apply_ext_controller_overrides(
        args.ext_ctl_tls.as_deref(),
        args.ext_ctl_unix.as_deref(),
        args.ext_ctl_pipe.as_deref(),
        &mut api,
    );
    assert_eq!(
        api.external_controller_tls.as_deref(),
        Some("127.0.0.1:9443")
    );
    assert_eq!(
        api.external_controller_unix.as_deref(),
        Some("/tmp/meow.sock")
    );
    assert_eq!(
        api.external_controller_pipe.as_deref(),
        Some(r"\\.\pipe\meow")
    );

    // Nonempty overrides replace — and a mix replaces only its own key.
    let args = Args::try_parse_from(["meow", "--ext-ctl-unix", "/tmp/cli.sock"]).unwrap();
    apply_ext_controller_overrides(
        args.ext_ctl_tls.as_deref(),
        args.ext_ctl_unix.as_deref(),
        args.ext_ctl_pipe.as_deref(),
        &mut api,
    );
    assert_eq!(
        api.external_controller_unix.as_deref(),
        Some("/tmp/cli.sock")
    );
    assert_eq!(
        api.external_controller_tls.as_deref(),
        Some("127.0.0.1:9443")
    );
    assert_eq!(
        api.external_controller_pipe.as_deref(),
        Some(r"\\.\pipe\meow")
    );
}

#[test]
fn servable_gate_applies_the_api_tls_build_flag() {
    // `ApiConfig::has_servable_endpoint` is the *configured* set;
    // the startup predicate adds the compile gate: a TLS-only config
    // is servable exactly when `api-tls` built the endpoint, else the
    // daemon is headless (issue #974).
    let base = meow_config::ApiConfig {
        external_controller: None,
        external_controller_tls: None,
        external_controller_unix: None,
        external_controller_pipe: None,
        tls_certificate: None,
        tls_private_key: None,
        cors: Default::default(),
        secret: None,
        external_ui: None,
        external_ui_name: None,
        external_ui_url: None,
    };
    let mut api = meow_config::ApiConfig {
        external_controller_tls: Some("127.0.0.1:9443".into()),
        ..base
    };
    assert_eq!(api_endpoint_servable(&api), cfg!(feature = "api-tls"));
    // Dead TLS config never drags a live endpoint down — a TLS+unix
    // config on a TLS-less build still serves the socket.
    api.external_controller = Some("127.0.0.1:9090".parse().unwrap());
    assert!(api_endpoint_servable(&api));
    api.external_controller = None;
    // The platform arms below assert on unix/pipe alone — a
    // lingering TLS endpoint would answer true on an api-tls
    // Windows build before the unix arm is even asked.
    api.external_controller_tls = None;
    api.external_controller_unix = Some("meow.sock".into());
    assert_eq!(api_endpoint_servable(&api), cfg!(unix));
    api.external_controller_pipe = Some(r"\\.\pipe\meow".into());
    assert_eq!(api_endpoint_servable(&api), cfg!(any(unix, windows)));
}

#[test]
fn effective_cli_persistence_matrix() {
    assert!(!effective_cli_persistence(None, false));
    assert!(effective_cli_persistence(Some(true), false));
    assert!(!effective_cli_persistence(Some(false), false));
    assert!(effective_cli_persistence(None, true));
    assert!(effective_cli_persistence(Some(true), true));
    assert!(!effective_cli_persistence(Some(false), true));
}

#[test]
fn parse_cli_ext_ctl_accepts_socket_addrs_and_rejects_malformed() {
    assert_eq!(parse_cli_ext_ctl(None).unwrap(), None);
    assert_eq!(
        parse_cli_ext_ctl(Some("127.0.0.1:9090")).unwrap(),
        Some("127.0.0.1:9090".parse().unwrap())
    );
    assert_eq!(
        parse_cli_ext_ctl(Some("[::1]:9090")).unwrap(),
        Some("[::1]:9090".parse().unwrap())
    );
    for invalid in ["", ":9090", "not-a-socket-addr", "127.0.0.1:99999"] {
        let err = parse_cli_ext_ctl(Some(invalid)).unwrap_err();
        assert!(err.to_string().contains("--ext-ctl"), "{invalid}: {err}");
    }
}

#[tokio::test]
async fn raw_controller_servable_matches_built_api_endpoint_servable() {
    let cases: &[(&str, &[&str], bool)] = &[
        ("rules: ['MATCH,DIRECT']\n", &["meow"], false),
        (
            "external-controller: ''\nexternal-controller-tls: ''\nexternal-controller-unix: ''\nexternal-controller-pipe: ''\nrules: ['MATCH,DIRECT']\n",
            &["meow"],
            false,
        ),
        (
            "external-controller: 127.0.0.1:9090\nrules: ['MATCH,DIRECT']\n",
            &["meow"],
            true,
        ),
        (
            "external-controller: ':9090'\nrules: ['MATCH,DIRECT']\n",
            &["meow"],
            true,
        ),
        (
            "rules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl", "127.0.0.1:9090"],
            true,
        ),
        (
            "external-controller-tls: 127.0.0.1:9443\nrules: ['MATCH,DIRECT']\n",
            &["meow"],
            cfg!(feature = "api-tls"),
        ),
        (
            "rules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl-tls", "127.0.0.1:9443"],
            cfg!(feature = "api-tls"),
        ),
        (
            "external-controller-tls: 127.0.0.1:9443\nrules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl-tls", ""],
            cfg!(feature = "api-tls"),
        ),
        (
            "external-controller-unix: api.sock\nrules: ['MATCH,DIRECT']\n",
            &["meow"],
            cfg!(unix),
        ),
        (
            "rules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl-unix", "cli.sock"],
            cfg!(unix),
        ),
        (
            "external-controller-unix: api.sock\nrules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl-unix", ""],
            cfg!(unix),
        ),
        (
            "external-controller-pipe: '\\\\.\\pipe\\meow'\nrules: ['MATCH,DIRECT']\n",
            &["meow"],
            cfg!(windows),
        ),
        (
            "rules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl-pipe", r"\\.\pipe\meow"],
            cfg!(windows),
        ),
        (
            "external-controller-pipe: '\\\\.\\pipe\\meow'\nrules: ['MATCH,DIRECT']\n",
            &["meow", "--ext-ctl-pipe", ""],
            cfg!(windows),
        ),
    ];

    for &(yaml, argv, expected) in cases {
        let args = Args::try_parse_from(argv).unwrap();
        let cli_ext_ctl = parse_cli_ext_ctl(args.ext_ctl.as_deref()).unwrap();
        let raw = meow_config::parse_raw_yaml(yaml).unwrap();
        let pre_build = raw_controller_servable(
            &raw,
            cli_ext_ctl.is_some(),
            args.ext_ctl_tls.as_deref(),
            args.ext_ctl_unix.as_deref(),
            args.ext_ctl_pipe.as_deref(),
        );
        assert_eq!(pre_build, expected, "yaml={yaml:?} argv={argv:?}");

        let mut config = meow_config::build_config(raw, None).await.unwrap();
        if let Some(addr) = cli_ext_ctl {
            config.api.external_controller = Some(addr);
        }
        apply_ext_controller_overrides(
            args.ext_ctl_tls.as_deref(),
            args.ext_ctl_unix.as_deref(),
            args.ext_ctl_pipe.as_deref(),
            &mut config.api,
        );
        assert_eq!(
            pre_build,
            api_endpoint_servable(&config.api),
            "parity drift for yaml={yaml:?} argv={argv:?}"
        );
    }
}

#[test]
fn external_ui_needs_download_handles_missing_empty_populated_and_file() {
    let dir = tempfile::tempdir().unwrap();
    assert!(external_ui_needs_download(&dir.path().join("missing")));

    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert!(external_ui_needs_download(&empty));

    std::fs::write(empty.join("index.html"), "<html>ok</html>").unwrap();
    assert!(!external_ui_needs_download(&empty));

    let regular_file = dir.path().join("not-a-dir");
    std::fs::write(&regular_file, "x").unwrap();
    assert!(!external_ui_needs_download(&regular_file));
}

// Upstream `MRS\x01` fixture writers — the same shapes the
// `meow_rules::mrs_parser` tests build (their encoders are
// `#[cfg(test)]` and unreachable across crates).
fn i64be(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn u64be(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn set_bit(bits: &mut Vec<u64>, idx: usize) {
    let word = idx / 64;
    if bits.len() <= word {
        bits.resize(word + 1, 0);
    }
    bits[word] |= 1u64 << (idx % 64);
}

fn upstream_mrs(behavior: u8, count: i64, body: &[u8]) -> Vec<u8> {
    let mut inner = b"MRS\x01".to_vec();
    inner.push(behavior);
    i64be(&mut inner, count);
    i64be(&mut inner, 0); // extra_len
    inner.extend_from_slice(body);
    zstd::encode_all(std::io::Cursor::new(inner), 0).unwrap()
}

/// Domain-set body: internal keys are each entry reversed byte-wise
/// (`"+.x.com"` stores the single suffix key `moc.x.+`).
fn domain_set_body(entries: &[&str]) -> Vec<u8> {
    let mut keys: Vec<Vec<u8>> = entries.iter().map(|e| e.bytes().rev().collect()).collect();
    keys.sort();
    let (mut leaves, mut label_bitmap, mut labels) = (Vec::new(), Vec::new(), Vec::new());
    let mut label_idx = 0usize;
    let mut queue = vec![(0usize, keys.len(), 0usize)];
    let mut idx = 0usize;
    while idx < queue.len() {
        let (mut start, end, col) = queue[idx];
        if col == keys[start].len() {
            start += 1;
            set_bit(&mut leaves, idx);
        }
        let mut j = start;
        while j < end {
            let from = j;
            while j < end && keys[j][col] == keys[from][col] {
                j += 1;
            }
            queue.push((from, j, col + 1));
            labels.push(keys[from][col]);
            label_idx += 1;
        }
        set_bit(&mut label_bitmap, label_idx);
        label_idx += 1;
        idx += 1;
    }
    let mut out = vec![1u8]; // domain_set version
    i64be(&mut out, leaves.len() as i64);
    for word in leaves {
        u64be(&mut out, word);
    }
    i64be(&mut out, label_bitmap.len() as i64);
    for word in label_bitmap {
        u64be(&mut out, word);
    }
    i64be(&mut out, labels.len() as i64);
    out.extend_from_slice(&labels);
    out
}

fn domain_mrs(entries: &[&str]) -> Vec<u8> {
    upstream_mrs(
        meow_rules::mrs_parser::TYPE_DOMAIN,
        entries.len() as i64,
        &domain_set_body(entries),
    )
}

fn scratch_siblings(dir: &tempfile::TempDir, base: &str) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| {
            n.to_str()
                .is_some_and(|s| s.starts_with(base) && s.ends_with(".tmp"))
        })
        .collect()
}

#[test]
fn convert_ruleset_refuses_clobbering_and_leaves_no_partial_output() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("set.txt");
    std::fs::write(&src, b"not an mrs").unwrap();
    // Default target of a `.txt` source is the source itself.
    assert!(convert_ruleset("domain", "mrs", &src, None).is_err());
    assert_eq!(std::fs::read(&src).unwrap(), b"not an mrs");
    let out = dir.path().join("out.txt");
    std::fs::write(&out, b"old").unwrap();
    assert!(convert_ruleset("domain", "mrs", &src, Some(&out)).is_err());
    assert_eq!(std::fs::read(&out).unwrap(), b"old", "old output untouched");
    assert!(scratch_siblings(&dir, "out.txt").is_empty());
    assert!(convert_ruleset("classical", "mrs", &src, Some(&out)).is_err());
    assert!(convert_ruleset("domain", "yaml", &src, Some(&out)).is_err());
}

#[test]
fn convert_ruleset_domain_dumps_upstream_compacted_text() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("set.mrs");
    // `+.a.com` byte-reverses into the single suffix key `moc.a.+`;
    // decoded next to `a.com`'s `moc.a` the pair is upstream's `+.a.com`
    // entry — DumpMrs collapses it back to one `+.a.com` line, while a
    // lone suffix key (`.only.com`) stays suffix-only, and the dump is
    // sorted over the merged list.
    std::fs::write(
        &src,
        domain_mrs(&["b.com", "a.com", "+.a.com", "+.only.com"]),
    )
    .unwrap();
    convert_ruleset("domain", "mrs", &src, None).unwrap();
    let out = dir.path().join("set.txt");
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "+.a.com\n.only.com\nb.com\n"
    );
    assert!(scratch_siblings(&dir, "set.txt").is_empty());
}

/// Distinct internal keys can decode to the same form — `moc.a.` and
/// `moc.a.+` both yield `.a.com` — and upstream's loose trimmed-equal
/// merge would fold that duplicate (or `x`+`x`) into coverage the set
/// never had. Only the canonical `x` + `.x` twin may collapse.
#[test]
fn convert_ruleset_domain_dump_merges_only_canonical_twins() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("set.mrs");
    std::fs::write(
        &src,
        domain_mrs(&["a.com", "+.a.com", ".a.com", "+.x.com", ".x.com"]),
    )
    .unwrap();
    let out = dir.path().join("set.txt");
    convert_ruleset("domain", "mrs", &src, Some(&out)).unwrap();
    // `a.com` + one `.a.com` merge; the second `.a.com` and the
    // `.x.com` + `.x.com` pair stay unfolded.
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "+.a.com\n.a.com\n.x.com\n.x.com\n"
    );
    assert!(scratch_siblings(&dir, "set.txt").is_empty());
}

/// A `domain` .mrs fed to the `ipcidr` convert is refused on the
/// behavior guard before anything is written.
#[test]
fn convert_ruleset_refuses_behavior_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("set.mrs");
    std::fs::write(&src, domain_mrs(&["a.com"])).unwrap();
    let out = dir.path().join("out.txt");
    assert!(convert_ruleset("ipcidr", "mrs", &src, Some(&out)).is_err());
    assert!(!out.exists());
    assert!(scratch_siblings(&dir, "out.txt").is_empty());
}

#[test]
fn convert_ruleset_ipcidr_dumps_cidrs() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("ip.mrs");
    let mut body = vec![1u8]; // ipcidr_set version
    i64be(&mut body, 1);
    body.extend_from_slice(
        &std::net::Ipv4Addr::new(192, 168, 0, 0)
            .to_ipv6_mapped()
            .octets(),
    );
    body.extend_from_slice(
        &std::net::Ipv4Addr::new(192, 168, 0, 255)
            .to_ipv6_mapped()
            .octets(),
    );
    std::fs::write(
        &src,
        upstream_mrs(meow_rules::mrs_parser::TYPE_IPCIDR, 1, &body),
    )
    .unwrap();
    let out = dir.path().join("ip.txt");
    convert_ruleset("ipcidr", "mrs", &src, Some(&out)).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "192.168.0.0/24\n");
    assert!(scratch_siblings(&dir, "ip.txt").is_empty());
}

#[test]
fn convert_ruleset_refuses_dotdot_target_naming_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("set.mrs");
    let bytes = domain_mrs(&["a.com"]);
    std::fs::write(&src, &bytes).unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    // Lexically different from the source yet names the same file —
    // the old `target == source` guard let it through and the rename
    // replaced the source.
    let tricky = dir.path().join("sub/../set.mrs");
    assert!(convert_ruleset("domain", "mrs", &src, Some(&tricky)).is_err());
    assert_eq!(std::fs::read(&src).unwrap(), bytes, "source untouched");
    assert!(scratch_siblings(&dir, "set.mrs").is_empty());
}

/// A hard link has its own resolved path — only the dev+ino check
/// sees that it *is* the source. `std::fs::hard_link` needs no
/// privilege on NTFS either, so this runs on every platform
/// (unlike the symlink test below).
#[test]
fn convert_ruleset_refuses_target_hardlink_to_source() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("real.mrs");
    let bytes = domain_mrs(&["a.com"]);
    std::fs::write(&src, &bytes).unwrap();
    let link = dir.path().join("out.txt");
    std::fs::hard_link(&src, &link).unwrap();
    assert!(convert_ruleset("domain", "mrs", &src, Some(&link)).is_err());
    assert_eq!(std::fs::read(&src).unwrap(), bytes, "source untouched");
}

#[cfg(unix)]
#[test]
fn convert_ruleset_refuses_target_symlink_to_source() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("real.mrs");
    let bytes = domain_mrs(&["a.com"]);
    std::fs::write(&src, &bytes).unwrap();
    let link = dir.path().join("out.txt");
    std::os::unix::fs::symlink(&src, &link).unwrap();
    assert!(convert_ruleset("domain", "mrs", &src, Some(&link)).is_err());
    assert!(link.is_symlink(), "symlink itself left alone");
    assert_eq!(std::fs::read(&src).unwrap(), bytes, "source untouched");
}

/// The scratch must be removed even when the rename itself fails —
/// here because the target is a directory, which a file rename cannot
/// replace on any platform.
#[test]
fn convert_ruleset_failed_rename_removes_the_scratch() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("set.mrs");
    std::fs::write(&src, domain_mrs(&["a.com"])).unwrap();
    let out = dir.path().join("out.txt");
    std::fs::create_dir(&out).unwrap();
    assert!(convert_ruleset("domain", "mrs", &src, Some(&out)).is_err());
    assert!(scratch_siblings(&dir, "out.txt").is_empty());
}

#[test]
fn ipv4_bind_address() {
    let a = bind_socket_addr("0.0.0.0", 7890).unwrap();
    assert_eq!(a.to_string(), "0.0.0.0:7890");
    assert!(a.is_ipv4());
}

#[test]
fn ipv6_unspecified_bind_address_is_dual_stack() {
    // Regression: format!("{}:{}", "::", port) yields the unparseable
    // ":::7890". SocketAddr::new must bracket it correctly so that
    // `bind-address: '::'` actually binds (and on Linux accepts both
    // IPv4 and IPv6 LAN clients).
    let a = bind_socket_addr("::", 7890).unwrap();
    assert_eq!(a.to_string(), "[::]:7890");
    assert!(a.is_ipv6());
}

#[test]
fn specific_ipv6_bind_address() {
    let a = bind_socket_addr("2408:820c:8f4b:9b41::1001", 9090).unwrap();
    assert_eq!(a.to_string(), "[2408:820c:8f4b:9b41::1001]:9090");
}

#[test]
fn invalid_bind_address_errors() {
    assert!(bind_socket_addr("not-an-ip", 80).is_err());
}

#[test]
fn log_facade_stops_at_debug_unless_the_filter_traces() {
    use tracing_subscriber::EnvFilter;
    for directives in ["off", "warn", "info", "debug", "info,meow_proxy=debug"] {
        let level = super::log_max_level(&EnvFilter::new(directives));
        assert_eq!(level, log::LevelFilter::Debug, "{directives}");
    }
    for directives in ["trace", "info,quiche=trace"] {
        let level = super::log_max_level(&EnvFilter::new(directives));
        assert_eq!(level, log::LevelFilter::Trace, "{directives}");
    }
}

fn ss_spec() -> meow_config::ListenerSpec {
    meow_config::ListenerSpec::Shadowsocks(meow_config::SsListenerConfig {
        cipher: "aes-128-gcm".into(),
        password: "p".into(),
        udp: true,
        simple_obfs: None,
    })
}

fn anytls_spec() -> meow_config::ListenerSpec {
    meow_config::ListenerSpec::Anytls(meow_config::AnytlsListenerConfig {
        allow_insecure: true,
        addresses: vec![meow_config::ListenerBind {
            listen: "0.0.0.0".into(),
            port: 23301,
        }],
        ..Default::default()
    })
}

/// The spawn-loop feature mapping is `listener-mixed` for
/// mixed/http/socks5, `listener-tproxy` for tproxy, and
/// `listener-shadowsocks` for shadowsocks (in `full`, not `minimal`).
/// Asserting the exact feature *name* (not just polarity) catches a
/// typo'd or drifted mapping.
#[test]
fn listener_gate_matches_spawn_arms() {
    use meow_config::ListenerSpec as S;
    let gate = super::listener_feature_gate;
    assert_eq!(
        gate(&S::Mixed),
        (!cfg!(feature = "listener-mixed")).then_some("listener-mixed")
    );
    assert_eq!(
        gate(&S::Http),
        (!cfg!(feature = "listener-mixed")).then_some("listener-mixed"),
        "http rides the mixed-listener feature, not listener-http"
    );
    assert_eq!(
        gate(&S::Socks5),
        (!cfg!(feature = "listener-mixed")).then_some("listener-mixed")
    );
    assert_eq!(
        gate(&S::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        }),
        (!cfg!(feature = "listener-tproxy")).then_some("listener-tproxy")
    );
    assert_eq!(
        gate(&ss_spec()),
        (!cfg!(feature = "listener-shadowsocks")).then_some("listener-shadowsocks")
    );
    assert_eq!(
        gate(&S::WireGuard(meow_config::WgListenerConfig {
            private_key: [0u8; 32],
            peers: vec![],
            mtu: 1420,
            udp: true,
            udp_timeout: std::time::Duration::from_secs(60),
        })),
        (!cfg!(feature = "listener-wireguard")).then_some("listener-wireguard")
    );
    assert_eq!(
        gate(&anytls_spec()),
        (!cfg!(feature = "listener-anytls")).then_some("listener-anytls")
    );
}

/// `tun:` rides its own gate — disabled is always servable, enabled
/// demands `listener-tun`.
#[test]
fn tun_gate() {
    assert_eq!(super::tun_feature_gate(false), None);
    assert_eq!(
        super::tun_feature_gate(true),
        (!cfg!(feature = "listener-tun")).then_some("listener-tun")
    );
}

/// `listener-shadowsocks` is the regression case behind this gate: a
/// `type: shadowsocks` listener used to warn-and-skip, leaving the
/// port dead while `-t` still passed. `full` now compiles the listener,
/// so the uncompiled case is played by a gate that reports it missing;
/// `listener_gate_matches_spawn_arms` pins the real gate's mapping.
#[test]
fn ensure_rejects_uncompiled_shadowsocks_listener() {
    fn without_shadowsocks(spec: &meow_config::ListenerSpec) -> Option<&'static str> {
        matches!(spec, meow_config::ListenerSpec::Shadowsocks(_)).then_some("listener-shadowsocks")
    }
    let named = [meow_config::NamedListener {
        name: "ss-in".into(),
        spec: ss_spec(),
        port: 23300,
        listen: "0.0.0.0".into(),
        max_connections: 256,
        route_override: None,
        routing_mark: None,
        client_acl: None,
    }];
    let err = meow_api::ensure_listeners_supported(&named, without_shadowsocks)
        .expect_err("ss listener must fail on a feature-less build");
    assert!(err.to_string().contains("listener-shadowsocks"), "{err}");
    assert_eq!(
        meow_api::ensure_listeners_supported(&named, super::listener_feature_gate).is_ok(),
        cfg!(feature = "listener-shadowsocks")
    );
}

/// Same contract for `type: anytls`: on a build without
/// `listener-anytls` the config must fail `ensure_inbounds_supported`
/// (and therefore `-t`), not warn-and-skip into a dead port.
#[test]
fn ensure_rejects_uncompiled_anytls_listener() {
    fn without_anytls(spec: &meow_config::ListenerSpec) -> Option<&'static str> {
        matches!(spec, meow_config::ListenerSpec::Anytls(_)).then_some("listener-anytls")
    }
    let named = [meow_config::NamedListener {
        name: "anytls-in".into(),
        spec: anytls_spec(),
        port: 23301,
        listen: "0.0.0.0".into(),
        max_connections: 256,
        route_override: None,
        routing_mark: None,
        client_acl: None,
    }];
    let err = meow_api::ensure_listeners_supported(&named, without_anytls)
        .expect_err("anytls listener must fail on a feature-less build");
    assert!(err.to_string().contains("listener-anytls"), "{err}");
    assert_eq!(
        meow_api::ensure_listeners_supported(&named, super::listener_feature_gate).is_ok(),
        cfg!(feature = "listener-anytls")
    );
}

#[cfg(target_os = "windows")]
#[test]
fn service_startup_error_is_flushed_before_ready() {
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("meow");
    let log_dir = temp.path().join("logs");
    let mmdb_path = temp.path().join("Country.mmdb");
    let config_path = temp.path().join("test.yaml");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(&mmdb_path, b"not a maxmind database").unwrap();
    let yaml_mmdb_path = mmdb_path.to_string_lossy().replace('\\', "/");
    std::fs::write(
        &config_path,
        format!(
            "mixed-port: 17890\nmode: rule\ngeodata:\n  mmdb-path: '{yaml_mmdb_path}'\nrules:\n  - GEOIP,CN,DIRECT\n"
        ),
    )
    .unwrap();

    let args = Args::try_parse_from(vec![
        OsString::from("meow"),
        OsString::from("-f"),
        config_path.as_os_str().to_os_string(),
        OsString::from("-d"),
        home.as_os_str().to_os_string(),
    ])
    .unwrap();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::clone(&ready);

    let result = run_application(
        args,
        &LogTarget::WindowsService(log_dir.clone()),
        ShutdownSignal::WindowsService(shutdown_rx),
        Some(Box::new(move || {
            ready_flag.store(true, Ordering::Release);
            Ok(())
        })),
    );
    assert!(result.is_err());
    assert!(!ready.load(Ordering::Acquire));

    let log_path = std::fs::read_dir(&log_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "log"))
        .expect("service log file");
    let log = std::fs::read_to_string(log_path).unwrap();
    assert!(log.contains("meow-rs stopped with an error"), "{log}");
    assert!(log.contains("Failed to load GeoIP database"), "{log}");
    assert!(log.contains("GEOIP,CN,DIRECT"), "{log}");
}

/// #625: initial TUN startup vs. `PUT /configs` — the Ready arm must
/// only publish while the committed config still wants this exact
/// generation, and startup failures must roll back committed
/// `tun.enable`.
#[cfg(feature = "listener-tun")]
mod tun_startup {
    use crate::{publish_tun_if_committed, rollback_tun_enable};
    use meow_common::DnsMode;
    use meow_config::raw::RawConfig;
    use meow_dns::Resolver;
    use meow_trie::DomainTrie;
    use meow_tunnel::{TunHandle, Tunnel};
    use parking_lot::RwLock;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    fn test_tunnel() -> Tunnel {
        Tunnel::new(Arc::new(Resolver::new(
            vec!["8.8.8.8:53".parse().unwrap()],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        )))
    }

    fn raw_with_tun(yaml: &str) -> Arc<RwLock<RawConfig>> {
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
        Arc::new(RwLock::new(raw))
    }

    fn startup_tun(raw: &RwLock<RawConfig>) -> meow_config::TunConfig {
        let guard = raw.read();
        meow_config::parse_tun_config(
            guard.tun.as_ref(),
            guard.max_connections,
            guard.fake_ip_range(),
        )
        .unwrap()
    }

    /// A pending listener task plus a drop signal proving teardown.
    fn pending_handle() -> (TunHandle, tokio::sync::oneshot::Receiver<()>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = TunHandle {
            task: tokio::spawn(async move {
                let _tx = tx;
                std::future::pending::<()>().await;
            }),
            owner: meow_tunnel::TunOwner::TopLevel,
            core_done: None,
            udp_flows: Arc::new(AtomicUsize::new(0)),
        };
        (handle, rx)
    }

    #[tokio::test]
    async fn publishes_when_committed_config_is_unchanged() {
        let tunnel = test_tunnel();
        let raw = raw_with_tun("tun:\n  enable: true\n  mtu: 1500\n");
        let startup = startup_tun(&raw);
        let (handle, _drop_rx) = pending_handle();

        publish_tun_if_committed(&tunnel, &raw, &startup, handle).await;
        assert!(tunnel.has_tun(), "matching committed config → stored");

        tunnel.stop_tun().await;
    }

    #[tokio::test]
    async fn tears_down_when_committed_disabled_tun() {
        let tunnel = test_tunnel();
        // The PUT committed `enable: false` while startup was pending.
        let raw = raw_with_tun("tun:\n  enable: false\n");
        let startup = meow_config::TunConfig {
            enable: true,
            ..meow_config::TunConfig::default()
        };
        let (handle, mut drop_rx) = pending_handle();

        publish_tun_if_committed(&tunnel, &raw, &startup, handle).await;
        // Assert !has_tun first — under a regression to unconditional
        // store this fails instead of hanging on the channel.
        assert!(!tunnel.has_tun(), "stale generation must not publish");
        // Teardown awaited the task → its drop guard already fired.
        assert!(
            matches!(
                drop_rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            ),
            "stale task was aborted"
        );
    }

    #[tokio::test]
    async fn tears_down_when_committed_tun_changed() {
        let tunnel = test_tunnel();
        // The PUT committed a different `tun:` section and installed
        // its own generation — the stale startup handle must die
        // without evicting the stored successor.
        let raw = raw_with_tun("tun:\n  enable: true\n  mtu: 9000\n");
        let (successor, mut keep_rx) = pending_handle();
        tunnel.set_tun_handle(successor).await;

        let startup = meow_config::TunConfig {
            enable: true,
            mtu: 1500,
            ..meow_config::TunConfig::default()
        };
        let (stale, _stale_rx) = pending_handle();

        publish_tun_if_committed(&tunnel, &raw, &startup, stale).await;
        assert!(
            tunnel.has_tun(),
            "successor installed by the PUT must survive"
        );
        // The successor's task must still own its drop guard —
        // `Empty` (alive, unsent) proves it wasn't aborted; under the
        // old unconditional-store path the stale handle would have
        // replaced and killed it (`Closed`).
        assert!(
            matches!(
                keep_rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "stored successor must not be torn down"
        );

        tunnel.stop_tun().await;
    }

    #[tokio::test]
    async fn tears_down_when_tun_section_removed() {
        let tunnel = test_tunnel();
        // Committed config dropped the `tun:` key entirely.
        let raw = raw_with_tun("mixed-port: 7890\n");
        let startup = meow_config::TunConfig::default();
        let (handle, _rx) = pending_handle();

        publish_tun_if_committed(&tunnel, &raw, &startup, handle).await;
        assert!(!tunnel.has_tun());
    }

    #[tokio::test]
    async fn startup_failure_rolls_back_committed_enable() {
        let tunnel = test_tunnel();
        let raw = raw_with_tun("tun:\n  enable: true\n  mtu: 1500\n");
        rollback_tun_enable(&tunnel, &raw).await;
        assert!(!raw.read().tun.as_ref().unwrap().enable);
    }

    #[tokio::test]
    async fn rollback_is_noop_without_tun_section() {
        let tunnel = test_tunnel();
        let raw = raw_with_tun("mixed-port: 7890\n");
        rollback_tun_enable(&tunnel, &raw).await;
        assert!(raw.read().tun.is_none());
    }

    /// #625 mirror: a sibling PUT that installed its own listener
    /// during our bring-up owns the committed config — our startup
    /// failure must not flip its `enable` off under a live device.
    #[tokio::test]
    async fn rollback_skipped_while_sibling_listener_is_live() {
        let tunnel = test_tunnel();
        let raw = raw_with_tun("tun:\n  enable: true\n  mtu: 9000\n");
        let (successor, _keep) = pending_handle();
        tunnel.set_tun_handle(successor).await;

        rollback_tun_enable(&tunnel, &raw).await;
        assert!(
            raw.read().tun.as_ref().unwrap().enable,
            "sibling-owned committed config must not be clobbered"
        );
        assert!(tunnel.has_tun());

        tunnel.stop_tun().await;
    }

    /// A handle whose task already exited — the listener sent Ready
    /// then died before publish could store it.
    fn finished_handle() -> TunHandle {
        TunHandle {
            task: tokio::spawn(async {}),
            owner: meow_tunnel::TunOwner::TopLevel,
            core_done: None,
            udp_flows: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Storing a dead handle would commit `enable: true` over nothing
    /// running and stick (a same-config PUT early-returns) — treat it
    /// as a startup failure instead.
    #[tokio::test]
    async fn dead_ready_handle_rolls_back_instead_of_storing() {
        let tunnel = test_tunnel();
        let raw = raw_with_tun("tun:\n  enable: true\n  mtu: 1500\n");
        let startup = startup_tun(&raw);

        // Let the task actually reap before publish observes it.
        let handle = finished_handle();
        for _ in 0..100 {
            if handle.task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(handle.task.is_finished());

        publish_tun_if_committed(&tunnel, &raw, &startup, handle).await;
        assert!(!tunnel.has_tun(), "dead handle must not be stored");
        assert!(
            !raw.read().tun.as_ref().unwrap().enable,
            "dead-before-publish is a startup failure → rolled back"
        );
    }

    /// Dead gen-A + live sibling B (a same-config PUT that respawned):
    /// A must not evict B, and rollback must skip B's committed
    /// enable.
    #[tokio::test]
    async fn dead_ready_handle_preserves_live_sibling() {
        let tunnel = test_tunnel();
        let raw = raw_with_tun("tun:\n  enable: true\n  mtu: 1500\n");
        let startup = startup_tun(&raw);
        let (successor, mut keep_rx) = pending_handle();
        tunnel.set_tun_handle(successor).await;

        let stale = finished_handle();
        for _ in 0..100 {
            if stale.task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }

        publish_tun_if_committed(&tunnel, &raw, &startup, stale).await;
        assert!(tunnel.has_tun(), "live sibling must survive");
        assert!(
            matches!(
                keep_rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "sibling task still owns its guard"
        );
        assert!(
            raw.read().tun.as_ref().unwrap().enable,
            "sibling's committed enable stays true"
        );

        tunnel.stop_tun().await;
    }
}

/// #695: the global-route binding is installed from the raw config,
/// ahead of the build's first dial, only for an enabled TUN in global
/// route scope (`auto-route` unset, `true` or `global`) — TUN-off and
/// fake-IP startups never touch the process-global registry.
#[cfg(all(
    feature = "listener-tun",
    any(target_os = "linux", target_os = "macos")
))]
mod early_outbound_binding {
    use crate::preinstall_global_route_binding;
    use meow_config::raw::RawConfig;

    /// Loopback exists on every host.
    const LO: &str = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };

    /// Parse `yaml` with `LO` standing in for the loopback interface.
    fn raw(yaml: &str) -> RawConfig {
        meow_config::parse_raw_yaml(&yaml.replace("LO", LO)).unwrap()
    }

    /// One test drives every case because the registry is
    /// process-global; separate `#[test]` fns would race each other.
    #[test]
    fn preinstalls_only_for_global_route_scope() {
        assert!(meow_common::outbound_interface().is_none());

        for yaml in [
            "port: 7890\n",
            "tun:\n  enable: false\n  auto-route: global\n  outbound-interface: LO\n",
            "tun:\n  enable: true\n  auto-route: fake-ip\n  outbound-interface: LO\n",
            "tun:\n  enable: true\n  auto-route: false\n",
            // Rejected later by `build_config`; never pre-installs.
            "tun:\n  enable: true\n  auto-route: bogus\n  outbound-interface: LO\n",
        ] {
            assert!(
                preinstall_global_route_binding(&raw(yaml)).is_none(),
                "{yaml}"
            );
            assert!(meow_common::outbound_interface().is_none(), "{yaml}");
        }

        // A failed early install is not fatal (the listener retries and
        // fails closed) and leaves nothing installed.
        let missing = "tun:\n  enable: true\n  auto-route: global\n  \
                       outbound-interface: no-such-iface-zz9\n";
        assert!(preinstall_global_route_binding(&raw(missing)).is_none());
        assert!(meow_common::outbound_interface().is_none());

        for global in [
            "tun:\n  enable: true\n  outbound-interface: LO\n",
            "tun:\n  enable: true\n  auto-route: true\n  outbound-interface: LO\n",
            "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: LO\n",
        ] {
            let binding = preinstall_global_route_binding(&raw(global))
                .expect("global route scope pre-installs the binding");
            assert_eq!(
                meow_common::outbound_interface().as_deref(),
                Some(LO),
                "{global}"
            );
            drop(binding);
            assert!(meow_common::outbound_interface().is_none(), "{global}");
        }
    }
}

#[cfg(feature = "listener-vless")]
mod vless_test_security {
    use super::*;

    const TEST_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIICpDCCAYwCCQCb2SWxd4NvsjANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAls
b2NhbGhvc3QwHhcNMjYxMTI2MTgyMDEyWhcNMzYxMTIzMTgyMDEyWjAUMRIwEAYD
VQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDM
mkGQMyS/oSU0JO8ETadgzYUmVXB0lPNkwdhRS0nLqrNSW09G/+PhG7Ex0xLAIRH1
HSLJPKs0oL/iVzuPx+L85/cHTISnw7loGVCcgHN/he8G9fWzs8VlJCwxKYOn6A3b
NgZNCFCLS4aNVnFGauWS1MkvNzFqtz2eoLEgHherr5jtV1WlcdpxNl0xHuCesCHI
BF041RO+0DhNTg4tahgVk3IZmSrR8kMCzx1EizBJlqBMJPHqTheFKjenelI3jolB
YFFxR86U8d7iVceAzqBSnJOKPvx+2Y//87COT6TcJzsUg4ALZBp5Ym3yy9IzRlEd
z+Tv3Sd8Y/w9a6bo3ZunAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAEonlDigkFLY
39hLj9jWvUmHpCRXpri+FKf8IEJvHxbn/ImWTdSXCGD0gyYndB3CI3piYU4nKiWz
6puCyLWBw7RVNK/y0s6cAnieNkAJcFWfqXsskt8jqY3Nq2bWtKjJ0gyNG21yZEZg
fQ+/5d2QpD4+fGkrtum8jYZR4gMSV+s5RGs2ayByiMzCisk+VHbjKAVygdqc3Jtq
vQ4fzC+KxHuL0eCq/Bc1AJQ1lcoIEPYYlX5IMI/Kgx7OIgAneG2rswEc9YV0mpH8
iRc/qmfkS4j+cho90gY3guK6sZTvJJzGpNIrN7qeYb+90UZ7vMJ2SOqKE6WRNWaD
+O+0KabQ2oo=
-----END CERTIFICATE-----
"#;
    const TEST_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDMmkGQMyS/oSU0
JO8ETadgzYUmVXB0lPNkwdhRS0nLqrNSW09G/+PhG7Ex0xLAIRH1HSLJPKs0oL/i
VzuPx+L85/cHTISnw7loGVCcgHN/he8G9fWzs8VlJCwxKYOn6A3bNgZNCFCLS4aN
VnFGauWS1MkvNzFqtz2eoLEgHherr5jtV1WlcdpxNl0xHuCesCHIBF041RO+0DhN
Tg4tahgVk3IZmSrR8kMCzx1EizBJlqBMJPHqTheFKjenelI3jolBYFFxR86U8d7i
VceAzqBSnJOKPvx+2Y//87COT6TcJzsUg4ALZBp5Ym3yy9IzRlEdz+Tv3Sd8Y/w9
a6bo3ZunAgMBAAECggEBAMTfZVjwrVqrH5ZWN5tHcVgnSgjBy6ySKsV39ML8k+yi
u1vyuozR6x8PO2h69p7i81mNCIzkkMTaLOkJESnfp529QqjGSxr2rS/qs/Nzci9x
27cx8pNQ1w7kSJWhoapuEu8sw9FZv87ZBIZ5eBPPBkpL7648CJPr8CHz85u4+QPc
AVtPs+cG1nScngnyewoImsv2JEZsqnDzPBejs+qFaUyTspNgaqwhZ2pi/GYRBoV5
buT8PrpjK4ckStlSXBRbgafIYPN+AJaEvU7HCfu66a91w3HbpJdl54/JTCIjm5CW
MPJiMuGUVWQkaQxOrBbk+cMeHY+tp8z+urFPu6UoepECgYEA8SPbZ2rHcS0bKg+P
4KbCWY4WWPyGIo7rqimg576GqfE/PHMgBIC5cxcH38adnEiVqMxZ0JuPKq774j6D
MZhnN+tlnc9hX8MofiK2HxE9G4VVM7bWY/3yR5MNQLoXmpy4uy1QEXzQJw3oo2Qe
bfW6JG6dL0WdzH8KgoM0guhfQdkCgYEA2TX+9c4u3VbZVKkoc4vQ6DvPQJIPCHMu
bD8gwY1ZmtRhRMBlyyIcQ10VRA5WS9OzAnErnWfkIaFGAUXrFcvGHp1RXcTn6g/E
RY40iQQH9GwL4snu5oIBcWEnABurEaOzIejmubI+jt/u5YnPn83XIKv3mHk7QNn/
J9RjxH9D2X8CgYB1CiNWqaQN0YfKvWzm6+mO0AEWxdJQ+a92kufvMzFnUJmRvIsA
xH2+V6JRwbQEA9Ln7+9z6dzuKapF4HOK4d7PbGiQ1PP9J9sChdSBdbuEHQ4CoK6k
L8ClbsFS9j+4onKjHtYq9rqNChotG84NLuRfBHU0WYTCmbK/L/GPzDtX2QKBgQCM
Acz0ndEBZJCzjFGBoPaoKp0dbsf3115t8Ybom3bNYOXNjgJPHA6BsUca1e7z82Ho
ShAl5qhasPxRp8KvCukKJLckrN4btcv6VX4xbwK9nsNOjIDL3bKWZVvhKvRqa0z0
p43I1kaSi28OT3Uf+WsYKSBwDHyQAbQA9VrVdn7CewKBgG9FIFNdD+2RCVknVNXb
0NOIduRdx69nUwfUrm9iE7GMeK02+zhbpiOEOlm40RZbxH3dL98naMNo6HgdoQdw
RcBjFNmTQsDAu5vjXtOw8Yu3NxWfzeLwwaVvVCko8aXUTHqUaPQOfm9HiDXE36cH
1KwIXpEoToqHaITDAs6F5ySk
-----END PRIVATE KEY-----
"#;
    const MISMATCHED_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDUwa45RDHDbXgk
zwtca4bB4kKb+i1gN0DtNCoAAR0udopvL29pbjrn2saThBE+brnC1LNzKV8Pku31
HUHx/xYZCc06Q8s6mPyUb59CDeysErac9ZFRU4CajwkQKQwLjEdAGVizBAbStylA
wdV/gzofthvG4+GGoHqs+HY9fpIUk2YeiQKezSumppVJ2NFuJY1lN+AWh3Tfla0u
R/Br/icsU09qTrwhFVHql1PhNB7yX2ABMhNPDHvfkqIOAhochSF298Gyph1GhM+2
POEJobR/7/kHl1GyRdrQN7gi1jTR+tRIra+egDH9in1QQ/zAg6zX4oUxNxW4Ary6
BPuuT+ZhAgMBAAECggEARMIDSEadvobWWS8AgPHPL0GsPTRxDbNNrFs7Z5z0jVuK
CbzOyMfzCZNOscXwvLiUGD8db45jRmk5tgmqkkbaIWVlifr25w0iM+aPFY3iewnh
MoC6YgoWedzYFPzvA5xmOnT2kYQvoFHJZ0A9e2QxmKYF/BURgazDeLsjm2QYWcVi
Hp59aBQ0sMISkYhRqRtMs9EVLnEOtJVA2w3TIW4q55BtCZ/JeBTDQBbzb+K0FDdr
7+gV44jJqBhRCUswdp3MbCO7Uy1SqBwRWKahVzqtC/EjJXFlEiiTtYbJ0aptRmKU
nvCPJ6+KGK5XC2w5crhYOLBb2iLv75Gm162RQcoVQQKBgQD2RlAr0qYcDUssD4Xv
4/8HqQ8NTGNAbghznRjj58TCcaEndlRv6AKkCNaH1S/q2OFNTC4p3TC9wxFq8IBW
qW4mliZF/roTp/UKaLhqvFt4d+OOt6aMxN5/1btzYn+A6nsgvfvXK/NL6IIz1UdL
ViB9eSoBL43P8/1o+WMMPZBpJQKBgQDdKIUVLtvSq2fYMKruesOtoeKcWygnzhba
UZ9uL/y2m+gaxxntj2UF6Y8NnsYHcIYlLxeqENdHvvoSA2WB3lh0QV3LS8YQCEPA
N7aGq09ebFfZMLOUS5CSvvzhfQk26ovlnIVKyU00HMNACAaLnt8ECcRnEIS+v8ue
lA0cRC35jQKBgQC7noWlXS2/YUFLp+faAlBgfaNB9lgG1c0KhzxXJFL576decP+S
4aZhYXpOsVN4DxJV2RuyORjQ+LNkTST44MtSCkHOQWlxYBuGepFEf4sQFAYAzFjO
FY2Mxj+wf/GzPO/g2dvq6UjJI7FN28Yc1tiZvp0JmjjnnHIKbzPON3i1IQKBgDj2
ZtC98QCiBW05m80w8ZWXTLbZA8681kYFH/tRgNXH8lBzV8pIVMzhC2eGrZrc8LBD
IOU80TY5ik95cHuyuTW4YGAsdCdM+aZYszqchSTc4wOd96MKk4I4jwnFGsp6Pu41
El/g2XHCtseXSZhMo0R2/49MQeSfoeKGX5oYNX9BAoGAG2DQq8VDDoaVy/QCwZXN
jRMlyTkbj09s3i2Q2JPa8CRfrv6QXcNWSTzqED7HSA/wpBS/3lxdSjBSgrP2Mi2Q
aR7y+yjHyFyl4TjohXNY2MEKAUK50TAcxkI02AVD5kLv0NkcrxCELt8ILHA2/o1R
ebe3y+ZRTVQVKhyaC1jbQ5c=
-----END PRIVATE KEY-----
"#;

    fn pem_block(pem: &str) -> String {
        pem.lines().map(|line| format!("      {line}\n")).collect()
    }

    fn tls_listener_yaml(cert: &str, key: &str) -> String {
        format!(
            "listeners:\n  - name: vision-in\n    type: vless\n    port: 0\n    certificate: |\n{}    private-key: |\n{}    users:\n      - username: alice\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n",
            pem_block(cert),
            pem_block(key)
        )
    }

    async fn config_from_yaml(yaml: &str) -> meow_config::Config {
        let raw = meow_config::parse_raw_yaml(yaml).unwrap();
        meow_config::build_config(raw, None).await.unwrap()
    }

    #[tokio::test]
    async fn test_mode_vless_validation_accepts_a_matching_cert_pair() {
        let config = config_from_yaml(&tls_listener_yaml(TEST_CERT, TEST_KEY)).await;
        ensure_listener_construction_valid(&config).unwrap();
    }

    #[tokio::test]
    async fn test_mode_vless_validation_rejects_a_mismatched_key() {
        let config = config_from_yaml(&tls_listener_yaml(TEST_CERT, MISMATCHED_KEY)).await;
        let err = ensure_listener_construction_valid(&config).unwrap_err();
        assert!(err.to_string().contains("invalid vless security"), "{err}");
    }

    #[tokio::test]
    async fn test_mode_vless_validation_rejects_missing_cert_files() {
        let yaml = "listeners:\n  - name: vision-in\n    type: vless\n    port: 0\n    certificate: missing-vless-cert.pem\n    private-key: missing-vless-key.pem\n    users:\n      - username: alice\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n";
        let config = config_from_yaml(yaml).await;
        assert!(ensure_listener_construction_valid(&config).is_err());
    }

    #[tokio::test]
    async fn test_mode_vless_validation_accepts_reality_and_rejects_short_id_overflow() {
        let valid = "listeners:\n  - name: vision-in\n    type: vless\n    port: 0\n    reality-config:\n      dest: \"localhost:443\"\n      private-key: \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo\"\n      short-id: [\"0123456789abcdef\"]\n      server-names: [\"localhost\"]\n    users:\n      - username: alice\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n";
        let config = config_from_yaml(valid).await;
        ensure_listener_construction_valid(&config).unwrap();

        let ids = (0..65)
            .map(|i| format!("\"{i:015x}1\""))
            .collect::<Vec<_>>()
            .join(", ");
        let overflow = valid.replace(
            "\"0123456789abcdef\"",
            &format!("\"0123456789abcdef\", {ids}"),
        );
        // Config parsing itself rejects the overflow, so the runtime
        // validation layer can never observe it through the load path.
        let raw = meow_config::parse_raw_yaml(&overflow).unwrap();
        let Err(err) = meow_config::build_config(raw, None).await else {
            panic!("65 short ids must be rejected at config build time");
        };
        assert!(err.to_string().contains("at most 64 entries"), "{err}");
    }
}
