use meow_config::{parse_raw_yaml, rebuild_from_raw};

const MITM: &str = r#"mitm:
  ca-p12: "dGVzdA=="
  ca-passphrase: "012345"
  hostname:
    - api.example.org
"#;

#[test]
fn inline_credentials_stay_out_of_debug_and_yaml_diagnostics() {
    let profile = "mitm:\n  ca-p12: archive-value\n  ca-passphrase: private-value\n";
    let raw = parse_raw_yaml(profile).unwrap();
    let debug = format!("{raw:?}");
    assert!(!debug.contains("archive-value") && !debug.contains("private-value"));
    for invalid in ["  ca-passphrase: duplicate", "  hostname: ["] {
        let error = parse_raw_yaml(&format!("{profile}{invalid}")).unwrap_err();
        let diagnostic = format!("{error:#} {error:?}");
        assert!(!diagnostic.contains("archive-value") && !diagnostic.contains("private-value"));
    }
}

#[test]
fn mitm_accepts_legacy_key_and_saves_canonical_key() {
    let raw = parse_raw_yaml(MITM).unwrap();
    assert!(raw.mitm.is_some());
    let legacy = MITM.replacen("mitm:", "surge-mitm:", 1);
    let migrated = parse_raw_yaml(&legacy).unwrap();
    assert_eq!(migrated, raw);
    let saved = serde_saphyr::to_string(&migrated).unwrap();
    assert!(saved.lines().any(|line| line == "mitm:"));
    assert!(!saved.contains("surge-mitm:"));
    assert_eq!(parse_raw_yaml(&saved).unwrap(), raw);
    assert!(parse_raw_yaml(&format!("{MITM}{legacy}")).is_err());
}

#[cfg(not(feature = "surge-module-core"))]
#[test]
fn disabled_build_rejects_enabled_modules() {
    for input in [
        "module: https://unit.test/a",
        "module: |\n  [Module]\n  https://unit.test/a",
    ] {
        let error = parse_raw_yaml(input).unwrap_err();
        assert!(
            error.to_string().contains("surge-module Cargo feature"),
            "{error}"
        );
    }
    for input in [
        MITM,
        "module: [{name: demo, type: file, path: demo.sgmodule}]",
        "script: ['example = type=cron, script-path=example.js']",
    ] {
        let raw = parse_raw_yaml(input).unwrap();
        let error = rebuild_from_raw(&raw).err().unwrap();
        assert!(error.to_string().contains("surge-module Cargo feature"));
    }
}

#[cfg(feature = "surge-module-core")]
mod enabled {
    use super::*;
    use meow_config::{build_config, raw_config_exact_eq, surge_modules};
    use std::fs;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn url_list_preserves_scripts_across_cache_restarts() {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let yaml = format!("module:\n  - {base}/a.sgmodule\n  - {base}/b.sgmodule");
        let pasted = format!("module: |\n  [Module]\n  {base}/a.sgmodule\n  {base}/b.sgmodule");
        assert_eq!(
            parse_raw_yaml(&yaml).unwrap(),
            parse_raw_yaml(&pasted).unwrap()
        );
        let server = tokio::spawn(async move {
            for name in ["a", "b"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut lines = BufReader::new(&mut stream).lines();
                assert!(lines
                    .next_line()
                    .await
                    .unwrap()
                    .unwrap()
                    .contains(&format!("/{name}.sgmodule")));
                while lines
                    .next_line()
                    .await
                    .unwrap()
                    .is_some_and(|line| !line.is_empty())
                {}
                let body = format!("[Script]\n{name} = type=http-request, pattern=^https://, script-path={name}.js\n[MITM]\nhostname = %APPEND% {name}.test");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut raw = parse_raw_yaml(&yaml).unwrap();
        surge_modules::prepare(&mut raw, Some(root.path()))
            .await
            .unwrap()
            .commit()
            .await;
        server.await.unwrap();
        let saved = serde_saphyr::to_string(&raw).unwrap();
        assert!(!saved.contains("script-path") && !saved.contains("url-"));
        let mut restored = parse_raw_yaml(&saved).unwrap();
        assert!(raw_config_exact_eq(&raw, &restored));
        surge_modules::prepare(&mut restored, Some(root.path()))
            .await
            .unwrap();
        for profile in [&raw, &restored] {
            let mut scripts = profile.scripts();
            assert_eq!(scripts.next().unwrap().name, "a");
            assert_eq!(scripts.next().unwrap().name, "b");
            assert!(scripts.next().is_none());
        }
    }

    #[test]
    fn mixed_lists_round_trip_and_bad_urls_identify_the_entry() {
        let yaml = r#"module:
  - https://example.org/first.sgmodule
  - name: Local
    type: file
    path: local.sgmodule
  - https://example.org/last.sgmodule
"#;
        let raw = parse_raw_yaml(yaml).unwrap();
        let saved = serde_saphyr::to_string(&raw).unwrap();
        assert_eq!(parse_raw_yaml(&saved).unwrap(), raw);
        assert_eq!(raw.module.as_ref().unwrap()[1].name(), "Local");
        assert_eq!(
            parse_raw_yaml(&yaml.replace("module:", "surge-modules:")).unwrap(),
            raw
        );
        for (doc, location) in [
            (
                "module:\n  - https://example.org/a\n  - file:///secret",
                "module[1]",
            ),
            (
                "module: |\n  [Module]\n  # comment\n  https://example.org/a https://example.org/b",
                "[Module] line 3",
            ),
            (
                "module: |\n  [Script]\n  name = type=cron,script-path=a.js",
                "[Module]",
            ),
            (
                "module: [{name: feed, type: http, url: 'https://unit.test/m', interval: 18446744073709551615}]",
                "module interval",
            ),
            (
                "script: |\n  [Script]\n  https://example.org/a.sgmodule",
                "script line 2",
            ),
            ("script: |\n  [MITM]\n  hostname = *.test", "script line 1"),
        ] {
            let error = parse_raw_yaml(doc).unwrap_err().to_string();
            assert!(error.contains(location), "{error}");
        }
    }

    #[tokio::test]
    async fn module_and_expanded_script_preserve_duplicates_origins_and_save_boundaries() {
        let yaml = r#"module:
  - name: Demo
    type: inline
    content: |
      #!name=示例模块
      [Script]
      同名 = type=http-request,pattern=^https://,script-path=module.js
script: |
  [Script]
  同名 = type=http-response,pattern=^https:\/\/example\.org\/api\?,script-path=a.js,requires-body=true #!FROM-MODULE:小红书去广告
  同名 = type=http-response,pattern=^https://,script-path=b.js,argument="a # b // c"
"#;
        let config = build_config(parse_raw_yaml(yaml).unwrap(), None)
            .await
            .unwrap();
        let scripts: Vec<_> = config.raw.scripts().collect();
        assert_eq!(scripts.len(), 3);
        assert!(scripts.iter().all(|s| s.name == "同名"));
        assert_eq!(scripts[0].from_module.as_deref(), Some("示例模块"));
        assert_eq!(scripts[1].from_module.as_deref(), Some("小红书去广告"));
        assert_eq!(scripts[1].requires_body, Some(true));
        assert_eq!(
            scripts[1].pattern.as_deref(),
            Some(r"^https:\/\/example\.org\/api\?")
        );
        assert_eq!(scripts[2].from_module, None);
        assert_eq!(scripts[2].options["argument"], "a # b // c");
        let saved = serde_saphyr::to_string(&config.raw).unwrap();
        assert_eq!(saved.matches("module.js").count(), 1);
        assert_eq!(parse_raw_yaml(&saved).unwrap(), config.raw);
        let list = parse_raw_yaml("script:\n  - '同名 = type=cron,script-path=one.js'\n  - '同名 = type=cron,script-path=two.js'").unwrap();
        assert_eq!(
            list.scripts()
                .map(|s| s.script_path.as_str())
                .collect::<Vec<_>>(),
            ["one.js", "two.js"]
        );
    }

    const PROFILE: &str = r#"
module:
  - name: First
    type: inline
    arguments:
      policy: REJECT
    content: |
      #!arguments=policy:DIRECT
      [Rule]
      DOMAIN,first.test,{{{policy}}}
      [MITM]
      hostname = %APPEND% first.test
  - name: Ignored
    enabled: false
    type: file
    path: absent.sgmodule
  - name: Second
    type: inline
    content: |
      [Rule]
      DOMAIN-SUFFIX,first.test,DIRECT
      DEST-PORT,443,REJECT
      PROTOCOL,UDP,DIRECT
rules:
  - MATCH,DIRECT
"#;

    #[tokio::test]
    async fn rule_edits_address_only_visible_base_rules_after_module_prefix() {
        let yaml = PROFILE.replace(
            "  - MATCH,DIRECT",
            "  - '# comment'\n  - DOMAIN,base.test,DIRECT\n  - ''\n  - MATCH,DIRECT",
        );
        let config = build_config(parse_raw_yaml(&yaml).unwrap(), None)
            .await
            .unwrap();
        let count = config.rules.len();
        assert_eq!(count, 6);
        let mut raw = config.raw;
        assert!(raw.base_rule_index(0, count).is_err());
        assert!(raw.base_rule_index(3, count).is_err());
        assert_eq!(raw.base_rule_index(4, count).unwrap(), 1);
        assert_eq!(raw.base_rule_index(5, count).unwrap(), 3);
        assert!(raw.base_rule_index(6, count).is_err());

        raw.strict = Some(false);
        raw.rules.as_mut().unwrap().insert(0, "invalid".into());
        let rebuilt = rebuild_from_raw(&raw).unwrap();
        assert!(raw.base_rule_index(4, rebuilt.rules.len()).is_err());
    }

    #[tokio::test]
    async fn rules_precede_base_in_order_without_polluting_raw_or_warm_rebuilds() {
        let original = parse_raw_yaml(PROFILE).unwrap();
        let config = build_config(original.clone(), None).await.unwrap();
        assert!(raw_config_exact_eq(&original, &config.raw));
        let yaml = serde_saphyr::to_string(&config.raw).unwrap();
        assert_eq!(parse_raw_yaml(&yaml).unwrap(), original);
        assert_eq!(config.raw.rules.as_ref().unwrap(), &["MATCH,DIRECT"]);
        let rebuilt = rebuild_from_raw(&config.raw).unwrap();
        for rules in [&config.rules, &rebuilt.rules] {
            assert_eq!(rules.len(), 5);
            assert_eq!(rules[0].match_domain("first.test"), Some(true));
            assert_eq!(rules[0].adapter(), "REJECT");
            assert_eq!(rules[1].adapter(), "DIRECT");
            assert_eq!(rules[2].payload(), "443");
            assert_eq!(rules[3].payload(), "UDP");
        }
    }

    #[test]
    fn policy_and_syntax_errors_are_strict_even_in_lenient_profiles() {
        for (from, to, expected) in [
            ("policy: REJECT", "policy: Absent", "unknown policy"),
            ("DOMAIN,first.test", "DOMAIN,", "line 3"),
            ("DEST-PORT,443", "DEST-PORT,70000", "line 3"),
            ("name: Second", "name: First", "unique"),
        ] {
            let mut raw = parse_raw_yaml(&PROFILE.replace(from, to)).unwrap();
            raw.strict = Some(false);
            let error = rebuild_from_raw(&raw).err().unwrap();
            assert!(error.to_string().contains(expected), "{error:#}");
            assert!(meow_config::validate_rule_admission_candidate(&raw, None).is_err());
        }
    }

    #[tokio::test]
    async fn file_reload_is_explicit_contained_and_snapshot_based() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("rules.sgmodule");
        let yaml = "module: [{name: test, type: file, path: rules.sgmodule}]";
        fs::write(&file, "[Rule]\nDOMAIN,a.test,REJECT").unwrap();
        let mut raw = parse_raw_yaml(yaml).unwrap();
        surge_modules::prepare(&mut raw, Some(root.path()))
            .await
            .unwrap();
        fs::write(&file, "[Rule]\nDOMAIN,b.test,DIRECT").unwrap();
        assert_eq!(rebuild_from_raw(&raw).unwrap().rules[0].payload(), "a.test");
        surge_modules::prepare(&mut raw, Some(root.path()))
            .await
            .unwrap();
        assert_eq!(rebuild_from_raw(&raw).unwrap().rules[0].payload(), "b.test");

        let child = root.path().join("child");
        fs::create_dir(&child).unwrap();
        let mut escaped =
            parse_raw_yaml(&yaml.replace("rules.sgmodule", "../rules.sgmodule")).unwrap();
        assert!(surge_modules::prepare(&mut escaped, Some(&child))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn http_cache_requires_commit_and_failed_update_keeps_last_good_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let address = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!(
            "module:\n  - name: feed\n    type: http\n    url: http://{}/module\n    interval: 0",
            address.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            for body in [
                "[Rule]\nDOMAIN,valid.test,REJECT",
                "[Rule]\nDOMAIN,valid.test,REJECT",
                "[Rule]\nDOMAIN,b.test,Missing",
            ] {
                let (mut stream, _) = address.accept().await.unwrap();
                let mut lines = BufReader::new(&mut stream).lines();
                while lines
                    .next_line()
                    .await
                    .unwrap()
                    .is_some_and(|line| !line.is_empty())
                {}
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut raw = parse_raw_yaml(&yaml).unwrap();
        let dir = Some(root.path());
        let pending = surge_modules::prepare(&mut raw, dir).await.unwrap();
        assert!(root.path().read_dir().unwrap().next().is_none());
        assert_eq!(
            rebuild_from_raw(&raw).unwrap().rules[0].payload(),
            "valid.test"
        );
        pending.commit().await;
        let original = &raw.module.as_ref().unwrap()[0];
        assert_eq!(original.poll_refresh(), None);
        let cache = fs::read_dir(root.path().join("surge-modules"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        let mut periodic = parse_raw_yaml(&yaml.replace("interval: 0", "interval: 86400")).unwrap();
        surge_modules::prepare(&mut periodic, dir).await.unwrap();
        let refresh = surge_modules::Refresh::poll(&periodic).1.pop().unwrap();
        assert!(refresh
            .download(&mut periodic, dir)
            .await
            .unwrap()
            .is_none());
        assert!(refresh.current(&periodic));
        assert!(!refresh.current(&raw));
        refresh.touch_cache(dir).await.unwrap();
        surge_modules::prepare(&mut periodic, dir).await.unwrap();
        assert!(surge_modules::Refresh::poll(&periodic).1.is_empty());
        let (candidate, pending) = original.download(dir).await.unwrap().unwrap();
        assert!(!candidate.same_generation(original));
        let mut changed = raw.clone();
        changed.module.as_mut().unwrap()[0] = candidate;
        assert!(rebuild_from_raw(&changed).is_err());
        drop(pending);
        server.await.unwrap();
        let mut restarted = parse_raw_yaml(&yaml).unwrap();
        surge_modules::prepare(&mut restarted, dir).await.unwrap();
        assert_eq!(
            rebuild_from_raw(&restarted).unwrap().rules[0].payload(),
            "valid.test"
        );
        assert!(!serde_saphyr::to_string(&restarted)
            .unwrap()
            .contains("valid.test"));
    }
}

#[cfg(feature = "surge-module-core")]
mod certificate {
    use super::MITM;
    use meow_config::surge_modules::mitm_certificate;
    use std::fs;

    #[tokio::test]
    async fn generate_preserves_profile_and_round_trips_through_startup() {
        for original in [
            "\u{feff}---\r\n# keep\r\nmode: rule\r\nrules: ['MATCH,DIRECT']\r\n...\r\n",
            "{\"mode\":\"rule\"}",
            "x-extra: &port 7890\nmixed-port: *port\n# trailing comment",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("test.yaml");
            let file = path.to_str().unwrap();
            fs::write(&path, original).unwrap();
            let (live, hash) = meow_config::load_raw_config_with_hash(file).await.unwrap();
            let baseline = meow_config::DiskConfigBaseline::from_loaded(live.clone(), hash);
            assert!(mitm_certificate(file, false).is_err());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
            let generated = mitm_certificate(file, true).unwrap();
            assert_eq!(generated["generated"], true);
            assert_eq!(generated["self_signed"], true);
            assert_eq!(
                fs::read_to_string(dir.path().join("test.yaml.bak")).unwrap(),
                original
            );
            let saved = fs::read_to_string(&path).unwrap();
            assert!(saved.contains(original.trim_end_matches("...\r\n").trim_start_matches('{')));
            if original.contains("\r\n") {
                assert!(!saved.replace("\r\n", "").contains('\n'));
            }
            let raw = meow_config::load_raw_config(file).await.unwrap();
            let credentials = serde_json::to_value(raw.mitm.as_ref().unwrap()).unwrap();
            let p12 = credentials["ca-p12"].as_str().unwrap();
            let passphrase = credentials["ca-passphrase"].as_str().unwrap();
            assert!(!p12.is_empty() && !passphrase.is_empty());
            for output in [generated.to_string(), format!("{raw:?}")] {
                assert!(!output.contains(p12) && !output.contains(passphrase));
            }
            meow_config::load_config(file).await.unwrap();
            let existing = mitm_certificate(file, true).unwrap();
            assert_eq!(existing["generated"], false);
            assert_eq!(generated["pem"], existing["pem"]);
            assert_eq!(existing, mitm_certificate(file, false).unwrap());
            assert!(fs::read_to_string(&path).unwrap() == saved);
            assert!(!dir.path().join("private").exists());

            // The daemon may save its pre-generation snapshot before the user reloads.
            meow_config::persist_raw_config_async(file, &live, &baseline)
                .await
                .unwrap();
            let serialized = fs::read_to_string(&path).unwrap();
            meow_config::load_config_from_str(&serialized)
                .await
                .unwrap();
            assert_eq!(meow_config::load_raw_config(file).await.unwrap(), raw);
            assert_eq!(existing, mitm_certificate(file, false).unwrap());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                for private in [path, dir.path().join("test.yaml.bak")] {
                    assert_eq!(
                        fs::metadata(private).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                }
            }
        }
    }

    #[test]
    fn generate_can_fill_an_empty_or_hostname_only_section() {
        for yaml in [
            "",
            "# profile defaults",
            "---\n...\n",
            "  mode: rule\n",
            "mitm: # empty\n",
            "mitm: null\n",
            "'mitm': {}\n",
            "{\"mitm\":{\"hostname\":[\"api.example.org\"]}}",
            "mitm: &scope\n  hostname: [api.example.org]\n",
            "surge-mitm: # scope\n    hostname: [api.example.org]\n",
            "mitm: {}\n",
            "mitm: {hostname: [api.example.org]}\n",
            "# profile\n{mode: rule}\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("test.yaml");
            fs::write(&path, yaml).unwrap();
            let result = mitm_certificate(path.to_str().unwrap(), true).unwrap();
            assert_eq!(result["generated"], true);
            let edited = fs::read_to_string(path).unwrap();
            if yaml.starts_with("surge-mitm") {
                assert!(edited.contains("surge-mitm: # scope"));
                assert!(edited.contains("    hostname: [api.example.org]"));
            }
        }
    }

    #[test]
    fn generate_never_rotates_a_broken_inline_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.yaml");
        let file = path.to_str().unwrap();
        fs::write(&path, "{}").unwrap();
        mitm_certificate(file, true).unwrap();
        let mut profile: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for (field, value) in [
            ("ca-passphrase", "incorrect-secret"),
            ("ca-passphrase", ""),
            ("ca-p12", "invalid-base64!"),
            ("ca-p12", ""),
        ] {
            let original = profile["mitm"][field].take();
            profile["mitm"][field] = value.into();
            let invalid = profile.to_string();
            fs::write(&path, &invalid).unwrap();
            for generate in [true, false] {
                let err = mitm_certificate(file, generate).unwrap_err();
                assert!(value.is_empty() || !format!("{err:#}").contains(value));
            }
            assert!(fs::read_to_string(&path).unwrap() == invalid);
            profile["mitm"][field] = original;
        }
        assert_eq!(
            fs::read_to_string(dir.path().join("test.yaml.bak")).unwrap(),
            "{}"
        );
    }

    #[test]
    fn incomplete_credentials_and_invalid_profiles_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.yaml");
        for invalid in [
            "mode: [".to_string(),
            "mitm: true".to_string(),
            "other: &scope {hostname: [test.example]}\nmitm: *scope\n".to_string(),
            "mitm: {upstream-ca-file: missing.pem}".to_string(),
            "mitm: {ca-p12: dGVzdA==}".to_string(),
            "mitm: {ca-passphrase: test}".to_string(),
            "mitm: {ca-p12-file: ca.p12, ca-passphrase-file: ca.pass}".to_string(),
            MITM.replace("ca-p12:", "ca-p12: invalid\n  ca-p12:"),
        ] {
            fs::write(&path, &invalid).unwrap();
            assert!(mitm_certificate(path.to_str().unwrap(), true).is_err());
            assert!(!dir.path().join("test.yaml.bak").exists());
            assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
        }
    }
}
