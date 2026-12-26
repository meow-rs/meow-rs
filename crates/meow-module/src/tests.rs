use super::*;

#[test]
fn scripts_preserve_order_names_and_escaped_patterns() {
    let module = parse(r#"#!arguments=site:demo.test
[Script]
probe = type=http-request, pattern=https:\/\/demo\.test\/api\/\d{2,4},requires-body=1,max-size=0,debug=1,script-path=https://{{{site}}}/a.js
[MITM]
hostname = %APPEND% {{{site}}}
[Script]
#!REQUIREMENT SYSTEM=='iOS' only-ios = type=cron,script-path=ios.js
probe = type=http-response, pattern=^https://,script-path=b.js,argument="a=1,b=2"
"#, &BTreeMap::new(), "macos").unwrap();
    let [first, second] = module.scripts.as_slice() else {
        panic!("expected two declarations")
    };
    assert_eq!(first.line, 3);
    assert_eq!(first.name, second.name);
    assert_eq!(first.kind, "http-request");
    assert_eq!(
        first.pattern.as_deref(),
        Some(r"https:\/\/demo\.test\/api\/\d{2,4}")
    );
    assert_eq!(first.script_path, "https://demo.test/a.js");
    assert_eq!(first.requires_body, Some(true));
    assert_eq!(first.max_size, Some(0));
    assert_eq!(first.debug, Some(true));
    assert_eq!(second.kind, "http-response");
    assert_eq!(second.options["argument"], "a=1,b=2");
    assert_eq!(module.https[0].value, "hostname = %APPEND% demo.test");
}

#[test]
fn system_lists_and_quoted_options_preserve_platform_and_regex_semantics() {
    let text = r#"#!system=iOS, mac
[Script]
hook = type=http-request,pattern="^https://x\.test/\d+",argument="{\"a\":\"a # b\",\"n\":1}",script-path="dir\\hook.js" # comment
"#;
    for os in ["macos", "ios"] {
        let parsed = parse(text, &BTreeMap::new(), os).unwrap();
        let script = &parsed.scripts[0];
        assert_eq!(script.pattern.as_deref(), Some(r"^https://x\.test/\d+"));
        assert_eq!(script.options["argument"], r##"{"a":"a # b","n":1}"##);
        assert_eq!(script.script_path, r"dir\hook.js");
    }
    assert!(
        parse(text, &BTreeMap::new(), "tvos")
            .unwrap()
            .platform_mismatch
    );
}

#[test]
fn header_parameters_and_quoted_markers_survive_inline_comments() {
    let text = r#"[Header Rewrite]
.* header-add Accept text/html; q=0.9 ; comment
.* header-add X-Label "a # b ; c // d" # comment
"#;
    let module = parse(text, &BTreeMap::new(), "macos").unwrap();
    assert_eq!(
        module.https[0].value,
        ".* header-add Accept text/html; q=0.9"
    );
    assert_eq!(
        module.https[1].value,
        r#".* header-add X-Label "a # b ; c // d""#
    );
}

#[test]
fn broken_script_declarations_report_the_source_line() {
    for line in [
        "name = type=http-request,script-path=a.js",
        "name = type=cron,script-path=a.js,debug=2",
        "name = type=cron,script-path=a.js,type=event",
        "name = type=http-request,pattern=^https://",
    ] {
        let err = parse(&format!("[Script]\n{line}"), &BTreeMap::new(), "macos").unwrap_err();
        assert!(format!("{err:#}").contains("line 2"));
    }
}

#[test]
fn metadata_arguments_and_sections_keep_original_locations() {
    let text =
        "\u{feff}#!name=Demo\r\n#!desc=测试\r\n#!arguments=host:example.org,policy:DIRECT\r\n\
        [MITM]\r\nhostname = %APPEND% example.org\r\n[Rule]\r\n\
        DOMAIN,{{{host}}},{{{policy}}} // comment\r\n[Panel]\r\nignored\r\n";
    let args = BTreeMap::from([("policy".into(), "Proxy A".into())]);
    let parsed = parse(text, &args, "macos").unwrap();
    assert_eq!(parsed.metadata["name"], "Demo");
    assert_eq!(parsed.metadata["desc"], "测试");
    assert_eq!(parsed.ignored_sections, [(8, "Panel".into())]);
    assert_eq!(parsed.https[0].line, 5);
    assert_eq!(parsed.https[0].value, "hostname = %APPEND% example.org");
    assert_eq!(parsed.rules.len(), 1);
    assert_eq!(parsed.rules[0].line, 7);
    assert_eq!(parsed.rules[0].translated, "DOMAIN,example.org,Proxy A");
}

#[test]
fn linux_module_and_script_requirements_match_the_runtime_system() {
    let text = r#"#!system=Linux
[Script]
#!REQUIREMENT SYSTEM=='Linux' active = type=http-request,pattern=.,script-path=a.js
#!REQUIREMENT SYSTEM!='Linux' other = type=http-response,pattern=.,script-path=b.js
"#;
    let linux = parse(text, &BTreeMap::new(), "linux").unwrap();
    assert_eq!(linux.scripts.len(), 1);
    assert_eq!(linux.scripts[0].name, "active");
    let mac = parse(text, &BTreeMap::new(), "macos").unwrap();
    assert!(mac.platform_mismatch && mac.scripts.is_empty());
}

#[test]
fn platform_and_both_line_requirement_forms() {
    let text = "#!system=mac\n#!requirement=SYSTEM == 'macOS'\n[Rule]\n\
        #!REQUIREMENT SYSTEM=='iOS' DOMAIN,a.test,REJECT\n\
        #!REQUIREMENT \"SYSTEM != 'tvOS'\" DEST-PORT,443,Proxy\n\
        PROTOCOL,UDP,REJECT //!REQUIREMENT SYSTEM=='macOS'\n\
        DOMAIN,b.test,DIRECT #!REQUIREMENT SYSTEM=='iOS'\n";
    let mac = parse(text, &BTreeMap::new(), "macos").unwrap();
    assert_eq!(mac.rules.len(), 2);
    assert_eq!(mac.rules[0].translated, "DST-PORT,443,Proxy");
    assert_eq!(mac.rules[1].translated, "NETWORK,UDP,REJECT");
    let ios = parse(text, &BTreeMap::new(), "ios").unwrap();
    assert!(ios.platform_mismatch && ios.rules.is_empty());
}

#[test]
fn ports_addresses_and_modifiers() {
    for (rule, translated) in [
        ("SRC-IP,::1,DIRECT", "SRC-IP-CIDR,::1/128,DIRECT"),
        ("SRC-IP,10.0.0.0/8,DIRECT", "SRC-IP-CIDR,10.0.0.0/8,DIRECT"),
        (
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
        ),
        ("DEST-PORT,>443,DIRECT", "DST-PORT,444-65535,DIRECT"),
        ("IN-PORT,<=1024,DIRECT", "IN-PORT,0-1024,DIRECT"),
        ("SRC-PORT,>=5000,DIRECT", "SRC-PORT,5000-65535,DIRECT"),
    ] {
        assert_eq!(translate(rule).unwrap(), translated);
    }
}

#[test]
fn ambiguous_rules_and_unsupported_requirements_are_errors() {
    for rule in [
        "DOMAIN,,DIRECT",
        "DOMAIN,x.test,REJECT,pre-matching",
        "DOMAIN,x.test,REJECT,extended-matching",
        "FINAL,DIRECT",
        "DOMAIN,{{{absent}}},REJECT",
        "DOMAIN,{{{bad,REJECT",
        "PROTOCOL,QUIC,DIRECT",
        "SRC-PORT,>65535,DIRECT",
        "IN-PORT,<0,DIRECT",
        "DOMAIN,x.test,REJECT #!REQUIREMENT CORE_VERSION>19",
    ] {
        let error = parse(&format!("[Rule]\n{rule}"), &BTreeMap::new(), "ios").unwrap_err();
        assert!(format!("{error:#}").contains("line 2"), "{rule}");
    }
    for bad in [
        "",
        "html",
        "#!name=A",
        "#!requirement=CORE_VERSION>=20\n[Rule]",
        "[Rule",
        "#!arguments=a:b,a:c\n[Rule]",
        "#!arguments=a:1\n[Rule]\nDOMAIN,{{{A}}},DIRECT",
    ] {
        assert!(parse(bad, &BTreeMap::new(), "macos").is_err(), "{bad}");
    }
}

#[test]
fn bounds_and_arguments_cannot_inject_extra_lines() {
    let text = "#!arguments=x\n[Rule]\nDOMAIN,{{{x}}}{{{x}}},DIRECT";
    for value in ["a\nDOMAIN,x,DIRECT".to_owned(), "z".repeat(MAX_LINE)] {
        let arguments = BTreeMap::from([("x".to_owned(), value)]);
        assert!(parse(text, &arguments, "ios").is_err());
    }
    assert!(parse(&"x".repeat(MAX_BYTES + 1), &BTreeMap::new(), "ios").is_err());
}
