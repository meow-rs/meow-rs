use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

// Follow the target-qualified variables used by cargo-zigbuild and the
// workspace's musl builds. Never pass toolchain settings through a shell.
fn setting(key: &str) -> Option<String> {
    let target = env::var("TARGET").unwrap();
    let kind = if target == env::var("HOST").unwrap() {
        "HOST"
    } else {
        "TARGET"
    };
    let names = [
        format!("{key}_{target}"),
        format!("{key}_{}", target.replace('-', "_")),
        format!("{kind}_{key}"),
        key.to_owned(),
    ];
    for name in &names {
        println!("cargo:rerun-if-env-changed={name}");
    }
    names.iter().find_map(|name| env::var(name).ok())
}

fn tool(value: &str) -> Command {
    if Path::new(value).is_file() {
        return Command::new(value);
    }
    let mut words = value.split_whitespace();
    let mut command = Command::new(words.next().expect("empty build tool"));
    command.args(words);
    command
}

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(status.success(), "{command:?} failed with {status}");
}

fn main() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    if !matches!(os.as_str(), "linux" | "macos") {
        return;
    }
    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-changed=src/bridge.c");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let cc = setting("CC").unwrap_or_else(|| "cc".into());
    let flags = setting("CFLAGS").unwrap_or_default();
    let mut archive = tool(&setting("AR").unwrap_or_else(|| "ar".into()));
    let release = env::var("PROFILE").unwrap() == "release";
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    archive.arg("crs").arg(out.join("libmeow_quickjs.a"));
    for source in [
        "vendor/quickjs.c",
        "vendor/libregexp.c",
        "vendor/libunicode.c",
        "vendor/dtoa.c",
        "src/bridge.c",
    ] {
        let object = out
            .join(Path::new(source).file_stem().unwrap())
            .with_extension("o");
        let mut compiler = tool(&cc);
        if os == "macos" {
            compiler.args(["-arch", if arch == "aarch64" { "arm64" } else { &arch }]);
        }
        compiler.args([
            "-std=gnu11",
            "-D_GNU_SOURCE",
            "-fPIC",
            "-fvisibility=hidden",
            "-fwrapv",
            "-Os",
            "-Ivendor",
        ]);
        if release {
            compiler.arg("-DNDEBUG");
        }
        run(compiler
            .args(flags.split_whitespace())
            .args(["-c", source, "-o"])
            .arg(&object));
        archive.arg(object);
    }
    run(&mut archive);
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=meow_quickjs");
    println!("cargo:rustc-link-lib=m");
}
