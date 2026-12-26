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
    names
        .iter()
        .find_map(|name| env::var(name).ok().filter(|value| !value.trim().is_empty()))
}

fn is_cross_compiler(linker: &str) -> bool {
    let Some(name) = Path::new(linker).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    // Accept versioned drivers such as aarch64-linux-gnu-gcc-13. A bare
    // clang may get its target from rustc link flags that do not reach us.
    let name = match name.rsplit_once('-') {
        Some((driver, version)) if version.starts_with(|c: char| c.is_ascii_digit()) => driver,
        _ => name,
    };
    matches!(name.rsplit_once('-'), Some((_, "cc" | "gcc" | "clang")))
}

fn compiler(os: &str, cross: bool) -> String {
    if let Some(cc) = setting("CC") {
        return cc;
    }
    if !cross || os == "macos" {
        return "cc".into();
    }
    // Cargo exports the configured target linker here. Only compiler
    // drivers can also build our C files, not a bare ld or rust-lld.
    println!("cargo:rerun-if-env-changed=RUSTC_LINKER");
    if let Ok(linker) = env::var("RUSTC_LINKER") {
        if is_cross_compiler(&linker) {
            return linker;
        }
    }
    let target = env::var("TARGET").unwrap().replace('-', "_");
    panic!("set CC_{target} to the target C compiler or use cargo zigbuild");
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
    if !matches!(os.as_str(), "linux" | "macos")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("ohos")
    {
        return;
    }
    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-changed=src/bridge.c");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let cross = env::var("HOST").unwrap() != env::var("TARGET").unwrap();
    let cc = compiler(&os, cross);
    let flags = setting("CFLAGS").unwrap_or_default();
    let mut archive = tool(&setting("AR").unwrap_or_else(|| "ar".into()));
    let release = env::var("PROFILE").unwrap() == "release";
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let library = out.join("libmeow_quickjs.a");
    if library.exists() {
        std::fs::remove_file(&library).unwrap();
    }
    archive.arg("crs").arg(library);
    for source in [
        "vendor/libregexp.c",
        "vendor/libunicode.c",
        "vendor/dtoa.c",
        "src/bridge.c",
    ] {
        let object = out
            .join(Path::new(source).file_stem().unwrap())
            .with_extension("o");
        let mut compiler = tool(&cc);
        if os == "macos" && cross {
            compiler.args(["-arch", if arch == "aarch64" { "arm64" } else { &arch }]);
        }
        compiler.args([
            "-std=gnu11",
            "-D_GNU_SOURCE",
            // A hook has a single private VM. Omit the Atomics wait queue
            // and the 64-bit libatomic operations on 32-bit routers.
            "-D__STDC_NO_ATOMICS__=1",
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
    if os == "linux" {
        println!("cargo:rustc-link-lib=m");
    }
}
