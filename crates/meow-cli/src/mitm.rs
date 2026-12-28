//! Keep the signing key in the local kernel. Only a public PEM reaches OS tools.
use anyhow::{ensure, Context, Result};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(clap::Args)]
pub struct Args {
    /// Match the daemon's -d directory for the profile and relative paths
    #[arg(short = 'd', long)]
    directory: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Write ca-p12 and ca-passphrase into the profile, or reuse its existing CA
    Generate,
    /// Save only the public CA as a new PEM file
    Export { file: PathBuf },
    /// Trust this profile's CA for this user (system-wide on Linux)
    Install,
}

#[derive(serde::Deserialize)]
struct Certificate {
    pem: String,
    sha256: String,
    generated: bool,
    #[cfg(any(target_os = "macos", target_os = "linux", windows, all(unix, test)))]
    self_signed: bool,
}

pub fn run(args: Args, profile: &Path, json: bool) -> Result<()> {
    let mut kernel = crate::kernel_command()?;
    if let Some(dir) = args.directory {
        kernel.arg("-d").arg(dir);
    }
    kernel.arg("-f").arg(profile).arg("mitm-ca");
    if matches!(args.action, Action::Generate) {
        kernel.arg("--generate");
    }
    let output = kernel
        .stderr(Stdio::inherit())
        .output()
        .context("cannot start the sibling meow executable")?;
    ensure!(output.status.success(), "MITM CA operation failed");
    let cert: Certificate = serde_json::from_slice(&output.stdout)
        .context("expected a certificate from the sibling meow executable")?;
    ensure!(
        cert.sha256.len() == 64 && cert.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid CA fingerprint"
    );
    let message = match args.action {
        Action::Generate if cert.generated => "Generated MITM CA. Reload the profile to use it.",
        Action::Generate => "Using existing MITM CA.",
        Action::Export { file } => {
            write_pem(&file, &cert.pem).context("export requires a new file")?;
            "Exported public MITM CA."
        }
        Action::Install => {
            install(&cert)?;
            "Installed MITM CA."
        }
    };
    if json {
        crate::print_json(&serde_json::json!({"sha256": cert.sha256, "generated": cert.generated}))
    } else {
        crate::print(&format!("{message}\nSHA-256 {}\n", cert.sha256))
    }
}

fn write_pem(path: &Path, pem: &str) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(pem.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    tmp.persist_noclobber(path)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
fn run_installer(command: &mut Command) -> Result<()> {
    let status = command
        .stdout(Stdio::null())
        .status()
        .context("cannot run CA installer")?;
    ensure!(status.success(), "CA installer exited with {status}");
    Ok(())
}

#[cfg(any(target_os = "macos", windows))]
fn install(cert: &Certificate) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("meow.crt");
    write_pem(&file, &cert.pem)?;
    #[cfg(target_os = "macos")]
    let mut installer = {
        let result = Command::new("/usr/bin/security")
            .args(["default-keychain", "-d", "user"])
            .output()?;
        let keychain = Path::new(
            std::str::from_utf8(&result.stdout)?
                .trim()
                .trim_matches('"'),
        );
        ensure!(
            result.status.success() && keychain.is_absolute(),
            "cannot locate the default user keychain"
        );
        trust_command(cert.self_signed, keychain, &file)
    };
    #[cfg(windows)]
    let mut installer = trust_command(cert.self_signed, &file)?;
    run_installer(&mut installer)
}

#[cfg(target_os = "macos")]
fn trust_command(self_signed: bool, keychain: &Path, file: &Path) -> Command {
    let trust = if self_signed {
        "trustRoot"
    } else {
        "trustAsRoot"
    };
    // Without -k, security only writes the trust setting. The certificate
    // must outlive the temporary PEM for clients to build a chain to it.
    let mut tool = Command::new("/usr/bin/security");
    tool.args(["add-trusted-cert", "-p", "ssl", "-r", trust, "-k"])
        .arg(keychain)
        .arg(file);
    tool
}

#[cfg(windows)]
fn trust_command(self_signed: bool, file: &Path) -> Result<Command> {
    ensure!(
        self_signed,
        "Windows Root installation requires a self-signed CA. Use mitm export FILE for an intermediate CA."
    );
    let system = std::env::var_os("SystemRoot").context("missing SystemRoot")?;
    let mut tool = Command::new(PathBuf::from(system).join("System32/certutil.exe"));
    tool.args(["-user", "-addstore", "Root"]).arg(file);
    Ok(tool)
}

#[cfg(target_os = "linux")]
fn install(cert: &Certificate) -> Result<()> {
    let (dir, mut refresh) = linux_store(Path::new("/"))?;
    install_anchor(cert, &dir, &mut refresh)
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn linux_store(root: &Path) -> Result<(PathBuf, Command)> {
    // Several distributions ship the same updater with different input paths.
    let update = "usr/sbin/update-ca-certificates";
    let extract = "usr/bin/update-ca-trust";
    for (dir, tool) in [
        ("etc/pki/trust/anchors", update),
        ("usr/local/share/ca-certificates", update),
        ("etc/ca-certificates/trust-source/anchors", extract),
        ("etc/pki/ca-trust/source/anchors", extract),
    ] {
        let dir = root.join(dir);
        let program = root.join(tool);
        if dir.is_dir() && program.is_file() {
            let mut command = Command::new(program);
            if tool == extract {
                command.arg("extract");
            }
            return Ok((dir, command));
        }
    }
    anyhow::bail!("unknown Linux trust store, use mitm export FILE")
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn install_anchor(cert: &Certificate, dir: &Path, refresh: &mut Command) -> Result<()> {
    ensure!(
        cert.self_signed,
        "Linux installation requires a self-signed CA. Use mitm export FILE for an intermediate CA."
    );
    // Serialize refresh and rollback with other meow-cli installs.
    let lock = std::fs::File::open(dir)?;
    lock.try_lock().context("locking the system CA directory")?;
    let path = dir.join(format!("meow-{}.crt", cert.sha256));
    if path.try_exists()? {
        ensure!(
            std::fs::symlink_metadata(&path)?.is_file()
                && std::fs::read(&path)? == cert.pem.as_bytes(),
            "unexpected file at {}",
            path.display()
        );
        return run_installer(refresh);
    }
    write_pem(&path, &cert.pem).context("installing a system CA requires administrator access")?;
    if let Err(err) = run_installer(refresh) {
        std::fs::remove_file(&path)
            .with_context(|| format!("{err}. Failed to remove {}", path.display()))?;
        // The updater may have replaced a bundle before a later hook failed.
        if dir.ends_with("usr/local/share/ca-certificates") {
            // Debian's incremental updater can leave symlinks for deleted local anchors.
            refresh.arg("--fresh");
        }
        run_installer(refresh)
            .with_context(|| format!("{err}. Failed to refresh after rollback"))?;
        return Err(err);
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn install(_: &Certificate) -> Result<()> {
    anyhow::bail!("use mitm export FILE to install this CA manually")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "macos")]
    fn trust_includes_the_users_keychain_and_tls_policy() {
        let keychain = Path::new("/user keychain/login.keychain-db");
        for (root, trust) in [(true, "trustRoot"), (false, "trustAsRoot")] {
            let tool = trust_command(root, keychain, Path::new("public.crt"));
            assert_eq!(tool.get_program(), "/usr/bin/security");
            assert_eq!(
                tool.get_args().collect::<Vec<_>>(),
                [
                    "add-trusted-cert",
                    "-p",
                    "ssl",
                    "-r",
                    trust,
                    "-k",
                    "/user keychain/login.keychain-db",
                    "public.crt"
                ]
            );
        }
    }

    #[test]
    #[cfg(windows)]
    fn trust_only_puts_a_root_in_the_current_users_root_store() {
        let file = Path::new("public.crt");
        let tool = trust_command(true, file).unwrap();
        assert_eq!(
            tool.get_args().collect::<Vec<_>>(),
            ["-user", "-addstore", "Root", "public.crt"]
        );
        assert!(trust_command(false, file).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn linux_requires_a_matching_updater_and_anchor_directory() {
        for (dir, tool, args) in [
            (
                "usr/local/share/ca-certificates",
                "usr/sbin/update-ca-certificates",
                vec![],
            ),
            (
                "etc/pki/trust/anchors",
                "usr/sbin/update-ca-certificates",
                vec![],
            ),
            (
                "etc/pki/ca-trust/source/anchors",
                "usr/bin/update-ca-trust",
                vec!["extract"],
            ),
            (
                "etc/ca-certificates/trust-source/anchors",
                "usr/bin/update-ca-trust",
                vec!["extract"],
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let program = root.join(tool);
            std::fs::create_dir_all(program.parent().unwrap()).unwrap();
            std::fs::write(&program, "").unwrap();
            assert!(linux_store(root).is_err());
            std::fs::create_dir_all(root.join(dir)).unwrap();
            let (path, command) = linux_store(root).unwrap();
            assert_eq!(path, root.join(dir));
            assert_eq!(command.get_program(), program.as_os_str());
            assert_eq!(command.get_args().collect::<Vec<_>>(), args);
        }
    }

    #[test]
    #[cfg(unix)]
    fn trust_refresh_rolls_back_only_new_anchors_and_allows_retries() {
        let dir = tempfile::tempdir().unwrap();
        let mut cert = Certificate {
            pem: "public CA".into(),
            sha256: "aa".repeat(32),
            generated: false,
            self_signed: false,
        };
        let dir = dir.path().join("usr/local/share/ca-certificates");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("meow-{}.crt", cert.sha256));
        assert!(install_anchor(&cert, &dir, Command::new("/bin/true").arg("refresh")).is_err());
        assert!(!path.exists());
        cert.self_signed = true;
        let refresh =
            |exit| install_anchor(&cert, &dir, Command::new("/bin/sh").args(["-c", exit]));
        let marker = dir.join("cache");
        let mut partial = Command::new("/bin/sh");
        partial
            .current_dir(&dir)
            .args([
                "-c",
                "if test -f \"$1\"; then touch cache; exit 1; else test \"$2\" = --fresh && rm cache; fi",
                "refresh",
            ])
            .arg(&path);
        assert!(install_anchor(&cert, &dir, &mut partial).is_err());
        assert!(!marker.exists());
        assert!(!path.exists());
        refresh("exit 0").unwrap();
        refresh("exit 0").unwrap();
        assert!(refresh("exit 1").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), cert.pem);
        std::fs::write(&path, "unrelated").unwrap();
        assert!(refresh("exit 0").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "unrelated");
    }
}
