use super::*;

pub(super) fn handle_subcommand(cmd: &Command, args: &Args) -> Result<()> {
    match cmd {
        #[cfg(feature = "surge-module-core")]
        Command::MitmCa { generate } => {
            anyhow::ensure!(
                args.config_string.is_none(),
                "mitm-ca requires a profile file"
            );
            let result =
                meow_config::surge_modules::mitm_certificate(&args.config_path(), *generate)?;
            println!("{result}");
            Ok(())
        }
        #[cfg(all(
            feature = "surge-module",
            not(target_env = "ohos"),
            any(target_os = "linux", target_os = "macos", target_os = "ios")
        ))]
        Command::ScriptTest { script, input } => {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(meow_config::surge_modules::test_script(script, input))?;
            println!("{result}");
            Ok(())
        }
        #[cfg(target_os = "linux")]
        Command::ArpReply {
            interface,
            sender,
            target_mac,
            target_ip,
        } => meow_app::arp::send(interface, *sender, target_mac, *target_ip),
        Command::Install { config } => {
            if args.config_string.is_some() {
                anyhow::bail!(
                    "--config-string is not supported for `meow install` — a service \
                     unit must point at a file; write the config to a file and pass -f"
                );
            }
            install_service(config.as_deref(), args)
        }
        Command::ConvertRuleset {
            behavior,
            format,
            source,
            target,
        } => convert_ruleset(behavior, format, source, target.as_deref()),
        Command::Uninstall => uninstall_service(),
        Command::Status => service_status(),
        #[cfg(target_os = "windows")]
        Command::RunService => windows_service::dispatch(),
    }
}

/// `meow convert-ruleset <behavior> mrs <source> [<target>]`.
pub(super) fn convert_ruleset(
    behavior: &str,
    format: &str,
    source: &std::path::Path,
    target: Option<&std::path::Path>,
) -> Result<()> {
    use meow_rules::mrs_parser::{UpstreamRuleSetReader, TYPE_DOMAIN, TYPE_IPCIDR};

    if !format.eq_ignore_ascii_case("mrs") {
        anyhow::bail!("convert-ruleset: only the mrs format is read (got `{format}`)");
    }
    let want = match behavior.to_ascii_lowercase().as_str() {
        "domain" => TYPE_DOMAIN,
        "ipcidr" => TYPE_IPCIDR,
        other => {
            anyhow::bail!("convert-ruleset: behavior must be domain or ipcidr (got `{other}`)")
        }
    };
    let target = target.map_or_else(
        || source.with_extension("txt"),
        std::path::Path::to_path_buf,
    );
    // `Path` equality is lexical: `dir/sub/../set.mrs` or a symlink names the
    // source without comparing equal to it, and the final rename would
    // happily replace it (issue #877 review). Where the spelling exists on
    // disk, dev+ino is checked too — a hard link or a case-insensitive
    // (APFS/NTFS) spelling of the source aliases it without sharing a
    // resolved path.
    let source_resolved = resolved_path(source);
    if resolved_path(&target) == source_resolved || same_file_on_disk(source, &target) {
        anyhow::bail!(
            "convert-ruleset: output {} would overwrite the source; name a target",
            target.display()
        );
    }
    let bytes = std::fs::read(source)
        .with_context(|| format!("convert-ruleset: read {}", source.display()))?;
    let reader = UpstreamRuleSetReader::open(&bytes)
        .with_context(|| format!("convert-ruleset: decode {}", source.display()))?;
    // `reader` owns the decompressed body; the wire bytes are dead weight.
    drop(bytes);
    if reader.behavior() != want {
        anyhow::bail!(
            "convert-ruleset: {} is not a {behavior} rule-set",
            source.display()
        );
    }
    // Decode fully into a sibling scratch and rename over the target, so a
    // corrupt body never leaves a truncated output (or clobbers an old one).
    meow_common::fs_util::sweep_scratch_siblings_excluding(
        &target,
        meow_common::fs_util::SCRATCH_STALE_AGE,
        source,
    );
    // `create_new` refuses to follow or truncate a pre-planted file or
    // symlink at the scratch name — bump the counter and take the next
    // one instead of writing through it.
    let (part, file) = loop {
        let part = convert_scratch_path(&target);
        if resolved_path(&part) == source_resolved || same_file_on_disk(source, &part) {
            anyhow::bail!(
                "convert-ruleset: scratch path {} would overwrite the source; name a different target",
                part.display()
            );
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
        {
            Ok(file) => break (part, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("convert-ruleset: create {}", part.display()));
            }
        }
    };
    let written =
        write_rule_set_text(reader, want == TYPE_DOMAIN, source, file, &part).and_then(|skipped| {
            std::fs::rename(&part, &target)
                .with_context(|| format!("convert-ruleset: rename to {}", target.display()))
                .map(|()| skipped)
        });
    let skipped = match written {
        Ok(skipped) => skipped,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    };
    if skipped > 0 {
        eprintln!(
            "warning: convert-ruleset: {}: {skipped} entr{} skipped (stored keys are not valid UTF-8)",
            source.display(),
            if skipped == 1 { "y" } else { "ies" },
        );
    }
    Ok(())
}

/// The path `path` resolves to, for clobber-guard comparisons: `Path`
/// equality is lexical, so `./x`, `d/sub/../x` and symlinked parents all
/// alias the same file. Canonicalize the deepest ancestor that exists
/// (handles `.`/`..` and symlinks) and re-append the not-yet-existing tail;
/// when nothing on the path exists at all, fold `.`/`..` lexically over the
/// absolute path. An over-eager result only trips the guard — the safe
/// direction. Existing-path-only callers can use the lib crate's
/// `meow_app::same_resolved_path` instead (canonicalize-and-compare).
pub(super) fn resolved_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(canon) = cursor.canonicalize() {
            let mut resolved = canon;
            for comp in tail.iter().rev() {
                resolved.push(comp);
            }
            return resolved;
        }
        let (Some(parent), Some(name)) = (cursor.parent(), cursor.file_name()) else {
            break;
        };
        tail.push(name.to_os_string());
        cursor = parent;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut folded = std::path::PathBuf::new();
    for comp in absolute.components() {
        match comp {
            std::path::Component::CurDir => {}
            // `..` at the root pops nothing — correct for an absolute path.
            std::path::Component::ParentDir => {
                folded.pop();
            }
            _ => folded.push(comp.as_os_str()),
        }
    }
    folded
}

/// Whether two on-disk paths are the same file — catches hard links and
/// case-insensitive (APFS/NTFS) spellings that a canonical-path comparison
/// reports distinct. `false` when either side can't be stat'ed (e.g. a
/// not-yet-created target or scratch), where `resolved_path` still stands.
/// `same-file` owns the dev+ino vs `GetFileInformationByHandle` split —
/// `MetadataExt::{volume_serial_number,file_index}` is still
/// `windows_by_handle`-gated nightly, not stable.
pub(super) fn same_file_on_disk(a: &std::path::Path, b: &std::path::Path) -> bool {
    same_file::is_same_file(a, b).unwrap_or(false)
}

/// Unique scratch sibling of `target` — the same `{path}.{pid}.{n}.tmp`
/// scheme as `meow_config::unique_scratch_path` (pub(crate), unreachable
/// from this crate) so `meow_common::fs_util::sweep_scratch_siblings`
/// recognises leftovers of a killed run, and a fixed `.part` name can
/// neither alias the source nor be spliced by a concurrent convert.
pub(super) fn convert_scratch_path(target: &std::path::Path) -> std::path::PathBuf {
    static COUNTER: meow_common::atomic::AtomicU = meow_common::atomic::AtomicU::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = target.as_os_str().to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), n));
    std::path::PathBuf::from(name)
}

/// Writes the decoded set, one entry per line. `file` is the scratch
/// already opened `create_new` at `path`; `source` only names decode
/// errors and write errors carry `path`. `reader` is consumed so its
/// decoded body can drop as soon as the (collecting) domain walk
/// finishes. Returns the number of stored domain keys skipped as
/// invalid UTF-8 (0 for `ipcidr`).
pub(super) fn write_rule_set_text(
    reader: meow_rules::mrs_parser::UpstreamRuleSetReader,
    domains: bool,
    source: &std::path::Path,
    file: std::fs::File,
    path: &std::path::Path,
) -> Result<usize> {
    use std::io::Write;
    let mut out = std::io::BufWriter::new(file);
    let mut io_err = None;
    let mut emit = |s: &dyn std::fmt::Display| {
        if io_err.is_none() {
            if let Err(e) = writeln!(out, "{s}") {
                io_err = Some(e);
            }
        }
    };
    let mut skipped = 0usize;
    if domains {
        // Upstream `domainStrategy.DumpMrs` compacts an exact entry and its
        // suffix-only twin (`x.com` + `.x.com`) into one `+.x.com` line and
        // emits the list sorted — mirror it so the text matches `mihomo
        // convert-ruleset` output. The merge needs every key up front, so
        // unlike the ipcidr walk below this collects first; the io_err
        // side-channel is unneeded until the writes begin.
        let mut keys = Vec::new();
        skipped = reader
            .for_each_domain(|d| keys.push(d.to_string()))
            .with_context(|| format!("convert-ruleset: decode {}", source.display()))?;
        // The decoded body is dead once the keys are collected.
        drop(reader);
        for line in dump_domain_lines(keys) {
            emit(&line);
        }
    } else {
        let walked = reader.for_each_net(|n| emit(&n));
        // The walk drained the decoded body; flush can run without it.
        drop(reader);
        // A failed write is the actionable failure even when the walk then
        // also trips a decode error — the decode keeps draining into emit
        // no-ops meanwhile, so report io_err first.
        if let Some(e) = io_err {
            return Err(e).with_context(|| format!("convert-ruleset: write {}", path.display()));
        }
        walked.with_context(|| format!("convert-ruleset: decode {}", source.display()))?;
    }
    if let Some(e) = io_err {
        return Err(e).with_context(|| format!("convert-ruleset: write {}", path.display()));
    }
    out.flush()
        .with_context(|| format!("convert-ruleset: write {}", path.display()))?;
    Ok(skipped)
}

/// Upstream `domainStrategy.DumpMrs` (`rules/provider/domain_strategy.go`)
/// compaction, tightened to the canonical twin forms: an exact entry `x`
/// and its suffix-only twin `.x` collapse into `+.x`. Upstream merges any
/// pair equal after `TrimPrefix(".")` — which also folds `x`+`x` or
/// `.x`+`.x` (distinct internal keys CAN decode to the same form, e.g.
/// `moc.x.` and `moc.x.+` both yield `.x`) into coverage the set never
/// had — so only `x` followed by `.x` merges, and the merge sort keys on
/// (trimmed, has-dot) for a deterministic bare-first order.
fn dump_domain_lines(mut keys: Vec<String>) -> Vec<String> {
    keys.sort_unstable_by(|a, b| {
        a.strip_prefix('.')
            .unwrap_or(a)
            .cmp(b.strip_prefix('.').unwrap_or(b))
            .then(a.starts_with('.').cmp(&b.starts_with('.')))
    });
    let mut merged = Vec::with_capacity(keys.len());
    let mut i = 0;
    while i < keys.len() {
        if !keys[i].starts_with('.')
            && keys
                .get(i + 1)
                .is_some_and(|next| next.strip_prefix('.') == Some(keys[i].as_str()))
        {
            merged.push(format!("+.{}", keys[i]));
            i += 2;
        } else {
            merged.push(std::mem::take(&mut keys[i]));
            i += 1;
        }
    }
    merged.sort_unstable();
    merged
}

#[cfg(target_os = "linux")]
fn install_service(config_override: Option<&str>, args: &Args) -> Result<()> {
    // Determine the binary path
    let exe_path = std::env::current_exe()?;
    let exe_path = exe_path
        .canonicalize()
        .unwrap_or(exe_path)
        .to_string_lossy()
        .to_string();

    // Determine config path (absolute)
    let config_rel = config_override.unwrap_or(&args.config);
    let config_path = if std::path::Path::new(config_rel).is_absolute() {
        config_rel.to_string()
    } else {
        let cwd = std::env::current_dir()?;
        cwd.join(config_rel).to_string_lossy().to_string()
    };

    let unit = meow_app::generate_systemd_unit(&exe_path, &config_path)
        .context("failed to generate systemd unit")?;

    let service_path = format!("/etc/systemd/system/{SERVICE_NAME}.service");

    // Check if running as root
    if !is_root() {
        eprintln!("Root privileges required. Run with sudo:");
        eprintln!("  sudo {exe_path} install -f {config_path}");
        std::process::exit(1);
    }

    // Write service file
    std::fs::write(&service_path, &unit)?;
    println!("Service file written to {service_path}");

    // Reload systemd and enable
    run_cmd("systemctl", &["daemon-reload"])?;
    run_cmd("systemctl", &["enable", SERVICE_NAME])?;
    run_cmd("systemctl", &["start", SERVICE_NAME])?;

    println!();
    println!("meow service installed and started.");
    println!();
    println!("  Config:  {config_path}");
    println!("  Binary:  {exe_path}");
    println!();
    println!("Commands:");
    println!("  sudo systemctl status {SERVICE_NAME}");
    println!("  sudo systemctl restart {SERVICE_NAME}");
    println!("  sudo systemctl stop {SERVICE_NAME}");
    println!("  sudo journalctl -u {SERVICE_NAME} -f");

    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_service() -> Result<()> {
    if !is_root() {
        let exe = std::env::current_exe().unwrap_or_default();
        eprintln!("Root privileges required. Run with sudo:");
        eprintln!("  sudo {} uninstall", exe.display());
        std::process::exit(1);
    }

    let service_path = format!("/etc/systemd/system/{SERVICE_NAME}.service");

    // Stop and disable
    let _ = run_cmd("systemctl", &["stop", SERVICE_NAME]);
    let _ = run_cmd("systemctl", &["disable", SERVICE_NAME]);

    // Remove service file
    if std::path::Path::new(&service_path).exists() {
        std::fs::remove_file(&service_path)?;
        println!("Removed {service_path}");
    }

    run_cmd("systemctl", &["daemon-reload"])?;
    println!("meow service uninstalled.");

    Ok(())
}

#[cfg(target_os = "linux")]
fn service_status() -> Result<()> {
    let output = std::process::Command::new("systemctl")
        .args(["status", SERVICE_NAME])
        .output()?;
    print!("{}", String::from_utf8_lossy(&output.stdout));
    if !output.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }
    Ok(())
}

// --- macOS launchd user agent ---

#[cfg(target_os = "macos")]
use meow_app::LAUNCHD_LABEL;

#[cfg(target_os = "macos")]
fn macos_dirs() -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME not set"))?;
    let home = std::path::PathBuf::from(home);
    let app_support = home.join("Library/Application Support/meow");
    let log_dir = home.join("Library/Logs/meow");
    let launch_agents = home.join("Library/LaunchAgents");
    Ok((app_support, log_dir, launch_agents))
}

#[cfg(target_os = "macos")]
fn install_service(config_override: Option<&str>, args: &Args) -> Result<()> {
    // The agent installs into the calling user's gui/<uid> launchd domain
    // and ~/Library. macOS sudo preserves HOME by default, so a sudo'd
    // install would drop root-owned files into the user's ~/Library
    // (/var/root under `sudo -i`/`-H`) and fail to bootstrap gui/0
    // either way (issue #678).
    if unsafe { libc::geteuid() } == 0 {
        anyhow::bail!(
            "do not run `meow install` via sudo on macOS: the LaunchAgent targets \
             your per-user gui/<uid> domain — run it as your own user"
        );
    }
    let exe_path = std::env::current_exe()?;
    let exe_path = exe_path
        .canonicalize()
        .unwrap_or(exe_path)
        .to_string_lossy()
        .to_string();

    // Resolve source config path
    let config_rel = config_override.unwrap_or(&args.config);
    let src_config = if std::path::Path::new(config_rel).is_absolute() {
        std::path::PathBuf::from(config_rel)
    } else {
        std::env::current_dir()?.join(config_rel)
    };

    if !src_config.exists() {
        anyhow::bail!("Config file not found: {}", src_config.display());
    }

    let (app_support, log_dir, launch_agents) = macos_dirs()?;

    // Validate + generate the plist before any fs mutation so a rejected
    // path leaves nothing behind (issue #677).
    let dest_config = app_support.join("config.yaml");
    let plist = meow_app::generate_launchd_plist(
        &exe_path,
        &dest_config.display().to_string(),
        &app_support.display().to_string(),
        &log_dir.display().to_string(),
    )
    .context("failed to generate launchd plist")?;

    // Create directories
    std::fs::create_dir_all(&app_support)?;
    std::fs::create_dir_all(&log_dir)?;
    std::fs::create_dir_all(&launch_agents)?;

    // Copy config to ~/Library/Application Support/meow/config.yaml
    std::fs::copy(&src_config, &dest_config)?;
    println!("Config copied to {}", dest_config.display());

    let plist_path = launch_agents.join(format!("{LAUNCHD_LABEL}.plist"));

    // Bootout existing service if loaded (ignore errors)
    let uid = unsafe { libc::getuid() };
    let domain_target = format!("gui/{uid}");
    let service_target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &service_target])
        .output();

    // Write plist
    std::fs::write(&plist_path, &plist)?;
    println!("Plist written to {}", plist_path.display());

    // Bootstrap the service
    run_cmd(
        "launchctl",
        &["bootstrap", &domain_target, &plist_path.to_string_lossy()],
    )?;

    println!();
    println!("meow service installed and started.");
    println!();
    println!("  Config:  {}", dest_config.display());
    println!("  Binary:  {exe_path}");
    println!("  Logs:    {}/meow.log", log_dir.display());
    println!();
    println!("Commands:");
    println!("  {exe_path} status");
    println!("  launchctl kickstart -k {service_target}");
    println!("  tail -f {}/meow.log", log_dir.display());

    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_service() -> Result<()> {
    // Under `sudo -i`/`-H` HOME resolves to /var/root, where the only files
    // this can touch are debris from a pre-fix `sudo meow install` — allow
    // that cleanup. With HOME preserved (`sudo`, `sudo -E`) the paths would
    // resolve into the real user's ~/Library while `bootout gui/0` no-ops,
    // deleting the plist+config and orphaning the loaded agent. The HOME
    // comparison is canonicalized: a crafted "/var/root/../Users/x" must not
    // pass as root's home (issue #678).
    if unsafe { libc::geteuid() } == 0
        && !std::env::var("HOME").is_ok_and(|home| {
            meow_app::same_resolved_path(
                std::path::Path::new(&home),
                std::path::Path::new("/var/root"),
            )
        })
    {
        anyhow::bail!(
            "do not run `meow uninstall` via sudo on macOS: it targets the \
             calling user's gui/<uid> agent — run it as that user. Root-owned \
             debris left by a previous `sudo meow install` can be removed with \
             `sudo rm` under the affected ~/Library or /var/root/Library"
        );
    }
    let (app_support, _log_dir, launch_agents) = macos_dirs()?;
    let plist_path = launch_agents.join(format!("{LAUNCHD_LABEL}.plist"));

    // Bootout the service (ignore errors if not loaded)
    let uid = unsafe { libc::getuid() };
    let service_target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &service_target])
        .output();

    // Remove plist
    if plist_path.exists() {
        std::fs::remove_file(&plist_path)?;
        println!("Removed {}", plist_path.display());
    }

    // Remove copied config
    let dest_config = app_support.join("config.yaml");
    if dest_config.exists() {
        std::fs::remove_file(&dest_config)?;
        println!("Removed {}", dest_config.display());
    }

    println!("meow service uninstalled.");

    Ok(())
}

#[cfg(target_os = "macos")]
fn service_status() -> Result<()> {
    // gui/0 never hosts the agent, so under sudo this would falsely report
    // "not loaded" (issue #678).
    if unsafe { libc::geteuid() } == 0 {
        anyhow::bail!(
            "do not run `meow status` via sudo on macOS: it queries the calling \
             user's gui/<uid> domain — run it as your own user"
        );
    }
    let uid = unsafe { libc::getuid() };
    let service_target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let output = std::process::Command::new("launchctl")
        .args(["print", &service_target])
        .output()?;

    if output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stdout));
    } else {
        println!("Service {LAUNCHD_LABEL} is not loaded.");
        if !output.stderr.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
        }
    }
    Ok(())
}

// --- Windows Service Control Manager ---

#[cfg(target_os = "windows")]
fn install_service(config: Option<&str>, args: &Args) -> Result<()> {
    windows_service::install(config, args)
}

#[cfg(target_os = "windows")]
fn uninstall_service() -> Result<()> {
    windows_service::uninstall()
}

#[cfg(target_os = "windows")]
fn service_status() -> Result<()> {
    windows_service::status()
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_cmd(cmd: &str, args: &[&str]) -> Result<()> {
    let status = std::process::Command::new(cmd).args(args).status()?;
    if !status.success() {
        anyhow::bail!("{} {} failed with {}", cmd, args.join(" "), status);
    }
    Ok(())
}
