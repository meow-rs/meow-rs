use std::process::Command;

/// Measure RSS of a process in bytes.
///
/// - macOS: reads `proc_taskinfo.pti_resident_size` directly via `proc_pidinfo`
///   (avoids spawning `/bin/ps` during latency/conn-rate sampling and works
///   inside non-setuid sandboxes), falling back to `ps -o rss=`.
/// - Other Unix: uses `ps -o rss=`
/// - Windows: uses `tasklist` and parses the "Working Set Size" column
pub fn measure_rss(pid: u32) -> anyhow::Result<u64> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `proc_taskinfo` is a plain-old-data C struct filled by the
        // kernel when `proc_pidinfo` returns its exact byte size.
        unsafe {
            let mut info: libc::proc_taskinfo = std::mem::zeroed();
            let expected = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
            let ret = libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                (&raw mut info).cast::<libc::c_void>(),
                expected,
            );
            if ret == expected {
                return Ok(info.pti_resident_size);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let output = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()?;

        if !output.status.success() {
            anyhow::bail!("tasklist failed for pid {pid}");
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        // CSV format: "meow.exe","1234","Console","1","12,345 K"
        // Every field is quoted, so split on the quoted separator `","` — the
        // memory column itself contains a thousands-separator comma, which a
        // bare split(',') would truncate ("12,345 K" → 12 KB).
        let pid_str = pid.to_string();
        for line in stdout.lines() {
            let line = line.trim().trim_start_matches('"').trim_end_matches('"');
            let fields: Vec<&str> = line.split("\",\"").collect();
            if fields.len() >= 5 && fields[1] == pid_str {
                let kb_str = fields[4].replace(" K", "").replace(',', "");
                let rss_kb: u64 = kb_str
                    .trim()
                    .parse()
                    .map_err(|e| anyhow::anyhow!("parse RSS: {e}"))?;
                return Ok(rss_kb * 1024);
            }
        }
        anyhow::bail!("pid {pid} not found in tasklist output");
    }

    #[cfg(not(target_os = "windows"))]
    {
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()?;

        if !output.status.success() {
            anyhow::bail!("ps failed for pid {pid}");
        }

        let rss_kb: u64 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("parse RSS: {e}"))?;

        Ok(rss_kb * 1024)
    }
}

/// Sample RSS repeatedly over a duration, return peak.  Errors when
/// every sample failed — a silent `0` would serialize as a -100 % RSS
/// "improvement" in the compare tooling.
pub async fn measure_peak_rss(pid: u32, duration_secs: u64) -> anyhow::Result<u64> {
    let mut peak = 0u64;
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(duration_secs);

    while tokio::time::Instant::now() < deadline {
        if let Ok(rss) = measure_rss(pid) {
            peak = peak.max(rss);
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    }

    anyhow::ensure!(
        peak > 0,
        "measure_peak_rss: every RSS sample failed for pid {pid}"
    );
    Ok(peak)
}

#[cfg(test)]
mod tests {
    #[test]
    fn current_process_rss_is_nonzero() {
        let rss = super::measure_rss(std::process::id()).expect("measure current process RSS");
        assert!(
            rss > 512 * 1024,
            "expected current process RSS > 512 KiB, got {rss} B"
        );
    }
}
