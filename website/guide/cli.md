# CLI & Service

meow-rs is a single binary. Day to day you run it with a config path; for unattended
operation you install it as a system service. To control it while it runs, use
[meow-cli](./meow-cli).

## Command-line flags

```bash
meow [OPTIONS] [COMMAND]
```

| Flag | Description |
| --- | --- |
| `-f, --config <PATH>` | Config file path (default `config.yaml`) |
| `--config-string <B64>` | Base64-encoded YAML config; replaces `-f` as the source entirely (mihomo compat). No backing file exists: `POST /api/config/save` is refused, subscription changes apply in memory only (add/refresh report `"persisted": false`), and `meow install` rejects the combination — a service unit must point at a real `-f` file |
| `-d, --directory <DIR>` | Home directory for resource discovery (geodata, caches); relative config paths resolve under it |
| `-t, --test` | Validate the config and exit without starting — performs no network access (validates `--config-string` when given) |
| `--mihomo-dns-proxy-tags` | Interpret [encrypted DNS fragments](./dns#upstream-formats) matching a proxy or group as routing tags. Use the same switch for validation and startup. |
| `--secret-file <PATH>` | Read the controller secret from a private file containing a single line of printable ASCII without trailing spaces. Overrides the YAML `secret` and conflicts with `--secret` |
| `--mihomo-compat` | Unix only. Accept mihomo's `-ext-ctl-unix` spelling and use verified socket ownership for local controller requests. Requires an absolute CLI path to activate. Alias `--compatibility`. |

```bash
# build, validate, run
cargo build --release
./target/release/meow -f config.yaml -t      # pre-flight check
./target/release/meow -f config.yaml         # run
```

### Logging

The config's `log-level` sets the console/file level at startup (default `info`).
An explicitly set `RUST_LOG` overrides it, and `PATCH /configs` can change it at
runtime. The WebSocket `/logs` stream always carries full detail and is
filtered client-side via `?level=`.

## Run as a service

Subcommands install meow-rs as a managed service (systemd on Linux, launchd on macOS,
Windows Service on Windows). Linux needs root/sudo and Windows an elevated shell;
on macOS `install` must run **as your own user, without sudo** — it targets the
per-user `gui/<uid>` launchd domain and your `~/Library` directories.

| Command | Action |
| --- | --- |
| `meow install -f <PATH>` | Install and start the service |
| `meow uninstall` | Stop and remove the service |
| `meow status` | Show service status |

### Linux (systemd)

```bash
sudo ./meow install -f /etc/meow/config.yaml
```

Writes `/etc/systemd/system/meow.service`, then reloads, enables, and starts it. The
service runs as root (required so the transparent-proxy firewall rules can be installed),
with the config path baked into the unit.

### macOS (launchd)

```bash
./meow install -f /path/to/config.yaml
```

Do **not** use `sudo`: the agent is installed into the calling user's `gui/<uid>`
domain. macOS `sudo` preserves `HOME` by default, so files would land root-owned
in your own `~/Library` (or `/var/root` under `sudo -i`/`-H`) while the `gui/0`
bootstrap fails either way. The same goes for `meow uninstall` and `meow status`,
which refuse a sudo that would touch the wrong user's files or domain.

Copies the config under `~/Library/Application Support/meow/`, writes
`~/Library/LaunchAgents/com.meow.proxy.plist`, and bootstraps it. Runs as your user (the
pf rules use a UID bypass for loop avoidance). Logs go to `~/Library/Logs/meow/`.

### Windows (Service Control Manager)

```powershell
# From an elevated prompt, with wintun.dll next to meow.exe
.\meow.exe install -f C:\meow\config.yaml
```

Installs the `meow` service (LocalSystem). Wintun TUN / `tun:` needs that elevation.
Official Windows zips ship `wintun.dll` beside the executable; if it is missing
the official DLL embedded in `meow.exe` is extracted on first TUN start.

## Convert a rule-set

```bash
meow convert-ruleset domain mrs geosite-ru.mrs            # -> geosite-ru.txt
meow convert-ruleset ipcidr mrs geoip-ru.mrs out/ru.txt
```

As mihomo's `convert-ruleset`, for the `.mrs` → text direction: an upstream
`domain` or `ipcidr` `.mrs` becomes one entry per line in the same compacted
form mihomo writes — a domain stored with both its apex and its subdomains
comes out as a single `+.domain` line, a suffix-only entry stays `.domain`,
and `ipcidr` ranges split into aligned CIDRs. The output is written whole
or not at all; a `.txt` source needs an explicit target. Stored keys that
aren't valid UTF-8 (a corrupt set, not an IDN — punycode/Unicode entries
decode fine) are skipped and reported as a warning with the count.

## Hot reload

The REST API can reload the configuration in place. Applying a change to the controller
secret requires a restart.

```bash
curl -X PUT 'http://127.0.0.1:9090/configs' \
  -H 'Authorization: Bearer <secret>' \
  -d '{"path":"/etc/meow/config.yaml"}'
```

See [`PUT /configs`](../reference/rest-api#config) for the payload options and the
`?force=true` flag.
