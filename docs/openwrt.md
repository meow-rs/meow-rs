# meow on OpenWrt

Official `.ipk` (opkg) and `.apk` (apk-tools v3, OpenWrt 25.12+) packages for
aarch64 and x86_64 OpenWrt devices are attached to every
[GitHub release](https://github.com/meow-rs/meow-rs/releases) (issues
[#284](https://github.com/meow-rs/meow-rs/issues/284) and
[#466](https://github.com/meow-rs/meow-rs/issues/466); x86_64 since
[#725](https://github.com/meow-rs/meow-rs/issues/725)):

| Package | Architectures |
|---------|---------------|
| `meow_<ver>_<arch>.ipk` | `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `x86_64` |
| `luci-app-meow_<ver>_all.ipk` | any (LuCI app, architecture-independent) |
| `meow_<ver>-r1_<arch>.apk` | same architectures as the ipk |
| `luci-app-meow_<ver>-r1_all.apk` | any (LuCI app, architecture-independent) |

OpenWrt 25.12 and later replaced opkg with apk; use the `.apk` files there and
the `.ipk` files on 24.10 and older. Both formats carry the same payload,
maintainer scripts and config-file handling. Note the apk version suffix:
apk spells the package revision `-rN` where opkg uses `-N`.
The binaries are fully static musl builds, so they have no library
dependencies beyond OpenWrt's base system. All aarch64 packages contain
the same `aarch64` binary — only the opkg `Architecture:` label differs so
that `opkg` accepts the package on your device. The `x86_64` package is for
OpenWrt's x86/64 target (VMs and mini-PCs).

Rolling alpha `.ipk`s and `.apk`s from `main` are published on the
[`Prerelease-Alpha`](https://github.com/meow-rs/meow-rs/releases/tag/Prerelease-Alpha)
prerelease (unstable). Their version is `<last-release>-alpha.<YYYYMMDDHHMM>.<sha7>-1`,
which opkg orders above the last stable release and below the next one;
the `.apk`s use `<last-release>_git<YYYYMMDDHHMM>-r1`, which apk orders the
same way. They cover the same architectures as above.

Feature note: release binaries use the default meow-app feature set
(`full` + `boring-tls`), so ECH and uTLS fingerprinting are included.

32-bit arm / MIPS OpenWrt `.ipk`/`.apk` packages are not published
(`openwrt_archs` is empty for those targets in the release matrix). The
static `meow-<ref>-armv7-unknown-linux-musleabihf.tar.gz` release tarball
works on 32-bit arm as-is. MIPS has no release artifact: `boring-sys`,
which every feature bundle (`full` and `minimal` alike) requires, does not
build there.

Find your device's architecture with:

```sh
. /etc/openwrt_release; echo "$DISTRIB_ARCH"
```

For example, a Raspberry Pi 4 OpenWrt image is typically
`aarch64_cortex-a72`. If your architecture is not in the table but is a
superset of one that is, the closest smaller package works — the binary
makes no assumptions beyond the aarch64 baseline. Devices of other
families (32-bit arm, mips, x86) can use a release tarball or a self-built
static binary: 32-bit arm has the
`meow-<ref>-armv7-unknown-linux-musleabihf.tar.gz` static build, and for
`x86_64` the `x86_64-unknown-linux-musl` tarball works as-is.

## Install

Transfer the packages to the device and install.

OpenWrt 24.10 and older (opkg):

```sh
opkg install ./meow_<ver>_<arch>.ipk
# optional, for the LuCI integration:
opkg install ./luci-app-meow_<ver>_all.ipk
```

OpenWrt 25.12 and newer (apk). The packages are unsigned, so apk needs
`--allow-untrusted`:

```sh
apk add --allow-untrusted ./meow_<ver>-r1_<arch>.apk
# optional, for the LuCI integration:
apk add --allow-untrusted ./luci-app-meow_<ver>-r1_all.apk
```

`luci-app-meow` bundles compiled `.lmo` translations (`zh-cn`, `zh-tw`, `ru`, `fa`, `ar`,
`vi`, `tr`, `my`, alongside default English) directly under
`/usr/lib/lua/luci/i18n/` — no separate `luci-i18n-meow-*` package is required.
When your OpenWrt LuCI interface is set to one of those languages (for example
with `luci-i18n-base-zh-cn` installed), both the LuCI views and the embedded
Panel tab switch automatically.

Upgrades work the same way (`apk add --allow-untrusted ./newer.apk`). Edited
`/etc/config/meow` and `/etc/meow/config.yaml` are kept; the packaged copy is
written next to them as `*.apk-new`. `apk del meow` leaves the config files in
place; `apk del --purge meow` removes them too.

The `meow` package installs:

- `/usr/bin/meow` — the static binary
- `/etc/init.d/meow` — procd init script (enabled on install, but the
  service is **not started** until you set `enabled` to `1`)
- `/etc/config/meow` — UCI service settings (enable flag, config path,
  working directory, panel port)
- `/etc/meow/config.yaml` — default meow configuration (mixed HTTP/SOCKS5
  proxy on `:7890` for the LAN, REST API + web panel on `:9090`,
  rule mode with `MATCH,DIRECT`)

Both `/etc/config/meow` and `/etc/meow/config.yaml` are conffiles: opkg
preserves your edits across upgrades.

LuCI's delegated file permissions are confined to `/etc/meow/config.yaml` and
its validation scratch files; the managed service uses these fixed paths. Custom paths require running meow
manually over SSH.
Validation uses a fixed-argument helper, and OpenWrt disables external SIP003
executables at both validation and runtime (built-in plugins remain supported).
A random API secret is generated at installation, preserving existing secrets
on upgrade. Clearing it restricts the API to loopback; remote panel access then
requires setting a secret again. HTTP provider payloads absent from the cache
are deferred during `-t`, including strict validation; cached rule payloads and
inline definitions are still checked. ECH DNS lookup and DNS bootstrap for
hostname-bearing upstreams are deferred to startup.

## Configure and start

Edit `/etc/meow/config.yaml` (add your proxies, groups and rules — see
[config.example.yaml](../config.example.yaml)), then:

```sh
uci set meow.main.enabled='1'
uci commit meow
/etc/init.d/meow start
```

The init script validates the config (`meow -t`) before starting and logs a
message via `logger` if validation fails. procd restarts the service when
either `/etc/config/meow` or the YAML config changes, and respawns it if it
crashes.

## Low-memory routers

The OpenWrt `.ipk`/`.apk` packages are built with the system musl allocator
(`cargo zigbuild --no-default-features --features full`, without the
`alloc-mimalloc` feature): on 64–128 MiB routers musl `mallocng` keeps idle
and steady-state RSS substantially lower than `mimalloc`. Standalone Linux
release binaries keep `mimalloc` v2 (`no_thp`) through the default feature set
so periodic churn (health probes, provider refreshes) does not ratchet memory
upward on larger hosts (issues #911, #912); transparent huge pages are disabled
by default there and a built-in idle/low-traffic scavenger wakes parked Tokio
workers after bursts subside (15 s quiet window, or 120 s low-traffic
backstop) to drain cross-thread `xthread_free` lists via `mi_collect(true)`
without adding hot-path CPU overhead (issues #1156, #1171). During active
bursts that build keeps thread-local segments warm (`MIMALLOC_GENERIC_COLLECT=10000`,
`MIMALLOC_PURGE_DELAY=10` ms) to avoid repeated `MADV_DONTNEED` page-fault
overhead. C dependencies (BoringSSL TLS buffers and SQLite databases) stay on
musl's stock `malloc` on both builds because `mimalloc` symbol override is
disabled on static musl links.

On 128–256 MiB routers that need tighter **in-burst peak (`VmHWM`)** caps,
enable **Low-memory mode** in LuCI (**Services → meow → Settings → Service →
Advanced**) or set the upgrade-safe preset in `/etc/config/meow` (a conffile
preserved across `.ipk`/`.apk` upgrades):

```sh
uci set meow.main.low_memory='1'
uci commit meow
/etc/init.d/meow restart
```

`option low_memory '1'` passes `MIMALLOC_ALLOW_THP=0`,
`MIMALLOC_PURGE_DELAY=0`, and `MIMALLOC_GENERIC_COLLECT=100` to `procd`. The
`MIMALLOC_*` variables only affect binaries linked with `mimalloc` (for
example a self-built `--features alloc-mimalloc` OpenWrt binary or the
standalone Linux release tarball); the shipped OpenWrt packages use musl
`mallocng` and ignore them. On a `mimalloc` build, eager synchronous purging
trades CPU for lower post-burst RSS during heavy TLS concurrency.

For finer tuning, add `list env 'KEY=VALUE'` entries under `config meow 'main'`
(standalone or together with `low_memory='1'`, where explicit `list env`
entries override the preset's defaults):

```sh
uci set meow.main.low_memory='1'
uci add_list meow.main.env='TOKIO_WORKER_THREADS=2'
uci add_list meow.main.env='MIMALLOC_GENERIC_COLLECT=1000'
uci commit meow
/etc/init.d/meow restart
```

Because delegated LuCI roles can edit `/etc/config/meow`, `/etc/init.d/meow`
strictly allowlists `main.env` entries and fails startup closed on any unknown
key or non-numeric/out-of-range value:

- `TOKIO_WORKER_THREADS` (`1`–`64`, caps Tokio worker threads on multi-core
  routers to reduce per-thread segment replication and cross-thread frees)
- Boolean (`0` or `1`): `MIMALLOC_ALLOW_THP`, `MIMALLOC_PURGE_DECOMMITS`,
  `MIMALLOC_EAGER_COMMIT`, `MIMALLOC_ABANDONED_PAGE_PURGE`,
  `MIMALLOC_ABANDONED_RECLAIM_ON_FREE`, `MIMALLOC_DISALLOW_ARENA_ALLOC`,
  `MIMALLOC_SHOW_STATS`, `MIMALLOC_VERBOSE`
- `MIMALLOC_ARENA_EAGER_COMMIT` (`0`–`2`)
- `MIMALLOC_PURGE_DELAY` (`-1`, or `0`–`1000000` ms)
- `MIMALLOC_GENERIC_COLLECT` (`1`–`1000000`)
- `MIMALLOC_EAGER_COMMIT_DELAY`, `MIMALLOC_TARGET_SEGMENTS_PER_THREAD`,
  `MIMALLOC_ARENA_PURGE_MULT`, `MIMALLOC_MAX_SEGMENT_RECLAIM` (`0`–`1000000`;
  `MIMALLOC_*` entries are accepted for compatibility and only affect builds
  linked with `mimalloc`)

To trim baseline RAM further in `/etc/meow/config.yaml` when persistent event
history and 62-day per-host traffic accounting are not needed (the managed
OpenWrt service passes `--ext-ctl` for LuCI/panel control, so both stores
default to on unless disabled here; standalone headless CLI runs with no
`external-controller*` leave both off automatically):

```yaml
logbook:
  enable: false
traffic-ledger:
  enable: false
```

## LuCI app

`luci-app-meow` adds **Services → meow**. Runtime data comes from the
meow REST API through authenticated LuCI RPC (including on HTTPS pages), and proxy management is the built-in web panel, so LuCI does
not reimplement a dashboard:

- **Overview**: service state and version, transparent-proxy state, proxy
  mode switch (`PATCH /configs`) with a one-line explanation of each mode,
  current speed, traffic totals and active connections (`/connections`).
  Start/Stop/Restart buttons match the service state and report failures.
  When meow is disabled a banner offers **Enable and start**; when it is
  enabled but stopped, the banner points to the Log.
- **Panel**: meow's built-in web dashboard (`http://<router>:<panel_port>/ui`)
  embedded in LuCI, covering proxy selection, subscriptions, groups and
  rules. The API secret is passed in the URL fragment (`#token=`), so the
  panel works without typing it again.
- **Configuration**: raw YAML editor. Edits are validated with `meow -t`
  before they replace the file. Saving explicitly restarts a running service;
  a stopped service stays stopped. Restart failures are reported separately.
  Validation uses cached rule providers and local geodata without downloading;
  missing databases are deferred to normal startup, so first-time setups can
  still validate. Existing local databases are checked normally.
  A status line shows lines, size and unsaved changes; **Revert** restores
  the saved file, Tab indents with two spaces, Ctrl/Cmd+S saves, and leaving
  the page with unsaved edits asks first.
- **Clients**: known LAN clients (hostname, IP, MAC) with a per-client proxy
  bypass, plus opt-in ARP-based client steering (see below).
- **Settings**: Basic/Advanced tabs for the service (enable, panel port,
  panel password; config path, working directory and low-memory mode under
  Advanced) and the
  transparent proxy (on/off with live status, TCP+UDP or TCP only, LAN
  interface, DNS handling; ports, IPv6 and bypass networks under Advanced).
  "Proxy IPv6" is supported in both TCP+UDP (`tproxy`) and TCP-only (`redirect`) modes.
- **Log**: meow's entries from the system log, oldest first and following the
  newest entry; text filter, level filter (all / warnings and errors / errors),
  errors in red and warnings in orange, Pause/Resume, and Download.

The init script uses `panel_port` for the controller address. It binds to
loopback when the UCI `secret` is empty and to `0.0.0.0` when the secret is
set. The UCI secret overrides the YAML secret through a root-only runtime
file passed with `--secret-file`. Use a single line of printable ASCII
without trailing spaces. The package sets `/etc/config/meow` and
`/etc/meow/config.yaml` to mode `0600` on install and upgrade.

OpenWrt's default firewall blocks WAN-side access. If LuCI is served over
HTTPS, the Panel view offers a new-tab link to avoid mixed content. Overview
API requests stay on LuCI's authenticated origin and the packaged curl helper
contacts only the router's loopback API.

## Transparent proxy (gateway / side router)

Enable **Settings → Transparent proxy** (or `uci set meow.tproxy.enabled=1`).
The default mode needs `kmod-nft-tproxy`; install it with `opkg install`
(`apk add` on newer OpenWrt). Startup checks the generated rules and logs an
install hint when kernel support is missing.
`/usr/share/meow/gateway.sh` then loads an nftables table
`inet meow_gateway` for traffic arriving on the chosen LAN interface:

- **`mode tproxy`** (default): nat `REDIRECT` for **TCP** plus kernel TPROXY
  for **UDP**. TCP is redirected (not TPROXY'd) because meow's TCP listener
  recovers the original destination via `SO_ORIGINAL_DST`, which only the
  conntrack DNAT that `REDIRECT` creates populates; a TPROXY'd TCP flow leaves
  no conntrack entry, so its destination resolves to the listener's own
  address and meow dials itself in a loop. UDP has no `REDIRECT` equivalent
  and a real `IP_TRANSPARENT` listener, so a mangle-prerouting `tproxy to
  :<tproxy_port>` rule marks datagrams `0x2333` and a policy route (`ip rule
  fwmark 0x2333 lookup 233`, `local default dev lo table 233`) delivers them.
- **`mode redirect`**: nat `REDIRECT`, TCP only (no UDP).
- **Loop avoidance**: both chains `return` early on meow's own outbound, which
  carries the `routing-mark` (`9527` = `0x2537`) as an SO_MARK, so proxied
  traffic is never re-captured. The firewall mark (`0x2333`) and `routing-mark`
  are deliberately different; keep `routing-mark` in the YAML matching the
  `ROUTING_MARK` in `gateway.sh`.
- **DNS hijack**: LAN UDP DNS (port 53, any resolver) is redirected to meow's
  resolver (`dns_port`, default 1053), which is needed for fake-ip.
- Private, reserved, multicast and router-local destinations bypass the
  proxy. Add more with `list bypass`.

Saving **Settings** synchronizes the selected local YAML before saving UCI:

- Panel port and API secret are written to `external-controller` and `secret`
  (clearing the secret clears it in YAML too).
- Enabling transparent proxy creates or updates the `tproxy-lan` listener with
  the selected port, `firewall: false`, and `udp: true` only in TPROXY mode.
  It replaces the router-local `tproxy-port` shorthand and sets
  `routing-mark: 9527` to match the gateway firewall bypass mark.
- DNS hijacking enables the resolver and sets `dns.listen` to
  `0.0.0.0:<DNS port>` (or `[::]:<DNS port>` when IPv6 capture is enabled).
  Loopback `proxy-server-nameserver` entries pointing at the old DNS listener
  port are moved to the new port as well. Other upstream DNS settings are
  retained.
- Disabling transparent proxy removes only `tproxy-lan`; custom listeners,
  proxies and rules remain intact. Disabling DNS hijacking stops the firewall
  redirect but leaves the resolver configured for meow's own use.
- IPv6 capture (`option ipv6 '1'`) works in both `redirect` (dual-stack TCP) and
  `tproxy` (dual-stack TCP REDIRECT + family-split `tproxy ip`/`tproxy ip6` UDP
  with `ip -6 rule` policy routing). Link-local (`fe80::/10`) and multicast
  (`ff00::/8`, e.g. NDP/mDNS) stay bypassed ahead of IPv6 DNS hijacking, and
  `gateway.sh` intentionally omits a `socket transparent` divert shortcut so
  sustained UDP flows are not swallowed by meow's write-only transparent reply
  sockets. If you configure a ULA `dns.fake-ip-range6` pool (inside `fc00::/7`),
  set `uci set meow.tproxy.fake_ip_range6='<cidr>'` so it is captured ahead of
  `@reserved6`.

The candidate YAML is checked with `meow -t` before replacement. Validation
and upload errors prevent the UCI save; a subsequent UCI save failure restores
YAML. YAML is written on **Save**; **Save & Apply** also applies UCI and restarts
the service. The Configuration tab reapplies these same settings when saving
an imported subscription, so imports cannot remove the gateway listener.
Comments, anchors and unrelated settings are retained by the YAML document
editor. Avoid editing the same configuration in multiple browser sessions.

Direct CLI changes to UCI still require matching YAML; this synchronization is
performed by the LuCI views. The shipped default YAML already contains the
matching gateway listener and DNS resolver.

**Side-router setup:** give OpenWrt a static address on the existing LAN,
with the main router as its gateway and DNS. Disable its DHCP server and RA,
and enable masquerading on the `lan` zone. Then steer clients to the OpenWrt
address by one of:

- a per-device **gateway + DNS** set on the client, or a DHCP
  reservation/option on the main router (cleanest — no spoofing); or
- **ARP client steering** (below), which needs no client or main-router change.

## Clients tab: bypass and ARP steering

**Services → meow → Clients** lists the LAN clients this router knows about —
DHCP leases, static leases (`/etc/config/dhcp` hosts) and neighbours — with
their hostname, IPv4/IPv6 addresses, MAC and source.

### Bypassing the proxy per client

Tick **Bypass** for a client and Save & Apply: its traffic is no longer
captured by the transparent proxy **and** its DNS is no longer hijacked to
meow (so fake-ip answers never reach it). Clients are matched by MAC, so a new
DHCP lease keeps the setting. The list is stored as
`list bypass_mac '<MAC>'` in the `tproxy` section of `/etc/config/meow`;
`gateway.sh` loads it into the nftables set `inet meow_gateway bypass_src`,
checked first in both capture chains. CLI equivalent:
`uci add_list meow.tproxy.bypass_mac=<MAC>`, `uci commit meow`,
`/etc/init.d/meow restart`.

### Selecting clients by ARP (advanced, opt-in)

Steering lives in the collapsed **ARP client steering (advanced)** section;
enabling it reveals a **Steer** column (a client is either bypassed or
steered, never both). For each ticked client, the `meow-arp` service (`arp-hijack.sh`)
periodically sends it a unicast ARP reply announcing this router as the
client's gateway, so the client's off-LAN traffic arrives here and is
transparently proxied — without touching the client or the main router's DHCP.

This is **ARP spoofing**. It is appropriate only for devices you administer on
a network you control, and it is **off by default**: the `arp_hijack` section
of `/etc/config/meow` starts disabled and empty, so no device is ever affected
until you enable steering and tick it. Untick a client (Save & Apply) to
release it; its ARP cache relearns the real gateway once meow stops announcing.
Steering uses meow's built-in Linux `arp-reply` command. Each Ethernet and
ARP target address is the selected client's MAC; no broadcast replies or
external `arping` implementation are used. Stopping steering is passive:
clients return to the real gateway when their ARP entries expire.

Notes and limits:

- It is a continual re-announcement (`interval`, default 2s) racing the real
  router's own ARP; a network with Dynamic ARP Inspection or port security
  will drop it.
- `gateway` (empty = the interface's real gateway) is the IP announced.
- CLI: `uci set meow.arp.enabled=1`, `uci add_list meow.arp.client=<MAC>`,
  `uci commit meow`, `/etc/init.d/meow-arp restart`.
- Prefer the DHCP-option approach where the main router supports it: it is
  reliable, survives reboots, and is not a spoofing technique.

### Running OpenWrt as a Docker side router

`openwrt/docker/side-router.sh` does all of this for an OpenWrt rootfs
container attached to the physical LAN through a macvlan network in bridge
mode:

```sh
PARENT=eth0 SUBNET=192.168.1.0/24 LAN_GW=192.168.1.1 OPENWRT_IP=192.168.1.250 \
    openwrt/docker/side-router.sh up dist/     # dist/ holds the two ipks
```

It loads the needed nftables kernel modules on the host, creates the
container, provisions the side-router UCI config and LuCI, and installs the
ipks. It also adds a host-side macvlan shim so the Docker host itself can
reach the container.

## Building ipks and apks yourself

`openwrt/build-ipk.sh` assembles ipks from any static musl build without
the OpenWrt SDK:

```sh
cargo zigbuild --release --target aarch64-unknown-linux-musl --bin meow
openwrt/build-ipk.sh meow \
    --binary target/aarch64-unknown-linux-musl/release/meow \
    --version 0.16.0-1 --arch aarch64_generic --outdir dist
openwrt/build-ipk.sh luci --version 0.16.0-1 --outdir dist
```

`openwrt/build-apk.sh` is the apk counterpart with the same arguments. It
needs apk-tools 3 (`apk mkpkg`) and root, and takes the apk-style
`X.Y.Z-rN` version:

```sh
# one-time: fetch a pinned static apk-tools 3 (Linux x86_64 / aarch64)
openwrt/install-apk-tools.sh ~/.cache/apk-tools
sudo APK=$HOME/.cache/apk-tools/apk openwrt/build-apk.sh meow \
    --binary target/aarch64-unknown-linux-musl/release/meow \
    --version 0.16.0-r1 --arch aarch64_generic --outdir dist
sudo APK=$HOME/.cache/apk-tools/apk openwrt/build-apk.sh luci --version 0.16.0-r1 --outdir dist
```

On macOS, run it inside an Alpine container (`apk add bash`, apk-tools 3 is
the default `apk` in current Alpine).

## End-to-end test

`tests/test_openwrt_docker.sh` is a multi-container **side-router** test: it
builds an OpenWrt router container that bridges an internal LAN to a WAN, puts
an HTTP + UDP-echo origin on the WAN and two clients on the LAN (whose only
route out is through the router), enables meow's transparent proxy, and asserts
the full data path — TCP **and** UDP TPROXY (each client's flow shows up in
meow's log), DNS hijack (fake-ip answer), the REST API + built-in panel, and
that the LuCI Clients view + ACL ship. It is hermetic (the origin is on an
RFC 5737 test-net so it is actually proxied, not bypassed as a private range)
and needs no physical NIC or real LAN.

The CI `openwrt` job runs this suite, including package installation, shipped
config validation, mixed-port HTTP relay, service stop/restart, and LuCI: `rpcd`
loads the `luci-app-meow` ACL group and a root `ubus` login expands the meow
file/exec grants, and the Clients view is registered in the on-device menu.

```sh
# requirements: docker, cargo-zigbuild + zig (or MEOW_BINARY), and the
# Docker host kernel with nftables TPROXY support.
# MEOW_REQUIRE_DOCKER=1 makes missing prerequisites fail (used in CI).
bash tests/test_openwrt_docker.sh
# KEEP=1 leaves the containers/networks up for inspection.
```

`tests/test_luci_meow.sh` statically validates the `luci-app-meow` package with
no device or container: it parses every view (the way LuCI loads them), checks
the menu and ACL JSON, and cross-checks the wiring — every menu view has a view
file and vice-versa, `require tools.*` modules exist, and the ACL's exec grants
for meow's own scripts reference files the package actually ships and installs.

```sh
# requirements: node + jq (SKIPs otherwise)
bash tests/test_luci_meow.sh
```

## Not yet provided

- An opkg feed (per-release ipks only; `opkg update`-able feed may come
  later once this stabilizes).
- An apk repository/feed (per-release `.apk` files only; they are unsigned).
- 32-bit arm / mips release ipks — the static armv7 tarball
  (`meow-<ref>-armv7-unknown-linux-musleabihf.tar.gz`) covers 32-bit arm
  without a package; mips has no release artifact (boring-sys, required
  by every feature bundle, does not build there).
