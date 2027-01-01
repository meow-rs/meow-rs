# AGENTS.md

This file provides guidance to Codex (Codex.ai/code) when working with code in this repository.

## Project Overview

meow-rs is a Rust implementation of the [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta) proxy kernel. It provides rule-based tunneling with support for multiple proxy protocols (Shadowsocks, Trojan, VLESS, VMess, Hysteria2, Snell, AnyTLS, WireGuard, MASQUE, TrustTunnel, HTTP, SOCKS5, Direct, Reject), transparent proxy (nftables/pf) and TUN, DNS with snooping/FakeIP/DoH/DoT/DoQ, and a REST API for runtime control. Licensed under MIT.

## Commit Scope

Use `module` as the Conventional Commits scope for changes to Meow's module system.
Meow uses the Surge Module format for compatibility with the Surge ecosystem.

For example, write `fix(module): handle script timeouts`. Avoid `fix(surge)`.

## Build Commands

```bash
# Build (requires Rust 1.91+, pinned via workspace rust-version; the
# repo pins a specific channel via rust-toolchain.toml — see its header)
cargo build --release

# Run with config
./target/release/meow -f config.yaml

# Test config validity
./target/release/meow -f config.yaml -t

# Run all unit tests
cargo test --lib

# Run specific integration/test suites
cargo test --test rules_test           # rule matching tests
cargo test --test trojan_integration   # embedded mock server, no external deps
cargo test --test shadowsocks_integration  # requires ssserver (see below)
cargo test -p meow-proxy --features snell --test snell_server_docker_integration  # requires Docker; real Snell v3 + v6 servers
bash tests/test_tproxy_docker.sh             # Docker-based tproxy e2e tests

# Install ssserver for SS integration tests
cargo install shadowsocks-rust --features "stream-cipher aead-cipher-2022" --locked

# Run tests for a single crate
cargo test -p meow-dns --lib

# Lint
cargo clippy --all-targets
```

## Manual Real-Node Smoke Tests

Real-node tests are opt-in and must never run in CI. Use this flow to test any
single outbound proxy type end-to-end through the real app path: config parser
→ tunnel routing → listener → adapter → remote server. It applies to Snell,
VLESS, VMess, Trojan, Hysteria2, AnyTLS, or any future outbound with a Clash
Meta-style `proxies:` entry.

Keep node secrets in environment variables or temporary files under `/tmp`; do
not commit PSKs, UUIDs, passwords, private subscription files, or expanded
provider nodes.

### Generic single-proxy curl smoke

Create a temporary one-node config under `/tmp`. Replace only the proxy block
with the outbound being tested and keep `rules: [MATCH,<name>]` so every curl
request must use that proxy.

```bash
cat >/tmp/meow-one-proxy.yml <<'EOF'
mixed-port: 18080
mode: rule
log-level: debug
ipv6: false
allow-lan: false

dns:
  enable: true
  listen: 127.0.0.1:18053
  nameserver:
    - 1.1.1.1

proxies:
  - name: sample
    type: <proxy-type>
    server: <server>
    port: <port>
    # Add the fields required by this proxy type, such as:
    # password, uuid, psk, cipher, tls, servername, reality-opts,
    # transport options, obfs options, udp, alpn, client-fingerprint.

rules:
  - MATCH,sample
EOF
```

If the proxy type needs Cargo features, add them to both `cargo run` commands
below.

Config validation:

```bash
cargo run -p meow-app -- -f /tmp/meow-one-proxy.yml -t
```

Start meow:

```bash
RUST_LOG=meow=debug,meow_config=debug,meow_proxy=debug,meow_tunnel=debug \
cargo run -p meow-app -- -f /tmp/meow-one-proxy.yml
```

Default HTTPS curl:

```bash
curl -fsS --max-time 30 \
  --proxy socks5h://127.0.0.1:18080 \
  https://www.gstatic.com/generate_204 \
  -o /tmp/meow-generate-204.out \
  -w 'http_code=%{http_code} http_version=%{http_version} time_total=%{time_total}\n'
```

HTTP/1.1 comparison:

```bash
curl -fsS --http1.1 --max-time 30 \
  --proxy socks5h://127.0.0.1:18080 \
  https://www.gstatic.com/generate_204 \
  -o /tmp/meow-generate-204-http11.out \
  -w 'http_code=%{http_code} http_version=%{http_version} time_total=%{time_total}\n'
```

Expected result: both curl commands return `http_code=204`. Default curl may
report `http_version=2` when local curl and the target negotiate HTTP/2; keep
the `--http1.1` comparison because some transport bugs only show up on one of
the two HTTPS paths.

## Architecture

```
Listeners (HTTP/SOCKS5/Mixed/TProxy/TUN/WireGuard/AnyTLS/VLESS)
        |
        v
    Tunnel (routing engine)  <-->  DNS Resolver (Normal/Snooping)
        |
    Rule Matching Engine
        |
        v
  Proxy Adapters / Groups  --->  Remote Server

  REST API Server (Axum)   --->  Runtime control
```

### Workspace Crates

The workspace has 20 crates:

| Crate | Purpose |
|-------|---------|
| `meow-common` | Core traits and types (`ProxyAdapter`, `Rule`, `Metadata`, `ConnContext`) — the "contracts" crate |
| `meow-trie` | Domain trie for efficient pattern matching |
| `meow-lwip` | Vendored `lwip` fork (lib name `lwip`) for TUN TCP/UDP stack, gated behind `listener-tun` |
| `meow-wireguard` | Vendored `boringtun` fork (Noise handshake + packet framing) over BoringSSL AEAD + RustCrypto BLAKE2s/X25519 |
| `meow-wgstack` | Shared smoltcp/Tokio plumbing for WireGuard outbound and inbound listeners |
| `meow-transport` | Composable stream transports & BoringSSL crypto primitives — BoringSSL TLS/ECH/uTLS, REALITY, AnyTLS stream framing/session pool, WebSocket, gRPC, HTTP/2, HTTP Upgrade, XHTTP |
| `meow-proxy` | Proxy protocol adapters (SS, Trojan, VLESS, VMess, Hysteria2, Snell, AnyTLS, WireGuard, Tailscale, MASQUE, TrustTunnel, HTTP, SOCKS5, Direct, Reject) and groups (Selector, URLTest, Fallback, LoadBalance, Relay) |
| `meow-rules` | Rule matching engine and parser (domain, IP-CIDR, GeoIP, GeoSite, ASN, Tailscale, process, logic composition) |
| `meow-module` | Surge module and script declaration parser |
| `meow-quickjs` | Vendored QuickJS-NG engine and Rust standard-library wrapper for Linux script hooks |
| `meow-http` | Host-scoped HTTPS processing, header rewrites and HTTP hooks (QuickJS-NG on Linux, JavaScriptCore on macOS and iOS) |
| `meow-dns` | DNS resolver, cache, DNS snooping (IP→domain reverse table), FakeIP, DoH/DoT/DoQ, UDP/TCP server |
| `meow-tunnel` | Core routing engine: TCP/UDP relay, compiled rule IR dispatch, connection statistics |
| `meow-listener` | Inbound protocol handlers (Mixed/HTTP/SOCKS5/TProxy/Redir, plus feature-gated TUN, Shadowsocks, WireGuard, Tailscale, AnyTLS, and VLESS Vision/REALITY server inbounds) |
| `meow-config` | YAML configuration parsing, validation, subscriptions, and proxy/rule providers |
| `meow-api` | REST API server (Axum) for proxies, rules, connections, configs, traffic, DNS query, and embedded UI |
| `meow-app` | Daemon entry point (`main.rs`) — wires config → tunnel → listeners → DNS → API |
| `meow-bench` | Standalone benchmark harness (`publish = false`) |
| `meow-cli` | Companion CLI for controlling a running `meow` daemon over its REST API (`publish = false`) |
| `meow-testkit` | Shared loopback AnyTLS server (`LoopbackAnytlsServer`) and `rustls` certificate fixtures (`publish = false`) |

### Startup Flow

`meow-app/src/main.rs` → parse CLI args → `meow_config::load_config()` → create `Tunnel` → spawn DNS server, API server, and every configured listener (Mixed/SOCKS/HTTP/TProxy/TUN plus feature-gated server inbounds) as tokio tasks → await SIGINT/SIGTERM.

### Server-inbound notes

Feature-gated server inbounds live in `meow-listener`: WireGuard (`listener-wireguard`), AnyTLS (`listener-anytls`) and VLESS Vision (`listener-vless`). The VLESS listener terminates `xtls-rprx-vision` over TLS 1.3 or REALITY, routes TCP plus XUDP through the tunnel, stamps the authenticated user for `IN-USER`, and keeps REALITY cover traffic separate from authenticated flows. Its full contract is [docs/specs/listener-vless.md](docs/specs/listener-vless.md); flow metadata is `ConnType::Vless`, matchable via `IN-TYPE,VLESS`.

### Key Patterns

- **`ProxyAdapter` trait** (`meow-common/src/adapter.rs`) — all proxy protocols implement this async trait for TCP connect and UDP relay
- **`Rule` trait** (`meow-common/src/rule.rs`) — all rule types implement this for matching against `Metadata`
- **Proxy groups** (`meow-proxy/src/group/`) — Selector, URLTest, Fallback wrap multiple adapters with selection strategies
- **Tunnel** (`meow-tunnel/src/tunnel.rs`) — central `Arc`-shared routing engine; holds proxies, rules, DNS resolver, connection stats

### Adding New Proxy Protocols

1. Implement `ProxyAdapter` trait in a new file under `meow-proxy/src/`
2. Add the adapter type variant to `AdapterType` enum in `meow-common/src/adapter_type.rs`
3. Register parsing in `meow-config/src/proxy_parser.rs` (or a protocol submodule under `meow-config/src/proxy_parser/`)

### Adding New Rule Types

1. Implement `Rule` trait in `meow-rules/src/`
2. Add the rule type variant to `RuleType` enum in `meow-common/src/rule.rs`
3. Register parsing in `meow-rules/src/parser.rs`

## Key Dependencies

- **Async runtime**: tokio (multi-threaded)
- **TLS / crypto**: BoringSSL (`meow-transport::tls::TlsLayer`, `boring`/`tokio-boring`, plus `quiche` with `boringssl-boring-crate` for QUIC); `rustls` is dev-dependencies only
- **Proxy protocols**: `shadowsocks` crate for SS; TLS for Trojan/VLESS/VMess/HTTP/SOCKS5 goes through `meow-transport`
- **DNS**: `hickory-proto` (in-tree client, resolver, FakeIP, and server)
- **Web framework**: axum + tower
- **GeoIP**: `maxminddb`
