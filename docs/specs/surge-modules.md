# Surge modules

The `surge-module` Cargo feature ships in `meow-app/full`. Linux builds embed
[QuickJS-NG](../../crates/meow-quickjs/README.md) through a Rust standard-library
wrapper. Building the vendored engine requires a C11 compiler and archiver
for the target. macOS and iOS use JavaScriptCore with the private WebKit
interrupt API `JSContextGroupSetExecutionTimeLimit`.

To omit the script engine, enable only `meow-config/surge-module-core` or build `meow-app` with
`--no-default-features --features minimal,surge-module-core`. Core loads module
rules, MITM hostnames and header rewrites. It retains script declarations and
warns that execution is unavailable. Cargo combines features across dependencies,
so check the final build for other users of `surge-module`, `meow-http/scripts`
or its compatibility alias `meow-http/jsc`.

Embedders use `build_config` to load the sources. The daemon runs
`meow_app::module_refresh::run_loop` for periodic HTTP refresh.
Embedders pass `config.https` to `Tunnel::update_routing_with_https` along
with the proxies, rules, sub-rules and registry from the same build.

## Module and script lists

`module` loads whole `.sgmodule` files. Each can contribute rules, HTTPS
directives and any number of script declarations. `script` accepts individual
named Surge script declarations. Either key can appear alone or alongside
the other. On Linux, macOS and iOS, `surge-module` runs HTTP scripts for hosts
selected by the active `mitm` policy.

```yaml
module:
  - https://example.org/first.sgmodule
  - https://example.org/second.sgmodule
script:
  - 'inspect = type=http-request, pattern=^https://api\.example\.org/, script-path=inspect.js'
  - 'inspect = type=http-response, pattern=^https://api\.example\.org/, script-path=reply.js, requires-body=true'
```

The local profile also accepts a `[Module]` URL list and a pasted `[Script]`
section from a Surge expanded profile. Keep one declaration per line. A
literal block or a quoted YAML item preserves the `#!FROM-MODULE:` comment.

```yaml
module: |
  [Module]
  https://example.org/first.sgmodule
  https://example.org/second.sgmodule
script: |
  [Script]
  inspect = type=http-response, pattern=^https://api\.example\.org/, script-path=reply.js, requires-body=true #!FROM-MODULE:Example
```

The `module` list accepts HTTP(S) URLs and named sources in the same sequence.
Each bare URL uses a stable digest as its name. Use named entries for
different arguments on the same URL. The earlier `surge-modules` key is
accepted as an alias. Saving emits a `module` sequence and preserves the
standalone `script` source. Expanded scripts stay out of the saved profile.

## Named sources

```yaml
module:
  - name: Local blocklist
    type: inline
    arguments:
      policy: REJECT
    content: |
      #!name=Local rules
      #!arguments=policy:DIRECT
      [Rule]
      DOMAIN-SUFFIX,ads.example.org,{{{policy}}}
  - name: Office
    type: file
    path: modules/office.sgmodule
    enabled: false
  - name: Remote
    type: http
    url: https://example.org/remote.sgmodule
    interval: 86400
    enabled: false
rules:
  - MATCH,DIRECT
```

Each name must be unique. Enabled entries (the default) contribute rules in
list order before the profile's `rules`. The first matching rule wins.
`GET /rules` shows the effective order and hit counts. Use those indexes to
edit, delete or reorder base rules. Edit module rules in their source and
reload with `PUT /configs`. The saved YAML keeps the declarations and base
rules.

## Supported syntax

- `#!arguments` provides comma-separated names and optional defaults.
  References such as `{{{policy}}}` are case-sensitive. Policies must already
  exist in Meow.
- `#!system=Linux` selects Linux and `#!system=mac` selects macOS. A list such as
  `#!system=iOS, mac` selects any listed platform. `#!requirement=SYSTEM=='iOS'`
  and leading or trailing `#!REQUIREMENT` checks support `=`, `==` and `!=` on SYSTEM.
  Other expressions, including CORE_VERSION checks, fail validation.
- `[Rule]` supports `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`,
  `IP-CIDR` and `IP-CIDR6` (optional `no-resolve`), `SRC-IP`, `SRC-IP-CIDR`,
  `PROCESS-NAME`, `DEST-PORT`, `SRC-PORT`, `IN-PORT` and `PROTOCOL` for TCP
  and UDP. Meow maps `DEST-PORT` to `DST-PORT` and `PROTOCOL` to `NETWORK`.

### Script declarations

Inside a module, each named `[Script]` entry adds one item to
`meow_module::Module::scripts`. After preparation, `RawConfig::scripts()`
iterates enabled modules in profile order and then standalone scripts.
`Entry::scripts()` exposes one module. Both preserve declaration order
and repeated names. `Script::from_module` reports the expanded profile's
`#!FROM-MODULE:` label, falling back to the module's `#!name` or entry name.
Standalone declarations without a label have no module attribution.
Module expansion ends at configuration load or refresh. The tunnel receives
the merged routing rules and an HTTPS policy with hostname matchers, header
rewrites and ordered request and response hooks. Scripts from either source
use the same execution path.
Each phase executes its first matching script after header rewrites.
Patterns use Rust regex syntax. Quoted options decode `\"` and `\\` while
preserving regex escapes such as `\d`. A request script can change the path
and query within the routed HTTPS origin. The host comparison ignores case
and a trailing DNS dot, and treats port 443 as the HTTPS default. Response matching uses
the resulting URL with the original routed authority.

```ini
[Script]
request = type=http-request, pattern=^https://api\.example\.org/, requires-body=1, max-size=0, debug=1, script-path=https://example.org/request.js
reply = type=http-response, pattern=^https://api\.example\.org/, script-path=https://example.org/reply.js
```

### Standalone script example

Set `mitm.hostname` to supply the initial list before module patches.
The script below runs on matched HTTP/1.1 responses after TLS termination.

```yaml
mitm:
  ca-p12: "<Base64 PKCS#12>"
  ca-passphrase: "<passphrase>"
  hostname:
    - api.example.org
script:
  - 'inspect = type=http-response, pattern=^https://api\.example\.org/probe, script-path=reply.js, requires-body=true, argument=verified'
rules:
  - MATCH,DIRECT
```

Save the following as `reply.js` in the profile directory.

```js
const data = JSON.parse($response.body);
data.probe = $argument;
$done({body: JSON.stringify(data)});
```

- Each invocation has a new JavaScript context. The request and response
  hooks share `$request.id`. Inputs include `$request`, `$response` on replies,
  optional `$argument`, `$script` and `$environment.system` (`Linux`, `macOS` or `iOS`).
  `$environment["surge-version"]` is the string `"0.0.0"`. Libraries such as
  `@nsnanocat/util` can select the Surge API by presence while version checks
  for specific Surge releases remain conservative. Use
  `$environment["meow-version"]` for the Meow kernel version.
- `$done()` and `$done(null)` pass the message through. Return `headers` to
  replace editable fields, `body` to replace buffered content, `url` on requests or numeric
  `status` on replies. Meow owns Host and HTTP framing fields. A request can
  return `{response: {status: 200, body: "ok"}}` to skip the upstream HTTP
  request after TLS setup. `{abort: true}` terminates the connection.
  A URL must stay on the routed HTTPS origin. A response status must be
  in 200–599. A local response is exclusive with request edits. An invalid
  URL, status, header or body discards the entire edit and forwards the
  original message. Explicit aborts and HTTP stream errors still terminate
  processing. HEAD and 204, 205 and 304 replies omit the payload.
- `requires-body=true` buffers text as UTF-8 or a `Uint8Array` with
  `binary-body-mode=true`. Empty bodies produce an empty string or a
  zero-length array. Meow requests identity encoding and can decode a single
  gzip or deflate coding. Other or stacked codings skip the body hook.
  The engines exchange native strings and byte views separately from JSON
  metadata. Body limits count bytes (UTF-8 for text). A typed view transfers
  its selected range. `$done` and queued `$httpClient` calls capture a snapshot
  so subsequent mutations cannot change it or the original wire body.
  `full-header-mode=true` uses an array of `{field, value}` entries to retain
  duplicate fields.
- `max-size` bounds buffered input including decompression. The hard limit
  is 1 MiB on iOS and 10 MiB on Linux and macOS, also used for 0, -1 or an omitted
  limit. Oversized requests fail and oversized responses stream through.
  Across connections, wire and decompressed buffers share 128 MiB on
  Linux and macOS or 16 MiB on iOS. Capacity is reserved as frames arrive
  and stays charged through worker queuing and replay. When the budget
  runs out, requests requiring buffering fail and response hooks are
  skipped. The client receives the buffered prefix and the remaining stream.
  VM heaps, host calls and transport buffers use additional memory.
  Meow reads the body before requesting one of two execution slots on iOS
  or four on Linux and macOS. A session keeps its VM on the same thread
  and yields its slot while waiting for a timer or network event. At most
  four sessions on iOS or eight on Linux and macOS may be resident.
  `timeout` covers queuing, execution, HTTP calls, timers and callbacks. It
  defaults to five seconds and accepts positive values up to 120 seconds.
  Each hook can spend at most 30 seconds executing across all turns, including
  Promise jobs and synchronous host calls. This budget pauses while the VM
  yields its slot and resumes with the time left when it reacquires one.
  Exceptions, missing completion and timeouts leave the message intact.
  Linux gives each invocation a fresh QuickJS-NG runtime with a 128 MiB
  allocation limit and a 512 KiB engine stack limit. Promise jobs and host
  callbacks share the invocation deadline. The allocation limit covers
  the engine heap. HTTP buffers and host data use additional memory.
  QuickJS-NG checks for interrupts during bytecode execution. Compilation
  and native operations such as large BigInt arithmetic can finish after
  the deadline. Meow passes the HTTP message through at timeout, rejects
  further host calls and releases the worker slot when the VM returns.
  The Linux build omits the JavaScript `Atomics` API.
- `$persistentStore.read(key)` and `.write(data, key)` use private files
  under `surge-store`. The default key identifies the script path.
  Explicit keys are shared within the profile directory. Meow hashes keys
  for storage, so URLs and slash-separated names are valid. Values are capped
  at 4 MiB and writing null removes an entry.
- `setTimeout(fn, delayMs, ...args)` schedules a one-shot callback. Use
  `clearTimeout(id)` to cancel it. A session can hold 64 timers. Admission
  returns zero at the limit. Promise jobs run before the next event.
  The first `$done` cancels timers and outstanding requests with callbacks.
  Dropping a suspended invocation cancels its pending I/O.
- `$httpClient` supports `get`, `post`, `put`, `delete`, `patch`, `head` and
  `options`. Supply a URL or options with `url`, `headers`, `body`, `timeout`
  (seconds, default 5), `binary-mode` and `full-header-mode`. Callbacks receive
  `(error, response, data)`. Use `max-response-size` (bytes) to reduce the
  platform body cap. The request timeout covers queueing and redirects.
  - `policy` defaults to `DIRECT`. A named outbound uses the admitted profile's
    proxy or group. Unknown names and temporary `policy-descriptor` values
    return a callback error. Internal requests dial the outbound directly
    and verify TLS with system and profile upstream roots.
  - Each profile generation caches up to 16 idle HTTP/1.1 connections for
    30 seconds, keyed by origin and policy. Groups and chained proxies dial
    afresh to observe selection changes.
  - `auto-redirect` defaults to true. Follow at most five 301, 302, 303, 307
    or 308 redirects. Cross-origin hops carry only Content-Type and
    Content-Encoding when replaying a body. HTTPS downgrades and URLs
    with credentials fail.
  - `auto-cookie` defaults to true. Up to 64 cookies live inside one invocation,
    scoped to the exact origin and policy, even for a parent Domain.
    Path, Secure, Max-Age and Expires apply. Explicit cookies override
    matching names. Set `auto-cookie` to false to skip storage and
    automatic sending.
  A callback is optional. Requests queued without a callback before `$done`
  still run within the script deadline. Each session allows 16 HTTP calls,
  four in flight at a time, within 256 total host calls. Request and response
  bodies and serialized HTTP metadata have a cumulative budget of 4 MiB
  on iOS or 40 MiB on Linux and macOS.
- `console.log` uses debug tracing. `$notification.post(title, subtitle, body)`
  emits an event for `meow_http::script::subscribe_notifications()`.
  The embedding app handles presentation.

### Diagnostics and local tests

The controller exposes active hooks in phase order at `GET /scripts` and the
latest 256 events (oldest first) at `GET /scripts/logs`. Both use REST
authentication. The history belongs to the admitted policy. A replacement
starts a fresh history. Events include explicitly matched and excluded
hostnames, TLS stage, script and module labels, request and session IDs,
timing in microseconds, buffered size and outcome. URLs, headers, bodies,
script arguments and raw exceptions stay out of these records.

```sh
meow-cli script list
meow-cli script logs --follow
meow-cli script test reply.js --input fixture.json
```

Use the sibling full-featured `meow` executable on Linux or macOS. A test
runs a trusted local file with an in-memory store and real HTTP host calls.
The CLI prints JSON including the resulting headers and UTF-8 body.
A thrown exception can include the guest stack and line number locally.
Omit `response` to exercise a request hook.

```json
{"request":{"url":"https://api.example.org/probe"},"response":{"status":200,"body":"{}"},"argument":"verified"}
```

### HTTP Capture

The `http-capture` build feature ships in `full`. It can also run with
`minimal,http-capture`, which includes MITM and header rewrites. Recording
starts only on demand. All capture operations require a non-empty controller
secret and Bearer authentication, including on loopback. Use the built-in
dashboard's **HTTP Capture** tab or run:

```sh
meow-cli capture start --host api.example.org --keyword /probe
# Exercise the endpoint through Meow.
meow-cli capture stop
meow-cli capture list
meow-cli capture show 0
meow-cli capture save
meow-cli capture clear
meow-cli capture saved
meow-cli capture export --saved "$SESSION_ID" > trace.ndjson
meow-cli capture clear --saved "$SESSION_ID"
```

Set `SESSION_ID` to a UUID from `capture saved`. Each tunnel holds one
current session. Starting replaces a stopped session. Stop freezes partial
entries immediately. Clear discards the current session, including active
entries. Old stream observers cannot update a later session. Export reads a
stopped session one record at a time. A save writes a transaction to
`capture/sessions.db` under the Meow home. Repeated saves of the same
session are idempotent. The sixth distinct save evicts the oldest. Treat
the database and exports as private plaintext. Keep `external-ui` in a
separate directory. Meow rejects a save within the public UI root. If the
UI root contains an existing archive at startup, Meow serves its built-in
dashboard instead.

| Start option | Default | Meaning |
| --- | --- | --- |
| `--host` | any | Exact hostname without a port, case insensitive |
| `--keyword` | any | Case-sensitive substring of the original URL |
| `--seconds` | 180 | Recording time, 1–3600 seconds |
| `--limit` | 100 | 1–500 exchanges. At the limit, admit no more and finish in-flight responses within the time and byte limits. |
| `--max-bytes` | 8388608 | Combined preview, header and URL budget, 1024–33554432 bytes. iOS uses 4194304 as default and maximum. |
| `--body-bytes` | 65536 | Prefix per stage, 0–1048576 bytes. Zero retains headers and byte counts. |

Both filters must match. The budget counts data across stages, including
duplicate previews, and excludes allocator overhead and API serialization.
The recorder redacts Authorization, Proxy-Authorization, Cookie, Set-Cookie
and X-Api-Key values before storing headers. Paths, query strings, other
fields and body previews can still contain secrets.

- Plain HTTP on HTTP and mixed listeners records the client request and
  final response. Interim responses, chunk framing, trailers and bytes
  following a protocol upgrade are excluded.
- HTTPS records only HTTP/1.1 already handled by the MITM policy. A normal
  exchange includes the request before rewrites, the upstream request,
  the origin response and the final response. A local script reply omits
  both upstream stages. Match `request_id` to `/scripts/logs` when present.
- The recorder observes frames consumed during forwarding. It never drains
  an unread upload. Content encodings such as gzip remain on the observed
  bytes. A message can be complete and its retained preview truncated.
  An interrupted response keeps `complete: false`.

See the [controller reference](../../website/reference/rest-api.md#http-capture)
for session and record endpoints.

### Native HTTPS processing

Configure the signing identity directly in the local profile. `ca-p12` is
a standard Base64 string containing a PKCS#12 archive with the CA certificate
and private key. `ca-passphrase` is its nonempty passphrase. Quote both
strings to preserve their exact values. Clients must trust the public CA.
An optional `upstream-ca-file` adds PEM roots for private origins.
Meow also accepts `surge-mitm` on input and saves the section as `mitm`.

```yaml
mitm:
  ca-p12: "<Base64 PKCS#12>"
  ca-passphrase: "<passphrase>"
module:
  - name: Example
    type: inline
    content: |
      [MITM]
      hostname = %APPEND% api.example.org, dev.example.org:8443
      [Header Rewrite]
      http-request ^https://api\.example\.org/probe header-add X-Probe meow
      http-response ^https://api\.example\.org/probe header-del X-Internal
rules:
  - MATCH,DIRECT
```

To create a CA, omit both fields and run
`meow-cli -f ./config.yaml mitm generate`. The [local CLI](../../website/guide/meow-cli.md#mitm-certificates)
creates a ten-year, self-signed P-256 CA with a path length of zero and a
random 256-bit passphrase. It validates the identity with the startup
importer and writes both strings into the profile in one atomic update.
Keep the profile and its backups private. The `mitm export FILE` and
`mitm install` commands export or install only the public certificate.

- Only the local profile selects the signing identity and upstream trust. A profile
  without `mitm` keeps ordinary TCP forwarding and warns about
  inactive HTTPS directives.
- `hostname` replaces the list. `%APPEND%` adds entries at the end and
  `%INSERT%` adds them at the front. Empty comma-separated items are skipped.
  The first matching entry wins. Place a `-` exclusion before a broader
  wildcard, as in `-skip.example.org, *.example.org`.
  DNS names support `*`, `?`, an optional
  port (default 443) and `:0` for any port. TProxy and Redir use the
  hostname recovered from FakeIP, DNS mapping or the configured sniffer.
  A bare IP destination follows the ordinary relay.
- Meow checks the first six bytes for a TLS ClientHello on matched connections.
  This takes at most 15 seconds or the configured TCP idle limit if shorter. Plain TCP,
  including protocols with a server greeting, follows the ordinary relay.
  Reject and in-process DNS policies, including those selected by a group,
  bypass HTTPS processing.
- For TLS, Meow signs a per-host leaf, terminates client TLS and
  verifies the origin chain and hostname through the selected adapter.
  Each request must target the same authority. A failed handshake closes
  the connection. The handler supports HTTP/1.1 and streams request and
  response bodies. When the origin requires closure, Meow marks the final
  response with `Connection: close`. Each signing identity caches up to 64 leaves for at most
  12 hours and checks validity on reuse. Leaf validity starts up to one day
  before issuance and stays within the CA's validity period.
- Each policy permits 32 concurrent HTTPS sessions. Waiting for a slot and
  completing the two TLS handshakes each have a 15-second budget. Each HTTP
  request header, including the next request on a keep-alive connection,
  has a 10-second deadline. The tunnel uses a positive `tcp-idle-timeout`
  or a 60-second fallback for HTTPS. Client and upstream I/O reset this
  idle timer. It pauses during script queuing and execution.
- Header rules use Rust regexes against full HTTPS URLs in declaration
  order. `header-add` appends a value, `header-replace` replaces an existing
  field, and `header-del` removes the field. The default phase is
  `http-request`. Admission rejects edits to routing and framing headers.
  Outside quotes, whitespace before `#`, `;` or `//` starts an inline comment.
  Put the semicolon directly after a media type, as in `text/html; q=0.9`.

## Resources and updates

Files follow Meow's safe-path policy under `-d` or the config directory.
HTTP(S) sources use direct downloads and an on-disk cache when a directory
is available. Startup and reload prefer cached data. The default refresh
interval is 86400 seconds. Zero disables periodic updates. Both module and
script intervals are capped at ten years. Offline
validation (`meow -t`) reads the cache and reports uncached sources as
skipped. Each module is limited to 4 MiB of UTF-8 input, 64 KiB per line
and 4 MiB of expanded directives.

Local script paths follow the same directory policy. Reload the profile to
pick up edits, including scripts with `debug=1`. Relative script references in
downloaded modules resolve against the module URL. Remote JavaScript is
cached in `surge-scripts`; `script-update-interval` defaults to 86400 seconds,
and either 0 or -1 disables periodic refresh. When several declarations share
one URL, the shortest positive interval applies. A script file is limited to
4 MiB and the combined source budget is 16 MiB. Syntax checks run before activation.
Scripts can see matched decrypted traffic, issue direct or proxied requests and write
to the profile store. Use trusted sources.

A refresh must pass rule and policy validation before publication. An identical
download updates the cache timestamp only for the active generation. A failed
fetch, a response that empties a previously populated rule, HTTPS or script
list, or a response for a superseded configuration leaves the last admitted
snapshot in use.

## Divergences from upstream

This is a Meow extension for [Surge modules](https://manual.nssurge.com/profile/module.html).
The [ADR-0002](../adr/0002-upstream-divergence-policy.md) classifications apply.

| Case | Class | Behavior |
| --- | --- | --- |
| Unknown rule types, unsupported modifiers, missing policies or missing build feature | A | Reject the candidate even in lenient mode to avoid changing the selected route silently. |
| HTTP Capture | A | Opt-in client diagnostics require controller authentication, redact credential headers and persist only explicit saves. |
| Local MITM CA management | A | Only an explicit CLI install changes client trust. Generation reuses a valid signing identity and stops on partial or invalid credentials. |
| HTTPS directives | A | Process selected DNS destinations over TLS and HTTP/1.1. Unsupported MITM keys and header operations fail validation when HTTPS processing is enabled. |
| `[Script]` | A | Execute `http-request` and `http-response` on selected HTTPS connections on Linux, macOS and iOS. Retain other script types as declarations. |
| Other sections, including `[URL Rewrite]`, `[Body Rewrite]` and `[Map Local]` | A | Report the ignored section and source line. |
