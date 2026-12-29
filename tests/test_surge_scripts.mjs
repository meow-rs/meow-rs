// Run against a built meow binary. All keys, traffic and state are local to this test.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";

const run = promisify(execFile);
const binary = resolve(process.argv[2] ?? "target/debug/meow");
const system = { linux: "Linux", darwin: "macOS" }[process.platform];

async function listen(server) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    return server.address().port;
}

test("module request + standalone response through CONNECT and config reload", { timeout: 30000 }, async t => {
    assert.ok(system, "unsupported platform " + process.platform);
    const root = mkdtempSync(join(tmpdir(), "meow-scripts-"));
    let child;
    t.after(async () => {
        if (child?.kill()) {
            const timer = setTimeout(() => child.kill("SIGKILL"), 2000).unref();
            await once(child, "exit");
            clearTimeout(timer);
        }
        rmSync(root, { recursive: true, force: true });
    });
    const write = (name, data) => writeFileSync(join(root, name), data);
    const read = name => readFileSync(join(root, name));
    const openssl = (...args) => execFileSync("openssl", args, { cwd: root, stdio: "pipe" });
    // The client trusts the proxy CA. Meow verifies a separate local origin.
    for (const name of ["proxy", "origin"]) {
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=" + name, "-keyout", name + ".key",
            "-out", name + ".pem", "-addext", "basicConstraints=critical,CA:TRUE");
    }
    const archive = openssl("pkcs12", "-export", "-inkey", "proxy.key", "-in", "proxy.pem",
        "-passout", "pass:012345").toString("base64");
    // Import an external identity with a numeric-looking string passphrase.
    const ca = async (profile, ...args) => JSON.parse((await run(resolve(binary, "../meow-cli"),
        ["--json", "-f", profile, "mitm", "-d", root, ...args], { cwd: root })).stdout);
    write("external.yaml", `mitm:\n  ca-p12: "${archive}"\n  ca-passphrase: "012345"\n`);
    const external = await ca("external.yaml", "export", "external.pem");
    assert.deepEqual(read("external.pem"), read("proxy.pem"));
    assert.deepEqual(await ca("external.yaml", "generate"), external);
    await assert.rejects(ca("external.yaml", "export", "external.yaml"));
    assert.equal(external.generated, false);
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-subj", "/CN=fixture.test", "-keyout", "leaf.key", "-out", "leaf.csr");
    write("extensions", "subjectAltName=DNS:fixture.test,IP:127.0.0.1\n");
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "origin.pem", "-CAkey", "origin.key",
        "-set_serial", "42", "-days", "1", "-extfile", "extensions", "-out", "leaf.pem");

    const seen = [];
    const auxiliary = [];
    const origin = createServer({ key: read("leaf.key"), cert: read("leaf.pem") }, (req, res) => {
        let body = "";
        req.setEncoding("utf8");
        req.on("data", chunk => { body += chunk; });
        req.on("end", () => {
            if (req.url.startsWith("/aux")) {
                auxiliary.push({ path: req.url, socket: req.socket, cookie: req.headers.cookie });
                if (req.url === "/aux/start") {
                    res.writeHead(302, { Location: "/aux/end", "Set-Cookie": "session=yes; Secure; Path=/aux" });
                }
                res.end("aux");
                return;
            }
            if (req.url === "/stream") {
                res.writeHead(200, { "Content-Type": "application/octet-stream" });
                res.write(Buffer.alloc(200_000, 0xff));
                res.end("tail");
                return;
            }
            seen.push([req.url, req.headers["x-system"], body]);
            res.writeHead(200, { "Connection": "close" });
            res.end("origin");
        });
    });
    const port = await listen(origin);
    t.after(() => origin.close());
    const fetched = [];
    const modules = createHttpServer((req, res) => {
        fetched.push(req.url);
        switch (req.url) {
        case "/hooks/probe.sgmodule":
        case "/local/probe.sgmodule":
            res.end(`#!name=Local
#!system=${system}
[MITM]
hostname = fixture.test:${port}
[Script]
request = type=http-request,pattern=/probe$,requires-body=true,script-path=request.js
`);
            break;
        case "/hooks/request.js":
            res.end(read("request.js"));
            break;
        case "/local/request.js":
            res.end('$done({response: {status: 202, body: "local"}});');
            break;
        default:
            res.writeHead(404).end();
        }
    });
    const source = "http://127.0.0.1:" + await listen(modules);
    t.after(() => modules.close());
    // Let the daemon bind both sockets and discover its actual ports.
    write("config.yaml", `listeners:
  - {name: fixture, type: mixed, listen: 127.0.0.1, port: 0}
external-controller: 127.0.0.1:0
secret: fixture-controller
ipv6: false
hosts:
  fixture.test: 127.0.0.1
proxy-groups:
  - {name: ScriptRoute, type: select, proxies: [DIRECT, REJECT]}
rules: ['MATCH,DIRECT']
mitm:
  upstream-ca-file: origin.pem
module: ["${source}/hooks/probe.sgmodule"]
script: |
  reply = type=http-response,pattern=/probe/changed$,requires-body=true,script-path=reply.js
`);
    const generated = await ca("config.yaml", "generate");
    assert.equal(generated.generated, true);
    const profile = read("config.yaml").toString();
    const p12 = profile.match(/^  ca-p12: "([^"]+)"$/m)?.[1];
    const passphrase = profile.match(/^  ca-passphrase: "([^"]+)"$/m)?.[1];
    assert.ok(p12 && passphrase);
    assert.equal(existsSync(join(root, "private")), false);
    const exported = await ca("config.yaml", "export", "client.pem");
    const cert = new X509Certificate(read("client.pem"));
    assert.ok(cert.ca && cert.verify(cert.publicKey));
    assert.ok(Date.parse(cert.validFrom) <= Date.now() - 23 * 3600_000);
    assert.equal(generated.sha256, cert.fingerprint256.replaceAll(":", "").toLowerCase());
    assert.deepEqual(exported, { generated: false, sha256: generated.sha256 });
    assert.deepEqual(await ca("config.yaml", "generate"), exported);
    assert.ok(read("config.yaml").toString() === profile);
    write("request.js", `
        if (!$persistentStore.write($request.id, "id")) throw Error();
        $done({url: $request.url + "/changed", headers: {"X-System": $environment.system},
               body: $request.body.toUpperCase()});
    `);
    const reply = `
        if ($persistentStore.read("id") !== $request.id) throw Error();
        const cancelled = setTimeout(() => $done({status: 500}), 0);
        clearTimeout(cancelled);
        setTimeout(async suffix => {
            await Promise.resolve();
            $done({status: 201, body: $response.body + suffix});
        }, 1, "-first");
    `;
    write("reply.js", reply);
    write("fixture.json", JSON.stringify({ request: { url: "https://fixture.test/probe", body: "mock" } }));
    const sample = await run(binary, ["script-test", "request.js", "--input", "fixture.json"], { cwd: root });
    const report = JSON.parse(sample.stdout);
    assert.equal(report.body, "MOCK");
    assert.equal(report.url, "https://fixture.test/probe/changed");
    const runtime = join(root, "controllers");
    child = spawn(binary, ["-d", root, "-f", join(root, "config.yaml")], {
        cwd: root, stdio: ["ignore", "ignore", "inherit"],
        env: { ...process.env, MEOW_RUNTIME_DIR: runtime },
    });
    await once(child, "spawn");
    const entry = join(runtime, child.pid + ".json");
    for (let attempt = 0; attempt < 100 && !existsSync(entry); attempt++) {
        assert.equal(child.exitCode, null, "meow exited during startup");
        assert.equal(child.signalCode, null, "meow terminated during startup");
        await delay(50);
    }
    assert.ok(existsSync(entry), "meow controller failed to start");
    assert.deepEqual(fetched, ["/hooks/probe.sgmodule", "/hooks/request.js"]);
    const { controller, pid } = JSON.parse(readFileSync(entry, "utf8"));
    assert.equal(pid, child.pid);
    const base = "http://" + controller;
    const auth = { Authorization: "Bearer fixture-controller" };
    const api = (path, options = {}) => fetch(base + path, {
        ...options, headers: { ...auth, ...options.headers },
    });
    const response = await api("/listeners", { signal: AbortSignal.timeout(5000) });
    assert.equal(response.status, 200);
    const listeners = await response.json();
    const mixed = listeners.find(item => item.name === "fixture")?.port;
    assert.ok(mixed > 0, "missing mixed listener");
    async function check(expected) {
        const { stdout } = await run("curl", ["-q", "-fsS", "--max-time", "5", "--http1.1",
            "--noproxy", "", "--proxy", "http://127.0.0.1:" + mixed, "--cacert", join(root, "client.pem"),
            "--data", "input", "-w", " %{http_code}", "https://fixture.test:" + port + "/probe"]);
        assert.deepEqual(seen.shift(), ["/probe/changed", system, "INPUT"]);
        assert.equal(stdout, expected + " 201");
    }
    async function reload(source, status) {
        write("reply.js", source);
        const response = await api("/configs", {
            method: "PUT",
            signal: AbortSignal.timeout(5000),
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: "config.yaml" }),
        });
        assert.equal(response.status, status, await response.text());
    }
    const cli = async (...args) => (await run(resolve(binary, "../meow-cli"), ["--json", "capture", ...args],
        { env: { ...process.env, MEOW_CONTROLLER: controller, MEOW_SECRET: "fixture-controller" } })).stdout;
    assert.equal((await fetch(base + "/capture?token=fixture-controller")).status, 401);
    assert.equal(await get("/capture"), null);
    assert.deepEqual(await get("/capture/saved"), []);
    assert.equal(existsSync(join(root, "capture")), false);
    const invalid = await api("/capture", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: '{"body_bytes":1048577}',
    });
    assert.equal(invalid.status, 400);
    assert.equal(await get("/capture"), null);
    const session = JSON.parse(await cli("start", "--host", "fixture.test", "--keyword", "/probe"));
    assert.equal((await api("/capture/" + session.id + "/save", { method: "POST" })).status, 409);
    await check("origin-first");
    async function get(path) {
        const result = await api(path, { signal: AbortSignal.timeout(5000) });
        assert.equal(result.status, 200);
        return result.json();
    }
    const hooks = await get("/scripts");
    const settings = JSON.stringify(await get("/configs"));
    assert.ok(!settings.includes(p12) && !settings.includes(passphrase));
    assert.deepEqual(hooks.map(h => h.name), ["request", "reply"]);
    assert.equal(hooks[0].module, "Local");
    const records = await get("/scripts/logs");
    const [request, responseHook] = records.filter(row => row.script);
    assert.equal(request.result, "modified");
    assert.equal(request.body_bytes, 5);
    assert.ok(request.request_id);
    assert.equal(responseHook.request_id, request.request_id);
    assert.notEqual(responseHook.session_id, request.session_id);
    assert.ok(records.some(row => row.result === "established"));
    assert.doesNotMatch(JSON.stringify(records), /probe|origin-first|INPUT|request\.js/);
    const page = await get("/capture");
    assert.equal(page.entries.length, 1);
    assert.equal(page.entries[0].request_id, request.request_id);
    assert.equal(page.entries[0].complete, true);
    assert.equal(page.entries[0].status, 201);
    assert.equal(page.entries[0].url, "https://fixture.test:" + port + "/probe");
    assert.ok(!JSON.stringify(page).includes("body_base64"));
    const entryPath = "/capture/" + session.id + "/0";
    const detail = await get(entryPath);
    assert.equal(detail.upstream_url, page.entries[0].url + "/changed");
    assert.equal(detail.origin_status, 200);
    const body = data => Buffer.from(data.body_base64, "base64").toString();
    assert.deepEqual([detail.request, detail.upstream_request, detail.origin_response, detail.response].map(body),
        ["input", "INPUT", "origin", "origin-first"]);
    assert.ok(detail.upstream_request.headers.some(([key, value]) => key === "x-system" && value === system));
    assert.deepEqual(JSON.parse(await cli("show", "0")), detail);
    assert.equal((await api(entryPath)).headers.get("cache-control"), "no-store");
    await cli("stop");
    await cli("save");
    await cli("clear");
    assert.equal(await get("/capture"), null);
    assert.equal((await api(entryPath)).status, 404);
    assert.equal(JSON.parse(await cli("saved"))[0].id, session.id);
    assert.deepEqual(JSON.parse(await cli("export", "--saved", session.id)), detail);
    await cli("clear", "--saved", session.id);
    assert.deepEqual(await get("/capture/saved"), []);
    await reload("const =", 400);
    assert.deepEqual(await get("/scripts/logs"), records);
    await check("origin-first");
    await reload(reply.replace("-first", "-second"), 204);
    assert.deepEqual(await get("/scripts/logs"), []);
    await check("origin-second");

    const client = `
        // Only the profile's hosts table resolves this name. The script
        // client must dial through DIRECT without re-entering the MITM hook.
        const url = "https://fixture.test:${port}/aux/";
        $httpClient.get(url + "start", (err, response, data) => {
            if (err || data !== "aux" || response.status !== 200) throw Error();
            $httpClient.get({url: url + "group", policy: "ScriptRoute"}, error => {
                $done({status: 201, body: error ? "blocked" : "allowed"});
            });
        });
    `;
    await reload(client, 204);
    await check("allowed");
    const [start, end, group] = auxiliary;
    assert.equal(start.path, "/aux/start");
    assert.equal(start.cookie, undefined);
    assert.equal(end.path, "/aux/end");
    assert.equal(end.cookie, "session=yes");
    assert.equal(end.socket, start.socket);
    assert.equal(group.path, "/aux/group");
    assert.notEqual(group.socket, start.socket);
    assert.equal(group.cookie, undefined);

    const selection = await api("/proxies/ScriptRoute", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "REJECT" }), signal: AbortSignal.timeout(5000)
    });
    assert.equal(selection.status, 204, await selection.text());
    await check("blocked");
    assert.equal(auxiliary.length, 5);
    assert.equal(auxiliary[3].socket, start.socket);
    assert.equal(auxiliary[3].cookie, undefined);
    await reload(client, 204);
    await check("blocked");
    assert.notEqual(auxiliary[5].socket, start.socket);

    // Two unmodified, multi-frame downloads over the same CONNECT socket.
    await cli("start", "--limit", "2", "--body-bytes", "17");
    const streamUrl = "https://fixture.test:" + port + "/stream";
    const curl = ["-q", "-fsS", "--max-time", "5", "--http1.1", "--noproxy", "",
        "--proxy", "http://127.0.0.1:" + mixed, "--cacert", join(root, "client.pem")];
    const downloads = await run("curl", [...curl, "-w", "%{num_connects} %{size_download}\\n",
        "-o", "one", streamUrl, "-o", "two", streamUrl], { cwd: root });
    assert.equal(downloads.stdout, "1 200004\n0 200004\n");
    for (const file of ["one", "two"]) {
        assert.deepEqual(read(file), Buffer.concat([Buffer.alloc(200_000, 0xff), Buffer.from("tail")]));
    }
    assert.equal((await get("/capture")).stopped, "count");
    const stream = JSON.parse(await cli("show", "1"));
    for (const stage of [stream.response, stream.origin_response]) {
        assert.equal(stage.bytes, 200004);
        assert.equal(stage.truncated, true);
        assert.equal(stage.complete, true);
        assert.deepEqual(Buffer.from(stage.body_base64, "base64"), Buffer.alloc(17, 0xff));
    }

    // A local script response has no upstream HTTP exchange.
    // Earlier reloads must have used the cache. Switch URLs to load a new script.
    assert.equal(fetched.length, 2);
    write("config.yaml", read("config.yaml").toString().replace("/hooks/probe.sgmodule", "/local/probe.sgmodule"));
    await reload(reply, 204);
    assert.deepEqual(fetched.slice(2), ["/local/probe.sgmodule", "/local/request.js"]);
    await cli("start", "--limit", "1");
    const local = await run("curl", [...curl, "-w", " %{http_code}", "https://fixture.test:" + port + "/probe"]);
    assert.equal(local.stdout, "local 202");
    const shortCircuit = JSON.parse(await cli("show", "0"));
    assert.equal(body(shortCircuit.response), "local");
    assert.equal(shortCircuit.upstream_request, null);
    assert.equal(shortCircuit.origin_response, null);
    assert.equal(seen.length, 0);

    const plain = createHttpServer((req, res) => {
        req.resume();
        req.on("end", () => {
            res.writeHead(200, { "Set-Cookie": "private=yes", "Transfer-Encoding": "chunked" });
            res.write("first");
            res.end("second");
        });
    });
    const plainPort = await listen(plain);
    t.after(() => plain.close());
    await cli("start", "--keyword", "/plain", "--body-bytes", "6", "--limit", "1");
    const send = path => run("curl", ["-q", "-fsS", "--max-time", "5", "--http1.1", "--noproxy", "",
        "--proxy", "http://127.0.0.1:" + mixed, "-H", "Cookie: private=yes", "-H", "Transfer-Encoding: chunked",
        "--data-binary", "payload", "http://127.0.0.1:" + plainPort + path]);
    await send("/excluded");
    assert.equal((await get("/capture")).entries.length, 0);
    assert.equal((await send("/plain")).stdout, "firstsecond");
    const current = JSON.parse(await cli("list"));
    assert.equal(current.stopped, "count");
    assert.equal((await api("/capture/" + session.id, { method: "DELETE" })).status, 404);
    const plainRecord = JSON.parse(await cli("show", "0"));
    assert.equal(plainRecord.url, "http://127.0.0.1:" + plainPort + "/plain");
    assert.doesNotMatch(JSON.stringify(plainRecord), /private=yes/);
    assert.equal(body(plainRecord.request), "payloa");
    assert.equal(body(plainRecord.response), "firsts");
    assert.equal(plainRecord.response.bytes, 11);
    assert.equal(plainRecord.response.truncated, true);
    assert.equal(plainRecord.request.complete, true);
    await cli("clear");
});
