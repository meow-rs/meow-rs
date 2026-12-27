// Run against a built meow binary. All keys, traffic and state are local to this test.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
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
    openssl("pkcs12", "-export", "-inkey", "proxy.key", "-in", "proxy.pem",
        "-out", "proxy.p12", "-passout", "pass:test");
    write("pass", "test\n");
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
            seen.push([req.url, req.headers["x-system"], body]);
            res.writeHead(200, { "Connection": "close" });
            res.end("origin");
        });
    });
    const port = await listen(origin);
    t.after(() => origin.close());
    // Let the daemon bind both sockets and discover its actual ports.
    write("config.yaml", `listeners:
  - {name: fixture, type: mixed, listen: 127.0.0.1, port: 0}
external-controller: 127.0.0.1:0
ipv6: false
hosts:
  fixture.test: 127.0.0.1
proxy-groups:
  - {name: ScriptRoute, type: select, proxies: [DIRECT, REJECT]}
rules: ['MATCH,DIRECT']
mitm:
  ca-p12-file: proxy.p12
  ca-passphrase-file: pass
  upstream-ca-file: origin.pem
module:
  - name: Local
    type: inline
    content: |
      #!system=${system}
      [MITM]
      hostname = fixture.test:${port}
      [Script]
      request = type=http-request,pattern=/probe$,requires-body=true,script-path=request.js
script: |
  reply = type=http-response,pattern=/probe/changed$,requires-body=true,script-path=reply.js
`);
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
    const { controller, pid } = JSON.parse(readFileSync(entry, "utf8"));
    assert.equal(pid, child.pid);
    const base = "http://" + controller;
    const response = await fetch(base + "/listeners", { signal: AbortSignal.timeout(5000) });
    assert.equal(response.status, 200);
    const listeners = await response.json();
    const mixed = listeners.find(item => item.name === "fixture")?.port;
    assert.ok(mixed > 0, "missing mixed listener");
    async function check(expected) {
        const { stdout } = await run("curl", ["-q", "-fsS", "--max-time", "5", "--http1.1",
            "--noproxy", "", "--proxy", "http://127.0.0.1:" + mixed, "--cacert", join(root, "proxy.pem"),
            "--data", "input", "-w", " %{http_code}", "https://fixture.test:" + port + "/probe"]);
        assert.deepEqual(seen.shift(), ["/probe/changed", system, "INPUT"]);
        assert.equal(stdout, expected + " 201");
    }
    async function reload(source, status) {
        write("reply.js", source);
        const response = await fetch(base + "/configs", {
            method: "PUT",
            signal: AbortSignal.timeout(5000),
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: "config.yaml" }),
        });
        assert.equal(response.status, status, await response.text());
    }
    await check("origin-first");
    async function get(path) {
        const result = await fetch(base + path, { signal: AbortSignal.timeout(5000) });
        assert.equal(result.status, 200);
        return result.json();
    }
    const hooks = await get("/scripts");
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

    const selection = await fetch(base + "/proxies/ScriptRoute", {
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
});
