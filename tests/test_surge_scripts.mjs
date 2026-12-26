// Run against a built meow binary. All keys, traffic and state are local to this test.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { createServer as createSocket } from "node:net";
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
    const root = mkdtempSync(join(tmpdir(), "meow-scripts-"));
    let child;
    t.after(async () => {
        if (child?.kill()) {
            const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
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
    write("extensions", "subjectAltName=DNS:fixture.test\n");
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "origin.pem", "-CAkey", "origin.key",
        "-set_serial", "42", "-days", "1", "-extfile", "extensions", "-out", "leaf.pem");

    const seen = [];
    const origin = createServer({ key: read("leaf.key"), cert: read("leaf.pem") }, (req, res) => {
        let body = "";
        req.setEncoding("utf8");
        req.on("data", chunk => { body += chunk; });
        req.on("end", () => {
            seen.push([req.url, req.headers["x-system"], body]);
            res.writeHead(200, { "Connection": "close" });
            res.end("origin");
        });
    });
    const port = await listen(origin);
    t.after(() => origin.close());
    const proxy = createSocket();
    const api = createSocket();
    const mixed = await listen(proxy);
    const controller = await listen(api);
    const base = "http://127.0.0.1:" + controller;
    write("config.yaml", `mixed-port: ${mixed}
external-controller: 127.0.0.1:${controller}
ipv6: false
hosts:
  fixture.test: 127.0.0.1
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
        Promise.resolve().then(() => $done({status: 201, body: $response.body + "-first"}));
    `;
    write("reply.js", reply);
    proxy.close();
    api.close();
    child = spawn(binary, ["-d", root, "-f", join(root, "config.yaml")], {
        cwd: root, stdio: ["ignore", "ignore", "inherit"],
    });
    await once(child, "spawn");
    let ready = false;
    for (let attempt = 0; attempt < 100; attempt++) {
        assert.equal(child.exitCode, null, "meow exited during startup");
        assert.equal(child.signalCode, null, "meow terminated during startup");
        const response = await fetch(base + "/version", { signal: AbortSignal.timeout(1000) })
            .catch(() => null);
        if (response) {
            assert.equal(response.status, 200, await response.text());
            ready = true;
            break;
        }
        await delay(50);
    }
    assert.ok(ready, "meow controller failed to start");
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
    await reload("const =", 400);
    await check("origin-first");
    await reload(reply.replace("-first", "-second"), 204);
    await check("origin-second");
});
