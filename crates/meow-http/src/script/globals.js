// All arguments are data. Guest source is evaluated separately in this VM.
((host, input) => {
    delete globalThis.__meowHost;
    delete globalThis.__meowInput;
    const call = message => host(JSON.stringify(message));
    const { request, response, script, argument, system } = input;

    // Base64 keeps binary data within the JSON bridge budget even for NULs.
    // Older JavaScriptCore versions lack the Uint8Array Base64 methods.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    function bytes(text) {
        if (Uint8Array.fromBase64) return Uint8Array.fromBase64(text);
        const digits = new Uint8Array(128);
        for (let i = 0; i < alphabet.length; i++) digits[alphabet.charCodeAt(i)] = i;
        // The host always supplies padded, canonical Base64.
        const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
        const output = new Uint8Array(text.length / 4 * 3 - padding);
        for (let i = 0, j = 0; i < text.length; i += 4) {
            const block = (digits[text.charCodeAt(i)] << 18)
                | (digits[text.charCodeAt(i + 1)] << 12)
                | (digits[text.charCodeAt(i + 2)] << 6)
                | digits[text.charCodeAt(i + 3)];
            output[j++] = block >> 16;
            if (j < output.length) output[j++] = block >> 8;
            if (j < output.length) output[j++] = block;
        }
        return output;
    }

    function encode(body) {
        if (!ArrayBuffer.isView(body)) return body;
        const view = new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
        if (view.toBase64) return { base64: view.toBase64() };
        const chunks = [];
        const codes = new Uint8Array(8192);
        const pad = "=".charCodeAt(0);
        let n = 0;
        for (let i = 0; i < view.length; i += 3) {
            const block = (view[i] << 16) | ((view[i + 1] ?? 0) << 8) | (view[i + 2] ?? 0);
            codes[n++] = alphabet.charCodeAt(block >> 18);
            codes[n++] = alphabet.charCodeAt((block >> 12) & 63);
            codes[n++] = i + 1 < view.length ? alphabet.charCodeAt((block >> 6) & 63) : pad;
            codes[n++] = i + 2 < view.length ? alphabet.charCodeAt(block & 63) : pad;
            if (n === codes.length) {
                chunks.push(String.fromCharCode(...codes));
                n = 0;
            }
        }
        if (n) chunks.push(String.fromCharCode(...codes.subarray(0, n)));
        return { base64: chunks.join("") };
    }

    function encodeMessage(message) {
        const output = { ...message, body: encode(message.body) };
        const fields = message.headers;
        if (Array.isArray(fields)) {
            output.headers = fields.map(({field, value}) => ({field, value: String(value)}));
        } else if (fields) {
            output.headers = Object.fromEntries(Object.entries(fields)
                .filter(([, value]) => value !== undefined)
                .map(([key, value]) => [key, String(value)]));
        }
        return output;
    }

    function headers(fields) {
        if (Array.isArray(fields)) return fields;
        // Hyper normalizes field names. Accept the original spelling on access.
        const name = key => typeof key === "string" ? key.toLowerCase() : key;
        return new Proxy(fields, {
            get: (obj, key) => Reflect.get(obj, name(key)),
            has: (obj, key) => Reflect.has(obj, name(key)),
            getOwnPropertyDescriptor: (obj, key) => Reflect.getOwnPropertyDescriptor(obj, name(key)),
            set: (obj, key, value) => Reflect.set(obj, name(key), value),
            deleteProperty: (obj, key) => Reflect.deleteProperty(obj, name(key))
        });
    }

    request.headers = headers(request.headers);
    globalThis.$request = request;
    if (response) {
        response.headers = headers(response.headers);
        globalThis.$response = response;
    }
    const message = response || request;
    if (script.binaryBodyMode && message.body !== undefined) {
        message.body = bytes(message.body);
    }
    globalThis.$script = { ...script, startTime: Date.now() / 1000 };
    globalThis.$environment = { system };
    if (argument !== null) globalThis.$argument = argument;
    globalThis.console = {
        log(...args) {
            call({ op: "log", message: args.map(String).join(" ").slice(0, 4096) });
        }
    };
    globalThis.$notification = {
        post(title, subtitle, body) {
            call({
                op: "notify",
                title: String(title ?? ""),
                subtitle: String(subtitle ?? ""),
                body: String(body ?? "")
            });
        }
    };
    globalThis.$persistentStore = {
        read: key => call({ op: "read", key }),
        write(data, key) {
            if (data !== null && typeof data !== "string") data = JSON.stringify(data);
            if (data === undefined) return false;
            return call({ op: "write", key, data }) === true;
        }
    };

    let result;
    globalThis.$done = value => {
        if (result !== undefined) return;
        if (value?.abort === true) {
            result = '{"abort":true}';
            return;
        }
        value ??= {};
        const output = encodeMessage(value);
        if (value.response) {
            output.response = encodeMessage(value.response);
        }
        result = JSON.stringify(output);
    };
    globalThis.__meowResult = () => result;

    // Dispatch callbacks after the current script turn, including nested
    // requests and promise continuations. The host enforces the deadline.
    function client(method) {
        return (options, callback) => {
            if (result !== undefined) return;
            const args = typeof options === "string" ? { url: options } : { ...options };
            if (args.body && typeof args.body === "object" && !ArrayBuffer.isView(args.body)) {
                args.body = JSON.stringify(args.body);
                const fields = args.headers ?? {};
                const list = Array.isArray(fields);
                const names = list ? fields.map(item => item.field) : Object.keys(fields);
                if (!names.some(name => name.toLowerCase() === "content-type")) {
                    args.headers = list
                        ? [...fields, { field: "content-type", value: "application/json" }]
                        : { ...fields, "content-type": "application/json" };
                }
            }
            const binary = args["binary-mode"];
            let message = { op: "http", method, options: encodeMessage(args) };
            Promise.resolve().then(() => {
                // A callback-free request queued before $done still runs.
                const hasCallback = typeof callback === "function";
                if (hasCallback && result !== undefined) return;
                // Release the encoded body before the host copies the payload
                // and release the payload before dispatching a nested callback.
                let payload = JSON.stringify(message);
                message = null;
                let reply = host(payload);
                payload = null;
                if (!hasCallback) return;
                if (!reply) {
                    callback("HTTP request failed", null, null);
                    return;
                }
                const { status, headers: fields } = reply;
                const data = binary ? bytes(reply.data) : reply.data;
                reply = null;
                callback(null, { status, headers: headers(fields) }, data);
            });
        };
    }
    globalThis.$httpClient = { get: client("GET"), post: client("POST") };
})(globalThis.__meowHost, globalThis.__meowInput);
