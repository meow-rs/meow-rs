// All arguments are data. Guest source is evaluated separately in this VM.
((host, input) => {
    delete globalThis.__meowHost;
    delete globalThis.__meowInput;
    const call = message => host(JSON.stringify(message));
    const { request, response, script, argument, system } = input;
    const bytes = text => Uint8Array.from(text, ch => ch.charCodeAt(0));

    function encode(body) {
        if (!ArrayBuffer.isView(body)) return body;
        const view = new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
        let binary = "";
        for (let i = 0; i < view.length; i += 8192) {
            binary += String.fromCharCode(...view.subarray(i, i + 8192));
        }
        return { binary };
    }

    function headers(fields) {
        if (Array.isArray(fields)) return fields;
        // Hyper normalizes field names. Accept the original spelling on access.
        return new Proxy(fields, {
            get: (obj, key) => obj[typeof key === "string" ? key.toLowerCase() : key],
            set(obj, key, value) {
                obj[key.toLowerCase()] = value;
                return true;
            },
            deleteProperty: (obj, key) => delete obj[key.toLowerCase()]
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
        post(title, subtitle = "", body = "") {
            call({ op: "notify", title, subtitle, body });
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
    globalThis.$done = (value = {}) => {
        if (result !== undefined) return;
        const output = { ...value, body: encode(value.body) };
        if (value.response) {
            output.response = { ...value.response, body: encode(value.response.body) };
        }
        result = JSON.stringify(output);
    };
    globalThis.__meowResult = () => result;

    // Dispatch callbacks after the current script turn, including nested
    // requests and promise continuations. The host enforces the deadline.
    function client(method) {
        return (options, callback) => {
            const args = typeof options === "string" ? { url: options } : { ...options };
            if (args.body && typeof args.body === "object" && !ArrayBuffer.isView(args.body)) {
                args.body = JSON.stringify(args.body);
                args.headers = { "content-type": "application/json", ...args.headers };
            }
            args.body = encode(args.body);
            Promise.resolve().then(() => {
                if (result !== undefined) return;
                const reply = call({ op: "http", method, options: args });
                if (!reply) {
                    callback("HTTP request failed", null, null);
                    return;
                }
                const { status, headers: fields, data } = reply;
                callback(null, { status, headers: headers(fields) },
                    args["binary-mode"] ? bytes(data) : data);
            });
        };
    }
    globalThis.$httpClient = { get: client("GET"), post: client("POST") };
})(globalThis.__meowHost, globalThis.__meowInput);
