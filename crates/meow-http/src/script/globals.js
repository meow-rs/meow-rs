// All arguments are data. Guest source is evaluated separately in this VM.
((host, input) => {
    delete globalThis.__meowHost;
    delete globalThis.__meowInput;
    // Guest changes to built-ins must not forge private host operations
    // or turn a queued byte snapshot back into a mutable view.
    const stringify = JSON.stringify;
    const isView = ArrayBuffer.isView;
    const Bytes = Uint8Array;
    const call = message => host(stringify(message));
    const { request, response, script, argument, system } = input;

    // Only metadata crosses the JSON channel. Preserve byte offsets and
    // snapshot queued HTTP payloads before returning control to the guest.
    function nativeBody(body) {
        if (body == null || typeof body === "string") return body;
        if (!isView(body)) throw TypeError("expected text or a byte view");
        const bytes = new Bytes(body.buffer, body.byteOffset, body.byteLength);
        if (bytes.byteLength > input.maxBody) throw RangeError("body too large");
        return bytes;
    }

    function encodeMessage(output) {
        delete output.body;
        const fields = output.headers;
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
    if (input.hasBody) {
        message.body = host("body");
        if (message.body === null) throw Error("body transfer failed");
    }
    globalThis.$script = { ...script, startTime: Date.now() / 1000 };
    globalThis.$environment = {
        system,
        // Libraries select the Surge API by presence. Keep numeric version gates conservative.
        "surge-version": "0.0.0",
        "meow-version": input.meowVersion
    };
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
            if (data !== null && typeof data !== "string") data = stringify(data);
            if (data === undefined) return false;
            return call({ op: "write", key, data }) === true;
        }
    };

    let result;
    globalThis.$done = value => {
        if (result !== undefined) return;
        // Lock the first completion before reading getters or running toJSON.
        // Any failure leaves an invalid result and preserves the wire message.
        result = "";
        host("complete");
        if (value?.abort === true) {
            result = '{"abort":true}';
            return;
        }
        // Metadata must describe the same destination as the native body.
        // A custom toJSON could replace or remove the destination entirely.
        const output = { __proto__: null, ...value };
        if (typeof output.toJSON === "function") return;
        let operation = "done";
        let body = output.body;
        if (output.response != null) {
            if (body != null || typeof output.response !== "object" || Array.isArray(output.response)) return;
            const local = { __proto__: null, ...output.response };
            if (typeof local.toJSON === "function") return;
            operation = "done-response";
            body = local.body;
            output.response = encodeMessage(local);
        }
        const json = stringify(encodeMessage(output));
        if (typeof json !== "string") return;
        if (body != null && host(operation, nativeBody(body)) !== true) return;
        result = json;
    };
    // Never invoke guest code in place of the final result reader.
    const readResult = () => result;
    Object.defineProperty(globalThis, "__meowResult", {
        get: () => readResult,
        set: () => { result = ""; }
    });

    // Callback references never leave this VM. The host sends only an id
    // and optional response data, after draining this turn's Promise jobs.
    const callbacks = { __proto__: null };
    const timers = { __proto__: null };
    let nextId = 0;
    Object.defineProperty(globalThis, "__meowDispatch", {
        value() {
            const event = host("event");
            if (!event || result !== undefined) return;
            const { id, response } = event;
            const run = callbacks[id];
            delete callbacks[id];
            delete timers[id];
            if (run) run(response);
        }
    });
    globalThis.setTimeout = (callback, delay = 0, ...args) => {
        if (result !== undefined) return 0;
        if (typeof callback !== "function") throw TypeError("expected a function");
        const id = ++nextId;
        delay = Math.trunc(Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Number(delay) || 0)));
        if (!call({ __proto__: null, op: "timer", id, delay })) return 0;
        callbacks[id] = () => callback(...args);
        timers[id] = true;
        return id;
    };
    globalThis.clearTimeout = id => {
        if (typeof id !== "number" || !timers[id]) return;
        delete timers[id];
        delete callbacks[id];
        call({ __proto__: null, op: "clear", id });
    };

    let requests = 0;
    function client(method) {
        return (options, callback) => {
            if (result !== undefined) return;
            const hasCallback = typeof callback === "function";
            const fail = () => {
                if (hasCallback && result === undefined) callback("HTTP request failed", null, null);
            };
            // Bound snapshots at submission, including rejected requests.
            if (++requests > input.maxRequests) {
                if (hasCallback) Promise.resolve().then(fail);
                return;
            }
            const args = typeof options === "string"
                ? { __proto__: null, url: options }
                : { __proto__: null, ...options };
            if (typeof args.toJSON === "function") {
                if (hasCallback) Promise.resolve().then(fail);
                return;
            }
            if (args.body && typeof args.body === "object" && !isView(args.body)) {
                args.body = stringify(args.body);
                const fields = args.headers ?? {};
                const list = Array.isArray(fields);
                const names = list ? fields.map(item => item.field) : Object.keys(fields);
                if (!names.some(name => name.toLowerCase() === "content-type")) {
                    args.headers = list
                        ? [...fields, { field: "content-type", value: "application/json" }]
                        : { ...fields, "content-type": "application/json" };
                }
            }
            let body;
            try {
                body = nativeBody(args.body);
            } catch {
                if (hasCallback) Promise.resolve().then(fail);
                return;
            }
            const id = hasCallback ? ++nextId : null;
            const payload = stringify({ __proto__: null, op: "http", id, method, options: encodeMessage(args) });
            const accepted = body == null ? host(payload) : host(payload, body);
            if (!hasCallback) return;
            if (!accepted) {
                Promise.resolve().then(fail);
                return;
            }
            callbacks[id] = reply => {
                const data = reply && host("body");
                if (!reply || data === null) return fail();
                const { status, headers: fields } = reply;
                callback(null, { status, headers: headers(fields) }, data);
            };
        };
    }
    globalThis.$httpClient = {
        get: client("GET"), post: client("POST"), put: client("PUT"),
        delete: client("DELETE"), patch: client("PATCH"),
        head: client("HEAD"), options: client("OPTIONS")
    };
})(globalThis.__meowHost, globalThis.__meowInput);
