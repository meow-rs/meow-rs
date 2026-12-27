// JSValue changes representation across architectures. Keep it, the inline
// tag checks and all value ownership on the C side of the interface.
// Build the engine here so the bridge can re-arm its private interrupt
// counter and poll it on host return without modifying the vendored files.
#include "quickjs.c"

void meow_qjs_latch_interrupt(JSContext *ctx) {
    // Promise executors can convert an interrupt into a rejection. Once the
    // deadline expires, every subsequent call or back edge must poll again.
    ctx->interrupt_counter = 1;
}

struct payload {
    uint8_t *data;
    size_t len;
    uint8_t kind; // 0 = NUL-terminated JSON, 1 = UTF-8, 2 = bytes
};

struct bridge {
    size_t max_string_units;
    size_t max_bytes;
    void *data;
    struct payload (*call)(void *, const char *, size_t, const uint8_t *, size_t, bool);
    void (*free_reply)(struct payload);
};

static const char *read_string(JSContext *ctx, JSValueConst value, size_t *len) {
    const struct bridge *bridge = JS_GetContextOpaque(ctx);
    int64_t units;
    if (!JS_IsString(value) || JS_GetLength(ctx, value, &units) < 0 ||
        units < 0 || (uint64_t)units > bridge->max_string_units)
        return NULL;
    return JS_ToCStringLen(ctx, len, value);
}

static JSValue host_call(JSContext *ctx, JSValueConst self, int argc, JSValueConst *argv) {
    (void)self;
    const struct bridge *bridge = JS_GetContextOpaque(ctx);
    if (argc != 1 && !(argc == 2 && bridge->max_bytes))
        return JS_NULL;
    size_t len;
    const char *message = read_string(ctx, argv[0], &len);
    if (!message)
        return JS_HasException(ctx) ? JS_EXCEPTION : JS_NULL;

    const char *text = NULL;
    const uint8_t *body = NULL;
    size_t size = 0;
    if (argc == 2) {
        if (JS_IsString(argv[1])) {
            int64_t units;
            if (JS_GetLength(ctx, argv[1], &units) == 0 && units >= 0 &&
                (uint64_t)units <= bridge->max_bytes)
                text = JS_ToCStringLen(ctx, &size, argv[1]);
            body = (const uint8_t *)text;
        } else {
            // QuickJS returns the start of the view, including its offset.
            body = JS_GetUint8Array(ctx, &size, argv[1]);
            if (!body && !size && !JS_HasException(ctx))
                body = (const uint8_t *)"";
        }
    }
    struct payload reply = {0};
    if (argc == 1 || (body && size <= bridge->max_bytes))
        reply = bridge->call(bridge->data, message, len, body, size, text != NULL);
    if (text)
        JS_FreeCString(ctx, text);
    JS_FreeCString(ctx, message);
    if (JS_HasException(ctx))
        return JS_EXCEPTION;

    JSValue result = JS_NULL;
    if (reply.data) {
        // Empty boxed slices may have a non-dereferenceable sentinel pointer.
        const uint8_t *data = reply.len ? reply.data : (const uint8_t *)"";
        if (reply.kind == 0)
            result = JS_ParseJSON(ctx, (const char *)reply.data, reply.len - 1, "<host>");
        else if (reply.kind == 1)
            result = JS_NewStringLen(ctx, (const char *)data, reply.len);
        else
            result = JS_NewUint8ArrayCopy(ctx, data, reply.len);
        bridge->free_reply(reply);
    }
    // A timed-out host call must interrupt the guest immediately, even
    // when the callback returned null or decoding the reply took too long.
    if (__js_poll_interrupts(ctx)) {
        JS_FreeValue(ctx, result);
        return JS_EXCEPTION;
    }
    return result;
}

bool meow_qjs_install(JSContext *ctx, struct bridge *bridge, const char *json) {
    JS_SetContextOpaque(ctx, bridge);
    JSValue global = JS_GetGlobalObject(ctx);
    JSValue input = JS_ParseJSON(ctx, json, strlen(json), "<input>");
    bool ok = !JS_IsException(input) &&
              JS_SetPropertyStr(ctx, global, "__meowInput", input) > 0;
    if (ok) {
        JSValue host = JS_NewCFunction(ctx, host_call, "__meowHost", 1);
        ok = !JS_IsException(host) &&
             JS_SetPropertyStr(ctx, global, "__meowHost", host) > 0;
    }
    JS_FreeValue(ctx, global);
    return ok;
}

bool meow_qjs_eval(JSContext *ctx, const char *source, bool check_only,
                   const char **output, size_t *len) {
    int flags = JS_EVAL_TYPE_GLOBAL;
    if (check_only)
        flags |= JS_EVAL_FLAG_COMPILE_ONLY;
    JSValue value = JS_Eval(ctx, source, strlen(source), "<script>", flags);
    if (JS_IsException(value))
        return false;
    if (output)
        *output = read_string(ctx, value, len);
    JS_FreeValue(ctx, value);
    return !output || *output != NULL;
}
