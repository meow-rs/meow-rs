// Run with: node --test crates/meow-api/tests/ui_test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync(`${__dirname}/../static/index.html`, 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

function dashboard(protocol = 'http:', hash = '', customFetch = null) {
  const elements = new Map();
  const events = {};
  const sockets = [];
  const requests = [];
  const calls = [];
  const timers = new Map();
  const storage = new Map();
  const history = [];
  // `location` is shared between the bare global and `window.location`, as in
  // a browser. `hash` includes the leading '#', like the real property.
  const location = { origin: `${protocol}//localhost:9090`, pathname: '/ui/', search: '?x=1', hash };
  let timerId = 0;
  const element = id => {
    if (!elements.has(id)) {
      const classes = new Set();
      const attrs = {};
      elements.set(id, {
        textContent: '', innerHTML: '', value: '', className: '', title: '', disabled: false,
        dataset: {}, style: {}, attrs,
        setAttribute(k, v) { attrs[k] = String(v); },
        getAttribute(k) { return attrs[k]; },
        classList: {
          contains: c => classes.has(c),
          add: c => classes.add(c),
          remove: c => classes.delete(c),
          toggle: (c, force) => {
            const on = force === undefined ? !classes.has(c) : Boolean(force);
            if (on) classes.add(c); else classes.delete(c);
            return on;
          },
        },
        appendChild() {},
        addEventListener(name, callback) { this[name] = callback; },
      });
    }
    return elements.get(id);
  };
  class WebSocket {
    constructor(url) { this.url = new URL(url); sockets.push(this); }
    close() { this.closed = true; if (this.onclose) this.onclose(); }
  }
  const ctx = {
    window: { location, addEventListener: (name, callback) => { events[name] = callback; } },
    location,
    history: { replaceState: (state, title, url) => history.push(url) },
    document: {
      getElementById: element,
      querySelectorAll: () => [],
      createElement: () => ({ value: '', textContent: '', innerHTML: '', appendChild() {}, querySelectorAll: () => [], querySelector: () => null, addEventListener() {} }),
    },
    localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) },
    confirm: () => true,
    fetch: async (url, opts = {}) => {
      const parsed = new URL(url);
      const path = parsed.pathname;
      const method = (opts && opts.method) || 'GET';
      requests.push(path);
      calls.push({ method, path, search: parsed.search, body: opts && opts.body });
      if (customFetch) {
        const custom = await customFetch({ method, path, url: parsed, body: opts && opts.body });
        if (custom) return custom;
      }
      // A real HTTP traffic body never ends. Overview must not wait on it.
      if (path === '/traffic') return { ok: true, json: () => new Promise(() => {}) };
      return { ok: true, status: 200, json: async () => path === '/configs'
        ? { mode: 'rule', 'mixed-port': 7890 } : { connections: [{ id: 'test' }] } };
    },
    WebSocket, URL, URLSearchParams, console,
    setInterval: callback => { events.poll = callback; },
    setTimeout: callback => { timers.set(++timerId, callback); return timerId; },
    clearTimeout: id => timers.delete(id),
  };
  vm.runInNewContext(script, ctx);
  return { element, events, sockets, requests, calls, timers, storage, history, ctx };
}

const settle = () => new Promise(resolve => setImmediate(resolve));

test('overview and polling finish without waiting for the endless traffic body', async () => {
  const ui = dashboard();
  await settle();
  assert.match(ui.element('listeners-info').innerHTML, /7890/);
  assert.equal(ui.element('stat-connections').textContent, 1);
  await ui.events.poll();
  assert.ok(!ui.requests.includes('/traffic'));
});

test('one traffic socket renders multiple samples and reconnects after disconnect', () => {
  const ui = dashboard();
  ui.events.pageshow();
  const socket = ui.sockets[0];
  socket.onmessage({ data: '{"up":1024,"down":2048}' });
  assert.equal(ui.element('stat-upload').textContent, '1.0 KB');
  socket.onmessage({ data: '{"up":3072,"down":4096}' });
  assert.equal(ui.element('stat-download').textContent, '4.0 KB');
  assert.equal(ui.sockets.length, 1);
  socket.close();
  assert.equal(ui.timers.size, 1);
  [...ui.timers.values()][0]();
  assert.equal(ui.sockets.length, 2);
  assert.equal(ui.timers.size, 0);
});

test('changing credentials replaces the socket and preserves secure WebSocket URLs', () => {
  const ui = dashboard('https:');
  ui.events.pageshow();
  const previous = ui.sockets[0];
  ui.element('api-secret').change({ target: { value: 'test & ? token' } });
  assert.equal(previous.closed, true);
  assert.equal(ui.timers.size, 0);
  assert.equal(ui.sockets[1].url.protocol, 'wss:');
  assert.equal(ui.sockets[1].url.searchParams.get('token'), 'test & ? token');
});

test('leaving the page cancels retries; restoring it opens a fresh socket', () => {
  const ui = dashboard();
  ui.events.pageshow();
  ui.sockets[0].close();
  ui.events.pagehide();
  assert.equal(ui.timers.size, 0);
  ui.events.pageshow();
  assert.equal(ui.sockets.length, 2);
  ui.events.pagehide();
  assert.equal(ui.sockets[1].closed, true);
  assert.equal(ui.timers.size, 0);
});

test('a #token= fragment from an embedding page seeds the secret and is stripped', () => {
  const ui = dashboard('http:', '#token=from%20luci');
  assert.equal(ui.storage.get('meow-secret'), 'from luci');
  assert.equal(ui.element('api-secret').value, 'from luci');
  // The fragment never reaches the server, but must not linger in the URL either.
  assert.deepEqual(ui.history, ['/ui/?x=1']);
  ui.events.pageshow();
  assert.equal(ui.sockets[0].url.searchParams.get('token'), 'from luci');
});

test('without a fragment the stored secret is kept and the URL is untouched', () => {
  const ui = dashboard();
  assert.equal(ui.storage.has('meow-secret'), false);
  assert.deepEqual(ui.history, []);
});

test('overview reads tun-enable and tun.enable and toggles TUN via PATCH /configs', async () => {
  let tunOn = true;
  const ui = dashboard('http:', '', async ({ method, path, body }) => {
    if (path === '/configs' && method === 'GET') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          mode: 'rule',
          'mixed-port': 7890,
          'tproxy-port': 7893,
          'tun-enable': tunOn,
          tun: { enable: tunOn },
        }),
      };
    }
    if (path === '/configs' && method === 'PATCH') {
      const patch = JSON.parse(body);
      tunOn = patch.tun.enable;
      return { ok: true, status: 204 };
    }
  });
  await settle();
  assert.match(ui.element('listeners-info').innerHTML, /TUN/);
  assert.match(ui.element('listeners-info').innerHTML, /7893/);
  assert.equal(ui.element('tun-status').textContent, 'Enabled');
  assert.equal(ui.element('tun-toggle').getAttribute('aria-checked'), 'true');
  assert.match(ui.element('tun-toggle').className, /\bis-on\b/);

  await ui.ctx.toggleTun();
  const patchCall = ui.calls.find(c => c.method === 'PATCH' && c.path === '/configs');
  assert.deepEqual(JSON.parse(patchCall.body), { tun: { enable: false } });
  assert.equal(ui.element('tun-status').textContent, 'Disabled');
  assert.equal(ui.element('tun-toggle').getAttribute('aria-checked'), 'false');
  assert.doesNotMatch(ui.element('tun-toggle').className, /\bis-on\b/);
  assert.doesNotMatch(ui.element('listeners-info').innerHTML, /TUN/);
});

test('rules paginates 13,060 entries to 100 rows and defaults addRule to before-match', async () => {
  const bigRules = Array.from({ length: 13059 }, (_, i) => ({
    index: i,
    type: 'DomainSuffix',
    payload: `site-${i}.example`,
    proxy: 'Select',
    extra: { disabled: false, hit_count: i === 5 ? 42 : 0 },
  }));
  bigRules.push({ index: 13059, type: 'Match', payload: '', proxy: 'Select', extra: { disabled: false, hit_count: 1 } });

  const ui = dashboard('http:', '', async ({ method, path }) => {
    if (path === '/rules' && method === 'GET') {
      return { ok: true, status: 200, json: async () => ({ rules: bigRules }) };
    }
    if (path === '/proxies') {
      return { ok: true, status: 200, json: async () => ({ proxies: { Select: {}, DIRECT: {} } }) };
    }
    if (path === '/rules/append' && method === 'POST') {
      return { ok: true, status: 204 };
    }
  });
  await settle();

  await ui.ctx.loadRules();
  assert.equal(ui.element('rules-count').textContent, 13060);
  const rowCount = (ui.element('rules-list').innerHTML.match(/class="rule-row/g) || []).length;
  assert.equal(rowCount, 100, 'only one page of 100 rows must render');
  assert.match(ui.element('rules-pagination').innerHTML, /Showing 1-100 of 13060/);
  assert.match(ui.element('rules-list').innerHTML, /42 hits/);

  // Advance to page 2 -> renders #100..#199.
  ui.ctx.setRulesPage(2);
  assert.match(ui.element('rules-list').innerHTML, /#100/);
  assert.doesNotMatch(ui.element('rules-list').innerHTML, /#0</);

  // Filter across all 13,060 rules.
  ui.element('rules-search').value = 'site-12345';
  ui.ctx.applyRulesFilter(true);
  const filteredRows = (ui.element('rules-list').innerHTML.match(/class="rule-row/g) || []).length;
  assert.equal(filteredRows, 1);
  assert.match(ui.element('rules-list').innerHTML, /data-idx="12345"/);

  // addRule defaults to position = before-match for non-MATCH rules.
  ui.element('rule-type').value = 'DOMAIN';
  ui.element('rule-payload').value = 'new.example';
  ui.element('rule-target').value = 'Select';
  ui.element('rule-position').value = 'before-match';
  await ui.ctx.addRule();
  const appendCall = ui.calls.find(c => c.method === 'POST' && c.path === '/rules/append');
  assert.deepEqual(JSON.parse(appendCall.body), {
    rule: 'DOMAIN,new.example,Select',
    position: 'before-match',
  });

  // Switching rule type to MATCH auto-selects bottom unless user pinned position.
  ui.element('rule-type').value = 'MATCH';
  ui.ctx.onRuleTypeChange();
  assert.equal(ui.element('rule-position').value, 'bottom');
  assert.equal(ui.element('rule-payload').disabled, true);
});

test('connections tab lists active flows and closes individual or all connections', async () => {
  // Connections tab lists active flows (including bracketed IPv6 targets) and closes individual or all connections
  let conns = [
    {
      id: '11111111-1111-4111-8111-111111111111',
      upload: 2048,
      download: 4096,
      chains: ['Select', 'NodeA'],
      rule: 'DomainSuffix',
      rulePayload: 'example.com',
      metadata: { host: 'api.example.com', destinationPort: 443, network: 'tcp', type: 'Mixed', process: 'curl' },
    },
    {
      id: '22222222-2222-4222-8222-222222222222',
      upload: 512,
      download: 1024,
      chains: ['DIRECT'],
      rule: 'Match',
      rulePayload: '',
      metadata: { destinationIP: '2606:4700:4700::1111', destinationPort: 443, network: 'udp', type: 'TUN' },
    },
  ];
  const ui = dashboard('http:', '', async ({ method, path }) => {
    if (path === '/connections' && method === 'GET') {
      return { ok: true, status: 200, json: async () => ({ uploadTotal: 2560, downloadTotal: 5120, memory: 1048576, connections: conns }) };
    }
    if (path.startsWith('/connections/') && method === 'DELETE') {
      const id = path.slice('/connections/'.length);
      conns = conns.filter(c => c.id !== id);
      return { ok: true, status: 204 };
    }
    if (path === '/connections' && method === 'DELETE') {
      conns = [];
      return { ok: true, status: 204 };
    }
  });
  await settle();

  await ui.ctx.loadConnections();
  assert.equal(ui.element('conn-count').textContent, 2);
  assert.match(ui.element('conn-list').innerHTML, /api\.example\.com:443/);
  assert.match(ui.element('conn-list').innerHTML, /\[2606:4700:4700::1111\]:443/);
  assert.match(ui.element('conn-list').innerHTML, /Select -&gt; NodeA/);

  await ui.ctx.closeConnection('11111111-1111-4111-8111-111111111111');
  assert.ok(ui.calls.some(c => c.method === 'DELETE' && c.path === '/connections/11111111-1111-4111-8111-111111111111'));
  assert.equal(ui.element('conn-count').textContent, 1);

  await ui.ctx.closeAllConnections();
  assert.ok(ui.calls.some(c => c.method === 'DELETE' && c.path === '/connections'));
  assert.equal(ui.element('conn-count').textContent, 0);
});

test('logs tab manages WebSocket lifecycle, pause, and 500-line ring cap', async () => {
  const ui = dashboard('https:', '#token=sec');
  await settle();
  assert.equal(ui.sockets.length, 0, 'logs socket must not open until logs tab is active');

  ui.ctx.switchTab('logs', null);
  assert.equal(ui.sockets.length, 1);
  const logWs = ui.sockets[0];
  assert.equal(ui.element('log-status').textContent, 'Connecting...');
  logWs.onopen();
  assert.equal(ui.element('log-status').textContent, 'Live');
  assert.equal(logWs.url.protocol, 'wss:');
  assert.equal(logWs.url.pathname, '/logs');
  assert.equal(logWs.url.searchParams.get('format'), 'structured');
  assert.equal(logWs.url.searchParams.get('token'), 'sec');

  for (let i = 0; i < 520; i++) {
    logWs.onmessage({ data: JSON.stringify({ time: '12:00:00', level: 'info', message: `msg-${i}` }) });
  }
  const rows = (ui.element('log-list').innerHTML.match(/class="log-row"/g) || []).length;
  assert.equal(rows, 500, 'log buffer must be capped at 500 entries');
  assert.doesNotMatch(ui.element('log-list').innerHTML, /msg-0</);
  assert.match(ui.element('log-list').innerHTML, /msg-519</);

  // Pause ignores new messages and updates status only while connected.
  ui.ctx.toggleLogPause();
  assert.equal(ui.element('log-status').textContent, 'Paused');
  logWs.onmessage({ data: JSON.stringify({ time: '12:00:01', level: 'error', message: 'paused-msg' }) });
  assert.doesNotMatch(ui.element('log-list').innerHTML, /paused-msg/);

  // Switching away closes the log socket without scheduling a reconnect.
  ui.ctx.switchTab('overview', null);
  assert.equal(logWs.closed, true);
  assert.equal(ui.element('log-status').textContent, 'Disconnected');
  assert.equal(ui.timers.size, 0);
});

test('dns tab queries records, renders errors, and flushes caches', async () => {
  const ui = dashboard('http:', '', async ({ method, path, url }) => {
    if (path === '/dns/query' && method === 'GET') {
      if (url.searchParams.get('name') === 'disabled.test') {
        return { ok: false, status: 500, text: async () => JSON.stringify({ message: 'DNS section is disabled' }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          Status: 0,
          Answer: [{ name: 'example.com.', type: 1, TTL: 60, data: '93.184.216.34' }],
        }),
      };
    }
    if ((path === '/cache/dns/flush' || path === '/cache/fakeip/flush') && method === 'POST') {
      return { ok: true, status: 204 };
    }
  });
  await settle();

  ui.element('dns-name').value = 'example.com';
  ui.element('dns-type').value = 'A';
  await ui.ctx.queryDns();
  assert.match(ui.element('dns-result').innerHTML, /NOERROR/);
  assert.match(ui.element('dns-result').innerHTML, /93\.184\.216\.34/);

  ui.element('dns-name').value = 'disabled.test';
  await ui.ctx.queryDns();
  assert.match(ui.element('dns-result').innerHTML, /DNS section is disabled/);

  await ui.ctx.flushDnsCache();
  await ui.ctx.flushFakeIpCache();
  assert.ok(ui.calls.some(c => c.method === 'POST' && c.path === '/cache/dns/flush'));
  assert.ok(ui.calls.some(c => c.method === 'POST' && c.path === '/cache/fakeip/flush'));
});
