// Run with: node --test crates/meow-api/tests/ui_test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(`${__dirname}/../static/index.html`, 'utf8');
const i18nDir = path.join(__dirname, '../static/i18n');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

const ALL_LOCALES = [
  { code: 'en', label: 'English', dir: 'ltr' },
  { code: 'zh-CN', label: '简体中文', dir: 'ltr' },
  { code: 'zh-TW', label: '繁體中文', dir: 'ltr' },
  { code: 'ru', label: 'Русский', dir: 'ltr' },
  { code: 'fa', label: 'فارسی', dir: 'rtl' },
  { code: 'ar', label: 'العربية', dir: 'rtl' },
  { code: 'vi', label: 'Tiếng Việt', dir: 'ltr' },
  { code: 'tr', label: 'Türkçe', dir: 'ltr' },
  { code: 'my', label: 'မြန်မာ', dir: 'ltr' },
];

function dashboard(protocol = 'http:', hash = '', customFetch = null, opts = {}) {
  const elements = new Map();
  const events = {};
  const sockets = [];
  const requests = [];
  const calls = [];
  const timers = new Map();
  const storage = new Map(Object.entries(opts.storageInit || {}));
  const history = [];
  const documentElement = { lang: 'en', dir: 'ltr' };
  // `location` is shared between the bare global and `window.location`, as in
  // a browser. `hash` includes the leading '#', like the real property.
  const location = { origin: `${protocol}//localhost:9090`, pathname: '/ui/', search: '?x=1', hash };
  let timerId = 0;
  const element = id => {
    if (!elements.has(id)) {
      const classes = new Set(id === 'lang-select' ? ['hidden'] : []);
      const attrs = {};
      elements.set(id, {
        textContent: '', innerHTML: '', value: '', className: '', title: '', disabled: false,
        dataset: {}, style: {}, attrs, options: [],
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
        appendChild(child) { this.options.push(child); },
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
      documentElement,
      getElementById: element,
      querySelectorAll: opts.querySelectorAll || (() => []),
      createElement: () => ({ value: '', textContent: '', innerHTML: '', appendChild() {}, querySelectorAll: () => [], querySelector: () => null, addEventListener() {} }),
    },
    localStorage: { getItem: key => (storage.has(key) ? storage.get(key) : null), setItem: (key, value) => storage.set(key, String(value)) },
    confirm: () => true,
    fetch: async (url, fetchOpts = {}) => {
      const parsed = new URL(url);
      const reqPath = parsed.pathname;
      const method = (fetchOpts && fetchOpts.method) || 'GET';
      requests.push(reqPath);
      calls.push({ method, path: reqPath, search: parsed.search, body: fetchOpts && fetchOpts.body });
      if (customFetch) {
        const custom = await customFetch({ method, path: reqPath, url: parsed, body: fetchOpts && fetchOpts.body });
        if (custom) return custom;
      }
      if (opts.enableI18n && reqPath === '/ui/i18n/locales.json') {
        const list = opts.locales || ALL_LOCALES;
        return {
          ok: true, status: 200,
          headers: { get: k => (k.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null) },
          json: async () => list,
        };
      }
      if (opts.enableI18n && reqPath.startsWith('/ui/i18n/') && reqPath.endsWith('.json')) {
        const fname = reqPath.slice('/ui/i18n/'.length);
        const full = path.join(i18nDir, fname);
        if (fs.existsSync(full)) {
          return {
            ok: true, status: 200,
            headers: { get: k => (k.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null) },
            json: async () => JSON.parse(fs.readFileSync(full, 'utf8')),
          };
        }
        return { ok: false, status: 404, text: async () => '' };
      }
      // A real HTTP traffic body never ends. Overview must not wait on it.
      if (reqPath === '/traffic') return { ok: true, json: () => new Promise(() => {}) };
      return { ok: true, status: 200, json: async () => reqPath === '/configs'
        ? { mode: 'rule', 'mixed-port': 7890 } : { connections: [{ id: 'test' }] } };
    },
    WebSocket, URL, URLSearchParams, console,
    setInterval: callback => { events.poll = callback; },
    setTimeout: callback => { timers.set(++timerId, callback); return timerId; },
    clearTimeout: id => timers.delete(id),
  };
  if (opts.navigator) ctx.navigator = opts.navigator;
  vm.runInNewContext(script, ctx);
  return { element, documentElement, events, sockets, requests, calls, timers, storage, history, ctx };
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
  assert.equal(ui.element('log-status').textContent, 'Connecting…');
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

test('i18n: #token + #lang fragment seeds secret and selects zh-CN without persisting meow-lang', async () => {
  const ui = dashboard('http:', '#token=from%20luci&lang=zh-cn', null, { enableI18n: true });
  await settle();
  await settle();
  assert.equal(ui.storage.get('meow-secret'), 'from luci');
  assert.equal(ui.storage.has('meow-lang'), false);
  assert.deepEqual(ui.history, ['/ui/?x=1']);
  assert.equal(ui.documentElement.lang, 'zh-CN');
  assert.equal(ui.documentElement.dir, 'ltr');
  assert.equal(ui.element('lang-select').classList.contains('hidden'), false);
  assert.equal(ui.element('lang-select').value, 'zh-CN');
  assert.equal(ui.element('tun-status').textContent, '已禁用');
});

test('i18n: locale precedence respects localStorage > #lang > navigator > en and toggles RTL', async () => {
  // navigator.languages auto-detects ru when localStorage and #lang are absent.
  const navUi = dashboard('http:', '', null, {
    enableI18n: true,
    navigator: { languages: ['ru-RU', 'en-US'] },
  });
  await settle();
  await settle();
  assert.equal(navUi.documentElement.lang, 'ru');
  assert.equal(navUi.documentElement.dir, 'ltr');

  // zh-HK / zh-Hant / #lang=zh-tw resolve to zh-TW instead of falling back to zh-CN.
  const hkUi = dashboard('http:', '', null, {
    enableI18n: true,
    navigator: { languages: ['zh-HK', 'en-US'] },
  });
  await settle();
  await settle();
  assert.equal(hkUi.documentElement.lang, 'zh-TW');
  assert.equal(hkUi.element('tun-status').textContent, '已停用');

  const twUi = dashboard('http:', '#lang=zh-tw', null, { enableI18n: true });
  await settle();
  await settle();
  assert.equal(twUi.documentElement.lang, 'zh-TW');

  // localStorage overrides both #lang and navigator.
  const storedUi = dashboard('http:', '#lang=zh-cn', null, {
    enableI18n: true,
    storageInit: { 'meow-lang': 'tr' },
    navigator: { language: 'fa-IR' },
  });
  await settle();
  await settle();
  assert.equal(storedUi.documentElement.lang, 'tr');

  // setLang switches to RTL (fa / ar), persists meow-lang, and returns to LTR (en).
  await storedUi.ctx.setLang('fa');
  assert.equal(storedUi.storage.get('meow-lang'), 'fa');
  assert.equal(storedUi.documentElement.lang, 'fa');
  assert.equal(storedUi.documentElement.dir, 'rtl');
  await storedUi.ctx.setLang('ar');
  assert.equal(storedUi.documentElement.lang, 'ar');
  assert.equal(storedUi.documentElement.dir, 'rtl');
  await storedUi.ctx.setLang('en');
  assert.equal(storedUi.documentElement.lang, 'en');
  assert.equal(storedUi.documentElement.dir, 'ltr');
});

test('i18n: minimal build (HTML fallback on /ui/i18n/locales.json) hides switcher cleanly', async () => {
  const ui = dashboard('http:', '#lang=zh-cn', async ({ path: reqPath }) => {
    if (reqPath === '/ui/i18n/locales.json') {
      return {
        ok: true, status: 200,
        headers: { get: k => (k.toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : null) },
        json: async () => { throw new Error('must not parse HTML as JSON'); },
      };
    }
  });
  await settle();
  await settle();
  assert.equal(ui.element('lang-select').classList.contains('hidden'), true);
  assert.equal(ui.documentElement.lang, 'en');
  assert.equal(ui.documentElement.dir, 'ltr');
});

test('i18n: mode selector uses data-mode so active highlight survives translation', async () => {
  const modeButtons = [
    { dataset: { mode: 'rule' }, textContent: '规则', active: false, classList: { toggle(c, v) { this.parent.active = v; } } },
    { dataset: { mode: 'global' }, textContent: '全局', active: false, classList: { toggle(c, v) { this.parent.active = v; } } },
    { dataset: { mode: 'direct' }, textContent: '直连', active: false, classList: { toggle(c, v) { this.parent.active = v; } } },
  ];
  for (const b of modeButtons) b.classList.parent = b;
  const ui = dashboard('http:', '#lang=zh-cn', async ({ path: reqPath }) => {
    if (reqPath === '/configs') return { ok: true, status: 200, json: async () => ({ mode: 'global', 'mixed-port': 7890 }) };
  }, {
    enableI18n: true,
    querySelectorAll: sel => (sel === '#mode-selector button' ? modeButtons : []),
  });
  await settle();
  await settle();
  assert.deepEqual(modeButtons.map(b => b.active), [false, true, false]);
});

test('i18n: switching language while unauthorized does not re-fetch /configs or fire spurious error toast', async () => {
  let configCalls = 0;
  const ui = dashboard('http:', '', async ({ path: reqPath }) => {
    if (reqPath === '/configs') {
      configCalls++;
      return { ok: false, status: 401, text: async () => 'Unauthorized' };
    }
  }, { enableI18n: true });
  await settle();
  await settle();
  assert.equal(configCalls, 1);
  ui.element('toast').textContent = '';

  await ui.ctx.setLang('zh-CN');
  assert.equal(configCalls, 1, 'setLang must not trigger redundant /configs fetch on overview');
  assert.equal(ui.element('toast').textContent, '', 'setLang must not fire an error toast');
  assert.equal(ui.element('tun-status').textContent, '已禁用');
});

test('i18n: clearing localStorage preserves embedding #lang= hint on storage sync', async () => {
  const ui = dashboard('http:', '#lang=zh-cn', null, {
    enableI18n: true,
    storageInit: { 'meow-lang': 'ru' },
  });
  await settle();
  await settle();
  assert.equal(ui.documentElement.lang, 'ru');

  ui.storage.clear();
  ui.events.storage({ key: null, newValue: null });
  await settle();
  await settle();
  assert.equal(ui.documentElement.lang, 'zh-CN');
});

test('mobile header settings toggle updates .open, .is-open, and aria-expanded', () => {
  const ui = dashboard();
  assert.equal(ui.element('header-actions').classList.contains('open'), false);
  assert.equal(ui.ctx.toggleHeaderSettings(), true);
  assert.equal(ui.element('header-actions').classList.contains('open'), true);
  assert.equal(ui.element('header-settings-btn').classList.contains('is-open'), true);
  assert.equal(ui.element('header-settings-btn').getAttribute('aria-expanded'), 'true');
  assert.equal(ui.ctx.toggleHeaderSettings(), false);
  assert.equal(ui.element('header-actions').classList.contains('open'), false);
  assert.equal(ui.element('header-settings-btn').classList.contains('is-open'), false);
  assert.equal(ui.element('header-settings-btn').getAttribute('aria-expanded'), 'false');
});

test('mobile nav scroll hints track LTR/RTL overflow edges and scrollNav advances cleanly', () => {
  const ui = dashboard();
  const nav = ui.element('main-nav');
  // Fallback scrollLeft path (LTR): at start -> right hint only; mid -> both; end -> left only.
  nav.scrollWidth = 700;
  nav.clientWidth = 300;
  nav.scrollLeft = 0;
  assert.deepEqual({ ...ui.ctx.updateNavScrollHints() }, { canLeft: false, canRight: true });
  assert.equal(ui.element('nav-scroll-left').classList.contains('hidden'), true);
  assert.equal(ui.element('nav-scroll-right').classList.contains('hidden'), false);
  assert.equal(ui.element('nav-scroller').classList.contains('can-right'), true);

  ui.ctx.scrollNav(1);
  assert.equal(nav.scrollLeft, 195);
  assert.deepEqual({ ...ui.ctx.updateNavScrollHints() }, { canLeft: true, canRight: true });
  assert.equal(ui.element('nav-scroll-left').classList.contains('hidden'), false);
  assert.equal(ui.element('nav-scroll-right').classList.contains('hidden'), false);

  nav.scrollLeft = 400;
  assert.deepEqual({ ...ui.ctx.updateNavScrollHints() }, { canLeft: true, canRight: false });
  assert.equal(ui.element('nav-scroll-right').classList.contains('hidden'), true);

  // Bounding-rect path handles RTL visual geometry (first tab at visual right, last overflows left).
  nav.getBoundingClientRect = () => ({ left: 10, right: 310, width: 300 });
  nav.firstElementChild = { getBoundingClientRect: () => ({ left: 240, right: 310 }) };
  nav.lastElementChild = { getBoundingClientRect: () => ({ left: -120, right: -20 }) };
  assert.deepEqual({ ...ui.ctx.updateNavScrollHints() }, { canLeft: true, canRight: false });
  assert.equal(ui.element('nav-scroll-left').classList.contains('hidden'), false);
  assert.equal(ui.element('nav-scroll-right').classList.contains('hidden'), true);
});

test('i18n: all static JSON catalogs have 1:1 key and placeholder parity with index.html', () => {
  const [headBody, scriptBody] = html.split('<script>');
  const js = scriptBody.split('</script>')[0];
  const unescapeHtml = s => s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"');
  const keys = new Set();

  for (const m of headBody.matchAll(/<([a-zA-Z0-9]+)\b([^>]*\bdata-i18n(?![a-z-])[^>]*)>([^<]*)<\/\1>/g)) {
    const txt = unescapeHtml(m[3]).trim();
    if (txt) keys.add(txt);
  }
  for (const [flag, real] of [['data-i18n-p', 'placeholder'], ['data-i18n-t', 'title'], ['data-i18n-a', 'aria-label']]) {
    const re = new RegExp(`<([a-zA-Z0-9]+)\\b([^>]*\\b${flag}\\b[^>]*)>`, 'g');
    const attrRe = new RegExp(`${real}="([^"]+)"`);
    for (const m of headBody.matchAll(re)) {
      const am = m[2].match(attrRe);
      assert.ok(am, `missing ${real} on element with ${flag}: ${m[0]}`);
      keys.add(unescapeHtml(am[1]));
    }
  }
  for (const m of js.matchAll(/(?<![A-Za-z0-9_])t\(\s*'((?:\\.|[^'\\])*)'/g)) {
    keys.add(m[1].replace(/\\'/g, "'").replace(/\\\\/g, '\\'));
  }
  for (const m of js.matchAll(/setLogStatus\(\s*'((?:\\.|[^'\\])*)'/g)) keys.add(m[1]);
  for (const m of js.matchAll(/setLogStatus\(\s*[^,]*\?\s*'([^']+)'\s*:\s*'([^']+)'/g)) {
    keys.add(m[1]);
    keys.add(m[2]);
  }

  const placeholders = s => [...s.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map(x => x[1]).sort();
  const expectedFiles = ALL_LOCALES.filter(l => l.code !== 'en').map(l => `${l.code}.json`).sort();
  const actualFiles = fs.readdirSync(i18nDir).filter(f => f.endsWith('.json')).sort();
  assert.deepEqual(actualFiles, expectedFiles);

  for (const file of expectedFiles) {
    const dict = JSON.parse(fs.readFileSync(path.join(i18nDir, file), 'utf8'));
    const dKeys = new Set(Object.keys(dict));
    const missing = [...keys].filter(k => !dKeys.has(k));
    const extra = [...dKeys].filter(k => !keys.has(k));
    assert.deepEqual(missing, [], `${file} missing keys`);
    assert.deepEqual(extra, [], `${file} extra/stale keys`);
    for (const [k, v] of Object.entries(dict)) {
      assert.equal(typeof v, 'string', `${file} non-string for ${k}`);
      assert.ok(v.trim().length > 0, `${file} empty value for ${k}`);
      assert.deepEqual(placeholders(v), placeholders(k), `${file} placeholder mismatch for ${k}`);
    }
  }
});
