const { test: base, expect } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const html = fs.readFileSync(path.join(__dirname, '../../crates/meow-api/static/index.html'), 'utf8');
const i18nDir = path.join(__dirname, '../../crates/meow-api/static/i18n');
const localesJson = [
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
const origin = 'http://dashboard.test';

// Load the actual shipped HTML in Chromium. All controller traffic is isolated
// from the user's running proxy and captured for request-contract assertions.
const test = base.extend({
  dashboard: async ({ page }, use) => {
    const state = {
      mode: 'rule', groups: [], subscriptions: [], rules: [], requests: [],
      sockets: [], closedSockets: [], errors: [], failures: new Map(),
      proxies: { DIRECT: {}, REJECT: {}, 'Node A': {}, 'Node B': {} },
    };
    page.on('pageerror', error => state.errors.push(error.message));
    await page.routeWebSocket(`${origin.replace('http:', 'ws:')}/traffic*`, socket => {
      state.sockets.push(socket);
      socket.onClose(() => state.closedSockets.push(socket));
      socket.send(JSON.stringify({ up: 1024, down: 2048 }));
    });
    await page.route('**/*', async route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== origin) throw new Error(`Unexpected external request: ${url.origin}`);
      if (url.pathname === '/ui') return route.fulfill({ contentType: 'text/html', body: html });
      if (url.pathname === '/ui/i18n/locales.json') {
        return route.fulfill({ contentType: 'application/json; charset=utf-8', body: JSON.stringify(localesJson) });
      }
      if (url.pathname.startsWith('/ui/i18n/') && url.pathname.endsWith('.json')) {
        const fname = path.basename(url.pathname);
        const full = path.join(i18nDir, fname);
        if (fs.existsSync(full)) {
          return route.fulfill({ contentType: 'application/json; charset=utf-8', body: fs.readFileSync(full, 'utf8') });
        }
        return route.fulfill({ status: 404 });
      }
      const method = request.method();
      const body = request.postDataJSON();
      const endpoint = url.pathname;
      state.requests.push({ endpoint, method, body, headers: request.headers() });
      const fail = state.failures.get(endpoint);
      if (fail) return route.fulfill({ status: fail, body: 'Controller request rejected' });
      let result;
      if (endpoint === '/configs') {
        if (method === 'PATCH') state.mode = body.mode;
        result = { mode: state.mode, 'mixed-port': 7890, 'external-controller': '127.0.0.1:9090' };
      } else if (endpoint === '/capture') {
        if (method === 'POST') state.capture = {
          id: 'session', options: body, stopped: null, bytes: 80,
          entries: [{ index: 0, method: 'GET', url: 'http://local/<img src=x>', status: 200, complete: true, elapsed_ms: 5 }],
        };
        result = state.capture ?? null;
      } else if (endpoint === '/capture/session/stop') {
        state.capture.stopped = 'manual';
        result = state.capture;
      } else if (endpoint === '/capture/session/save') {
        state.saved = state.capture;
      } else if (endpoint === '/capture/session' && method === 'DELETE') {
        state.capture = null;
      } else if (endpoint === '/capture/saved') {
        result = state.saved ? [{ id: state.saved.id, started_ms: 1000, count: 1 }] : [];
      } else if (endpoint === '/capture/saved/session') {
        if (method === 'DELETE') state.saved = null;
        else result = state.saved;
      } else if (endpoint === '/capture/session/0' || endpoint === '/capture/saved/session/0') {
        const message = { bytes: 40, complete: true, headers: [['X-Test', '<img src=x>']], body_base64: '5Lit5paH' };
        result = { ...(state.saved || state.capture).entries[0], request: message, upstream_request: message,
          origin_response: message, response: { ...message, truncated: true, body_base64: '/w==' } };
      } else if (endpoint === '/connections') result = { connections: [{ id: 'one' }] };
      else if (endpoint === '/traffic') {
        // Never produce a finite JSON response: this catches the original
        // dashboard regression even if it is reintroduced alongside WebSockets.
        return;
      } else if (endpoint === '/proxies') result = { proxies: state.proxies };
      else if (endpoint === '/api/proxy-groups') {
        if (method === 'POST') state.groups.push({ ...body, now: body.proxies[0] });
        result = state.groups;
      } else if (endpoint.startsWith('/api/proxy-groups/')) {
        const selecting = endpoint.endsWith('/select');
        const name = decodeURIComponent(endpoint.slice('/api/proxy-groups/'.length).replace(/\/select$/, ''));
        if (selecting) state.groups.find(group => group.name === name).now = body.name;
        else state.groups = state.groups.filter(group => group.name !== name);
      } else if (endpoint === '/api/subscriptions') {
        if (method === 'POST') {
          const sub = { ...body, proxy_count: 2, group_count: 1, rule_count: 1, last_updated: 1 };
          state.subscriptions.push(sub);
          result = sub;
        } else result = state.subscriptions;
      } else if (endpoint.startsWith('/api/subscriptions/')) {
        const name = decodeURIComponent(endpoint.slice('/api/subscriptions/'.length).replace(/\/refresh$/, ''));
        if (method === 'DELETE') state.subscriptions = state.subscriptions.filter(sub => sub.name !== name);
        else result = { proxy_count: 2, group_count: 1, rule_count: 1 };
      } else if (endpoint === '/rules') {
        if (method === 'POST') state.rules = body.rules.map(raw => {
          const [type, ...parts] = raw.split(',');
          const proxy = parts.pop();
          return { type, payload: parts.join(','), proxy };
        });
        result = { rules: state.rules };
      } else if (endpoint === '/rules/append' && method === 'POST') {
        const [type, ...parts] = body.rule.split(',');
        const proxy = parts.pop();
        const entry = { type, payload: parts.join(','), proxy };
        if (body.position === 'top') state.rules.unshift(entry);
        else if (body.position === 'before-match') {
          const idx = state.rules.findIndex(r => r.type.toUpperCase() === 'MATCH');
          if (idx >= 0) state.rules.splice(idx, 0, entry);
          else state.rules.push(entry);
        } else state.rules.push(entry);
      } else if (endpoint === '/rules/reorder') {
        const [rule] = state.rules.splice(body.from, 1);
        state.rules.splice(body.to, 0, rule);
      } else if (endpoint.startsWith('/rules/') && method === 'DELETE') {
        state.rules.splice(Number(endpoint.slice('/rules/'.length)), 1);
      } else if (endpoint !== '/api/config/save') throw new Error(`Unhandled endpoint: ${method} ${endpoint}`);
      return result === undefined ? route.fulfill({ status: 204 }) : route.fulfill({ json: result });
    });
    state.open = () => page.goto(`${origin}/ui`);
    state.tab = name => page.locator('nav').getByRole('button', { name, exact: true }).click();
    state.mutations = () => state.requests.filter(request => request.method !== 'GET');
    await use(state);
    expect(state.errors).toEqual([]);
  },
});

test('overview renders while HTTP traffic never ends and keeps one live socket', async ({ page, dashboard: d }) => {
  await d.open();
  await expect(page.locator('#listeners-info')).toContainText('7890');
  await expect(page.locator('#mode-selector .active')).toHaveText('Rule');
  await expect(page.locator('#stat-connections')).toHaveText('1');
  await expect(page.locator('#stat-download')).toHaveText('2.0 KB');
  d.sockets[0].send(JSON.stringify({ up: 4096, down: 8192 }));
  await expect(page.locator('#stat-upload')).toHaveText('4.0 KB');
  await expect.poll(() => d.requests.filter(r => r.endpoint === '/connections').length).toBeGreaterThan(1);
  expect(d.sockets).toHaveLength(1);
  expect(d.requests.filter(r => r.endpoint === '/traffic')).toHaveLength(0);
});

test('all tabs load their empty states and mode changes reach the controller', async ({ page, dashboard: d }) => {
  await d.open();
  for (const [tab, empty] of [['Proxies', '#proxy-selector-empty'], ['Subscriptions', '#sub-empty'], ['Proxy Groups', '#group-empty'], ['Rules', '#rules-empty']]) {
    await d.tab(tab);
    await expect(page.locator(empty)).toBeVisible();
    await expect(page.locator('main > .tab-panel:visible')).toHaveCount(1);
  }
  await d.tab('Overview');
  await page.getByRole('button', { name: 'Global', exact: true }).click();
  await expect(page.locator('#mode-selector .active')).toHaveText('Global');
  expect(d.mutations()).toContainEqual(expect.objectContaining({ endpoint: '/configs', method: 'PATCH', body: { mode: 'global' } }));
});

test('HTTP Capture filters, inspects escaped data and manages saved sessions', async ({ page, dashboard: d }) => {
  await d.open();
  await d.tab('HTTP Capture');
  const panel = page.locator('#tab-capture');
  const click = name => panel.getByRole('button', { name, exact: true }).click();
  await panel.getByLabel('Exact host').fill('local');
  await click('Start');
  await click('Inspect');
  expect(d.capture.options).toEqual({ host: 'local', keyword: '' });
  const detail = panel.locator('#capture-detail');
  await expect(detail).toContainText('中文');
  await expect(detail).toContainText('Upstream request');
  await expect(detail).toContainText('Origin response');
  await expect(detail).toContainText('Truncated');
  await expect(detail).toContainText('/w==');
  await expect(panel.locator('img')).toHaveCount(0);
  await click('Stop');
  const file = page.waitForEvent('download');
  await click('Export NDJSON');
  const download = await file;
  expect(download.suggestedFilename()).toBe('capture-session.ndjson');
  expect(JSON.parse(fs.readFileSync(await download.path(), 'utf8')).response.body_base64).toBe('/w==');
  await click('Save session');
  const sessions = panel.getByLabel('Capture session');
  await expect(sessions.locator('option')).toHaveCount(2);
  page.on('dialog', dialog => dialog.accept());
  await click('Clear');
  await expect(panel.locator('#capture-status')).toContainText('Ready');
  await sessions.selectOption('session');
  await click('Inspect');
  await expect(detail).toContainText('中文');
  await click('Delete session');
  await expect(sessions.locator('option')).toHaveCount(1);
  await expect(detail).toBeEmpty();
  expect(d.saved).toBeNull();
});

test('refresh returns to the current capture when a saved session was evicted', async ({ page, dashboard: d }) => {
  d.saved = { id: 'session', stopped: 'manual', options: {}, bytes: 80,
    entries: [{ index: 0, method: 'GET', url: 'http://local/test', status: 200, complete: true, elapsed_ms: 5 }] };
  await d.open();
  await d.tab('HTTP Capture');
  const panel = page.locator('#tab-capture');
  const sessions = panel.getByLabel('Capture session');
  await sessions.selectOption('session');
  await panel.getByRole('button', { name: 'Inspect' }).click();
  await expect(panel.locator('#capture-detail')).toContainText('中文');
  d.saved = null;
  d.failures.set('/capture/saved/session', 404);
  await panel.getByRole('button', { name: 'Refresh' }).click();
  await expect(sessions).toHaveValue('');
  await expect(panel.locator('#capture-status')).toContainText('Ready');
  await expect(panel.locator('#capture-detail')).toBeEmpty();
  await expect(panel.getByRole('button', { name: 'Start' })).toBeEnabled();
});

test('API errors are visible and updating the secret authenticates HTTP and WebSocket', async ({ page, dashboard: d }) => {
  d.failures.set('/configs', 401);
  await d.open();
  await expect(page.locator('#toast')).toContainText('Failed to load overview: Controller request rejected');
  d.failures.clear();
  const secret = 'test & ? token';
  await page.locator('#api-secret').fill(secret);
  await page.locator('#api-secret').blur();
  await expect(page.locator('#listeners-info')).toContainText('7890');
  await expect.poll(() => d.sockets.length).toBe(2);
  expect(new URL(d.sockets[1].url()).searchParams.get('token')).toBe(secret);
  expect(d.requests.filter(r => r.endpoint === '/configs').at(-1).headers.authorization).toBe(`Bearer ${secret}`);
  await expect.poll(() => d.closedSockets.length).toBe(1);
  await page.reload();
  await expect(page.locator('#api-secret')).toHaveValue(secret);
});

test('a dropped traffic socket reconnects and resumes updates', async ({ page, dashboard: d }) => {
  await d.open();
  await expect(page.locator('#stat-upload')).toHaveText('1.0 KB');
  d.sockets[0].close({ code: 1011, reason: 'test disconnect' });
  await expect.poll(() => d.sockets.length).toBe(2);
  d.sockets[1].send(JSON.stringify({ up: 16384, down: 0 }));
  await expect(page.locator('#stat-upload')).toHaveText('16.0 KB');
});

test('proxy names render as text and selection uses encoded group names', async ({ page, dashboard: d }) => {
  const name = 'Group / " <b>special</b>';
  const proxy = '<img src=x onerror="throw Error(1)">';
  d.groups.push({ name, type: 'select', proxies: ['Node A', proxy], now: 'Node A' });
  await d.open();
  await d.tab('Proxies');
  await expect(page.locator('.group-header strong')).toHaveText(name);
  await expect(page.locator('#proxy-groups-selector img, #proxy-groups-selector b')).toHaveCount(0);
  await page.locator('.proxy-item').filter({ hasText: proxy }).click();
  await expect(page.locator('.proxy-item.selected')).toHaveText(proxy);
  expect(d.mutations()).toContainEqual(expect.objectContaining({ endpoint: `/api/proxy-groups/${encodeURIComponent(name)}/select`, method: 'PUT', body: { name: proxy } }));
});

test('subscriptions validate inputs, add, refresh, and confirm deletion', async ({ page, dashboard: d }) => {
  await d.open();
  await d.tab('Subscriptions');
  await page.locator('#tab-subscriptions').getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.locator('#toast')).toHaveText('Name and URL required');
  expect(d.mutations()).toHaveLength(0);
  await page.locator('#sub-name').fill('Test / Feed');
  await page.locator('#sub-url').fill('https://example.test/sub');
  await page.locator('#sub-interval').fill('3600');
  await page.locator('#tab-subscriptions').getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.locator('#sub-list tr')).toHaveCount(1);
  expect(d.mutations()[0].body).toEqual({ name: 'Test / Feed', url: 'https://example.test/sub', interval: 3600 });
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(page.locator('#toast')).toContainText('Refreshed: 2 proxies');
  page.once('dialog', dialog => dialog.dismiss());
  await page.locator('#sub-list').getByRole('button', { name: 'Delete' }).click();
  expect(d.mutations().filter(r => r.method === 'DELETE')).toHaveLength(0);
  page.once('dialog', dialog => dialog.accept());
  await page.locator('#sub-list').getByRole('button', { name: 'Delete' }).click();
  await expect(page.locator('#sub-empty')).toBeVisible();
  expect(d.mutations().at(-1).endpoint).toBe('/api/subscriptions/Test%20%2F%20Feed');
});

test('groups validate members, create, and delete through the UI', async ({ page, dashboard: d }) => {
  await d.open();
  await d.tab('Proxy Groups');
  await page.locator('#grp-name').fill('Test Group');
  await page.getByRole('button', { name: 'Create Group', exact: true }).click();
  await expect(page.locator('#toast')).toHaveText('Select at least one proxy');
  expect(d.mutations()).toHaveLength(0);
  await page.locator('#grp-proxies').selectOption(['Node A', 'Node B']);
  await page.getByRole('button', { name: 'Create Group', exact: true }).click();
  await expect(page.locator('#group-list')).toContainText('Test Group');
  expect(d.mutations()[0].body).toEqual({ name: 'Test Group', type: 'select', proxies: ['Node A', 'Node B'] });
  page.once('dialog', dialog => dialog.accept());
  await page.locator('#group-list').getByRole('button', { name: 'Delete' }).click();
  await expect(page.locator('#group-empty')).toBeVisible();
});

test('rules add MATCH without payload, filter, reorder, and delete original indices', async ({ page, dashboard: d }) => {
  d.rules = [{ type: 'DOMAIN', payload: 'example.test', proxy: 'DIRECT' }, { type: 'DOMAIN', payload: 'other.test', proxy: 'REJECT' }];
  await d.open();
  await d.tab('Rules');
  await expect(page.locator('#rules-list .rule-row')).toHaveCount(2);
  await page.locator('#rule-type').selectOption('MATCH');
  await page.locator('#rule-target').selectOption('DIRECT');
  await page.locator('#tab-rules').getByRole('button', { name: 'Add Rule', exact: true }).click();
  await expect(page.locator('#rules-list .rule-row')).toHaveCount(3);
  expect(d.mutations()[0]).toEqual(expect.objectContaining({ endpoint: '/rules/append', body: { rule: 'MATCH,DIRECT', position: 'bottom' } }));
  await page.locator('.rule-row').nth(2).dragTo(page.locator('.rule-row').nth(0));
  await expect(page.locator('.rule-row').first()).toContainText('MATCH,DIRECT');
  expect(d.mutations()).toContainEqual(expect.objectContaining({ endpoint: '/rules/reorder', body: { from: 2, to: 0 } }));
  await page.locator('#rules-search').fill('OTHER.TEST');
  await expect(page.locator('.rule-row')).toHaveCount(1);
  await page.locator('.rule-row [data-rule-action="delete"]').click();
  await expect(page.locator('#rules-count')).toHaveText('2');
  expect(d.mutations().at(-1).endpoint).toBe('/rules/2');
});

test('failed mutations preserve form values and save reports success and failure', async ({ page, dashboard: d }) => {
  await d.open();
  await d.tab('Subscriptions');
  d.failures.set('/api/subscriptions', 500);
  await page.locator('#sub-name').fill('Retry me');
  await page.locator('#sub-url').fill('https://example.test/sub');
  await page.locator('#tab-subscriptions').getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.locator('#toast')).toContainText('Failed: Controller request rejected');
  await expect(page.locator('#sub-name')).toHaveValue('Retry me');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.locator('#toast')).toHaveText('Configuration saved');
  d.failures.set('/api/config/save', 500);
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.locator('#toast')).toContainText('Save failed: Controller request rejected');
});

test('i18n honors #lang=zh-cn from LuCI without persisting, switches live to fa (RTL) and back to en', async ({ page, dashboard: d }) => {
  await page.goto(`${origin}/ui#lang=zh-cn`);
  await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN');
  await expect(page.locator('html')).toHaveAttribute('dir', 'ltr');
  await expect(page.locator('#lang-select')).toBeVisible();
  await expect(page.locator('#lang-select')).toHaveValue('zh-CN');
  await expect(page.locator('#mode-selector .active')).toHaveText('规则');
  await expect(page.locator('nav button.active')).toHaveText('概览');
  expect(await page.evaluate(() => localStorage.getItem('meow-lang'))).toBeNull();
  expect(new URL(page.url()).hash).toBe('');

  // Switch interactively to Persian (RTL) -> persists across reload.
  await page.locator('#lang-select').selectOption('fa');
  await expect(page.locator('html')).toHaveAttribute('lang', 'fa');
  await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');
  await expect(page.locator('#mode-selector .active')).toHaveText('قوانین');
  expect(await page.evaluate(() => localStorage.getItem('meow-lang'))).toBe('fa');

  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('lang', 'fa');
  await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');

  // Switch back to English -> restores LTR and original labels.
  await page.locator('#lang-select').selectOption('en');
  await expect(page.locator('html')).toHaveAttribute('lang', 'en');
  await expect(page.locator('html')).toHaveAttribute('dir', 'ltr');
  await expect(page.locator('#mode-selector .active')).toHaveText('Rule');
});

test.describe('browser zh-CN locale auto-detection', () => {
  test.use({ locale: 'zh-CN' });

  test('auto-selects zh-CN from navigator.language and localizes mobile data-label attributes', async ({ page, dashboard: d }) => {
    await d.open();
    await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN');
    await expect(page.locator('#mode-selector .active')).toHaveText('规则');
    await page.locator('nav').getByRole('button', { name: '连接', exact: true }).click();
    await expect(page.locator('#conn-list td[data-label="目标"]')).toHaveCount(1);
    await expect(page.locator('#conn-list td[data-label="操作"] button')).toHaveText('关闭');
  });

  test('mobile viewport folds header settings by default and stacks language and API secret on two rows', async ({ page, dashboard: d }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await d.open();
    const toggle = page.locator('#header-settings-btn');
    const panel = page.locator('#header-actions');
    await expect(toggle).toBeVisible();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(panel).toBeHidden();

    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await expect(panel).toBeVisible();
    const langBox = await page.locator('#lang-select').boundingBox();
    const secretBox = await page.locator('#api-secret').boundingBox();
    const saveBox = await panel.locator('button.btn-success').boundingBox();
    expect(langBox).not.toBeNull();
    expect(secretBox).not.toBeNull();
    expect(saveBox).not.toBeNull();
    expect(secretBox.y).toBeGreaterThanOrEqual(langBox.y + langBox.height);
    expect(Math.abs(secretBox.y - saveBox.y)).toBeLessThan(8);

    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(panel).toBeHidden();

    // Floating nav scroll indicators appear for overflowing mobile tab bar.
    const navLeft = page.locator('#nav-scroll-left');
    const navRight = page.locator('#nav-scroll-right');
    await expect(navLeft).toBeHidden();
    await expect(navRight).toBeVisible();
    await navRight.click();
    await expect(navLeft).toBeVisible();
  });
});
