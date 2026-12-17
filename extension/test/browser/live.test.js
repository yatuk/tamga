// The extension loaded unpacked in Chromium, against local fixture pages and
// a local stand-in for POST /api/v1/scan. test/flows.test.js drives the
// controller in the small DOM in test/helpers/dom.js (or jsdom if
// TAMGA_EXT_DOM=jsdom). This file is the browser.
//
// Run: npm run test:browser
// (or TAMGA_EXT_BROWSER=1 node --test --test-timeout 180000 test/browser/live.test.js)
// `node --test` skips it, so the unit run stays free of Playwright.
//
// No live site is contacted. Requests for the fixture hosts are answered
// from test/fixtures. Anything else on http or https is aborted. The three
// hosts are also mapped to 127.0.0.1, so a request that escaped that would
// still not leave the machine. The extension copy adds one host permission
// for the stand-in: an optional host permission cannot be granted from
// here without a person clicking the browser's prompt.

import assert from 'node:assert/strict';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { dirname, join } from 'node:path';
import { describe, test, before, after } from 'node:test';
import { fileURLToPath } from 'node:url';

const enabled = process.env.TAMGA_EXT_BROWSER === '1' || process.env.npm_lifecycle_event === 'test:browser';
const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const fixtures = join(root, 'test', 'fixtures');
const tmp = join(root, 'test', 'browser', 'tmp');

const KEY = 'tk_test_extension_key';
const TCKN = '10000000146';
const CLEAN = 'what is the capital of France';
const TC_TEXT = `my number is ${TCKN}`;
const LONG = `${'aaaa '.repeat(2400)}end`;
const DROP = 'dropped note for the check';
const BACK = 'after the stand-in is listening again';
const TIMEOUT_MS = 600;

const HOSTS = {
  'claude.ai': 'claude.html',
  'chatgpt.com': 'chatgpt.html',
  'gemini.google.com': 'gemini.html',
};

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

function stageExtension(port) {
  const dir = join(tmp, 'ext');
  rmSync(dir, { recursive: true, force: true });
  for (const name of ['src', 'options', 'icons']) cpSync(join(root, name), join(dir, name), { recursive: true });
  cpSync(join(root, 'managed_schema.json'), join(dir, 'managed_schema.json'));
  const manifest = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'));
  manifest.host_permissions = [...manifest.host_permissions, `http://127.0.0.1:${port}/*`];
  writeFileSync(join(dir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return dir;
}

function startStandIn() {
  const state = { mode: 'up', delayMs: 0, bodies: [], badKey: false, sockets: new Set(), listening: false, port: 0 };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      let parsed = {};
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      } catch {
        parsed = {};
      }
      if (req.headers['x-tamga-key'] !== KEY) {
        state.badKey = true;
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end('{"error":{"code":"unauthorized","message":"no"}}');
        return;
      }
      if (req.method !== 'POST' || new URL(req.url, 'http://127.0.0.1').pathname !== '/api/v1/scan') {
        res.writeHead(404).end();
        return;
      }
      state.bodies.push({ text: parsed.text, role: parsed.role });
      const finish = () => {
        if (state.mode === 'hang') return;
        if (res.writableEnded || res.destroyed) return;
        if (state.mode === '401') {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end('{"error":{"code":"unauthorized","message":"no"}}');
          return;
        }
        if (state.mode === '503') {
          res.writeHead(503, { 'content-type': 'application/json', 'retry-after': '1' });
          res.end('{"error":{"code":"tamga_scan_busy","message":"busy"}}');
          return;
        }
        if (state.mode === '500') {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end('{"error":{"code":"tamga_scan_unavailable","message":"down"}}');
          return;
        }
        const block = typeof parsed.text === 'string' && parsed.text.includes(TCKN);
        const verdict = block
          ? { action: 'BLOCK', findings: [{ type: 'pii', category: 'tc_kimlik', severity: 'high', action: 'BLOCK' }] }
          : { action: 'PASS', findings: [] };
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(verdict));
      };
      if (state.delayMs > 0 && state.mode === 'up') setTimeout(finish, state.delayMs);
      else finish();
    });
  });
  server.on('connection', (socket) => {
    state.sockets.add(socket);
    socket.on('close', () => state.sockets.delete(socket));
  });
  server.on('clientError', (_err, socket) => socket.destroy());
  const listen = (port) =>
    new Promise((resolve, reject) => {
      const onError = (err) => {
        server.removeListener('error', onError);
        reject(err);
      };
      server.once('error', onError);
      server.listen(port, '127.0.0.1', () => {
        server.removeListener('error', onError);
        state.listening = true;
        state.port = server.address().port;
        resolve();
      });
    });
  const cut = () => {
    for (const socket of state.sockets) socket.destroy();
  };
  return {
    state,
    listen: () => listen(state.port),
    start: () => listen(0),
    async stop() {
      if (!state.listening) return;
      cut();
      await new Promise((resolve) => server.close(() => resolve()));
      state.listening = false;
    },
    cut,
    close() {
      return new Promise((resolve) => {
        cut();
        if (!state.listening) resolve();
        else server.close(() => resolve());
      });
    },
  };
}

function attr(node, name) {
  const list = node.attributes || [];
  for (let i = 0; i < list.length; i += 2) if (list[i] === name) return list[i + 1];
  return '';
}

function walk(node, acc) {
  if (!node || typeof node !== 'object') return;
  acc.push(node);
  for (const child of node.children || []) walk(child, acc);
  for (const shadow of node.shadowRoots || []) walk(shadow, acc);
}

async function domTree(page) {
  const client = await page.context().newCDPSession(page);
  try {
    const { root } = await client.send('DOM.getDocument', { depth: -1, pierce: true });
    return { client, root };
  } catch (err) {
    await client.detach().catch(() => {});
    throw err;
  }
}

function textOf(node) {
  const parts = [];
  const take = (current) => {
    if (!current) return;
    if (current.nodeName === '#text' && current.nodeValue) parts.push(current.nodeValue);
    for (const child of current.children || []) take(child);
  };
  take(node);
  return parts.join('').trim();
}

async function readNotice(page) {
  const { client, root } = await domTree(page);
  try {
    const nodes = [];
    walk(root, nodes);
    const title = nodes.find((node) => node.nodeName === 'P' && attr(node, 'class') === 'title');
    const body = nodes.find((node) => node.nodeName === 'P' && attr(node, 'class') === 'body');
    if (!title) return null;
    const buttons = nodes.filter((node) => node.nodeName === 'BUTTON').map(textOf).filter(Boolean);
    return { title: textOf(title), body: body ? textOf(body) : '', buttons };
  } finally {
    await client.detach().catch(() => {});
  }
}

async function clickLabel(page, label) {
  const { client, root } = await domTree(page);
  try {
    const nodes = [];
    walk(root, nodes);
    const button = nodes.find((node) => node.nodeName === 'BUTTON' && textOf(node) === label);
    if (!button) throw new Error(`no notice button ${label}`);
    const { model } = await client.send('DOM.getBoxModel', { nodeId: button.nodeId });
    const x = (model.content[0] + model.content[2]) / 2;
    const y = (model.content[1] + model.content[5]) / 2;
    await page.mouse.click(x, y);
  } finally {
    await client.detach().catch(() => {});
  }
}

async function until(fn, ms, label) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (await fn()) return;
    await sleep(40);
  }
  throw new Error(`timed out waiting for ${label}`);
}

describe('unpacked extension in Chromium', { skip: enabled ? false : 'npm run test:browser' }, () => {
  let playwright;
  let context;
  let page;
  let stand;
  let tamgaUrl;
  const aborted = [];

  before(async () => {
    mkdirSync(tmp, { recursive: true });
    stand = startStandIn();
    await stand.start();
    tamgaUrl = `http://127.0.0.1:${stand.state.port}`;
    const extDir = stageExtension(stand.state.port);
    const { chromium } = await import('playwright');
    playwright = chromium;
    const profile = join(tmp, 'profile');
    rmSync(profile, { recursive: true, force: true });
    const extPath = extDir.replaceAll('\\', '/');
    context = await chromium.launchPersistentContext(profile, {
      channel: 'chromium',
      headless: true,
      permissions: ['clipboard-read', 'clipboard-write'],
      args: [
        `--disable-extensions-except=${extPath}`,
        `--load-extension=${extPath}`,
        '--host-resolver-rules=MAP claude.ai 127.0.0.1, MAP chatgpt.com 127.0.0.1, MAP gemini.google.com 127.0.0.1',
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-sync',
        '--no-first-run',
      ],
    });
    await context.route('**/*', (route) => {
      let url;
      try {
        url = new URL(route.request().url());
      } catch {
        return route.abort();
      }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return route.fallback();
      if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') return route.fallback();
      aborted.push(url.hostname);
      return route.abort();
    });
    await context.route(/https:\/\/(?:claude\.ai|chatgpt\.com|gemini\.google\.com)\//, (route) => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/fake-site.js')) {
        return route.fulfill({
          status: 200,
          contentType: 'text/javascript',
          body: readFileSync(join(fixtures, 'fake-site.js')),
        });
      }
      const file = HOSTS[url.hostname];
      if (!file || route.request().resourceType() !== 'document') return route.abort();
      return route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        body: readFileSync(join(fixtures, file)),
      });
    });
    let [worker] = context.serviceWorkers();
    if (!worker) worker = await context.waitForEvent('serviceworker', { timeout: 15000 });
    await worker.evaluate(
      async (settings) => {
        await chrome.storage.local.set(settings);
      },
      { tamgaUrl, tamgaKey: KEY, failMode: 'closed', timeoutMs: TIMEOUT_MS, autoRedact: false },
    );
    page = context.pages()[0] || (await context.newPage());
  });

  after(async () => {
    await context?.close().catch(() => {});
    await stand?.close().catch(() => {});
    rmSync(tmp, { recursive: true, force: true });
  });

  async function arm(mode, delayMs = 0) {
    stand.cut();
    stand.state.mode = mode === 'down' ? 'up' : mode;
    stand.state.delayMs = delayMs;
    stand.state.bodies.length = 0;
    stand.state.badKey = false;
    if (mode === 'down') await stand.stop();
    else if (!stand.state.listening) await stand.listen();
  }

  async function use(host, failMode) {
    const [worker] = context.serviceWorkers();
    await worker.evaluate(
      async (settings) => {
        await chrome.storage.local.set(settings);
      },
      { tamgaUrl, tamgaKey: KEY, failMode, timeoutMs: TIMEOUT_MS, autoRedact: false },
    );
    // The extension limits the checks one tab may ask for in a minute, so
    // each case gets its own tab.
    const previous = page;
    page = await context.newPage();
    if (previous) await previous.close().catch(() => {});
    await page.goto(`https://${host}/chat?n=${Date.now()}`, { waitUntil: 'domcontentloaded' });
    await page.locator('[data-fixture="composer"]').waitFor({ timeout: 5000 });
    await sleep(400);
  }

  async function boxHas(prefix) {
    return page.evaluate((start) => {
      const el = document.querySelector('[data-fixture="composer"]');
      if (!el) return false;
      const value = el.tagName === 'TEXTAREA' || el.tagName === 'INPUT' ? el.value : el.innerText;
      return value.includes(start);
    }, prefix);
  }

  async function paste(text, { enter = false } = {}) {
    const box = page.locator('[data-fixture="composer"]');
    await box.click();
    let landed = false;
    try {
      await page.evaluate(async (value) => navigator.clipboard.writeText(value), text);
      await page.keyboard.press('Control+A');
      await page.keyboard.press('Control+V');
      if (enter) await page.keyboard.press('Enter');
      await sleep(50);
      landed = await boxHas(text.slice(0, 24));
    } catch {
      landed = false;
    }
    if (landed) return;
    await page.evaluate((value) => {
      const el = document.querySelector('[data-fixture="composer"]');
      el.focus();
      const data = new DataTransfer();
      data.setData('text/plain', value);
      const event = new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: data });
      el.dispatchEvent(event);
      document.execCommand('selectAll');
      if (!event.defaultPrevented) document.execCommand('insertText', false, value);
    }, text);
    if (!(await boxHas(text.slice(0, 24)))) throw new Error('pasted text did not land in the box');
    if (enter) await page.keyboard.press('Enter');
  }

  async function dropText(text) {
    await page.evaluate((value) => {
      const source = document.createElement('div');
      source.id = 'drag-source';
      source.draggable = true;
      source.textContent = value;
      source.style.cssText = 'position:fixed;top:8px;left:8px;padding:8px';
      source.addEventListener('dragstart', (event) => {
        event.dataTransfer.setData('text/plain', value);
        event.dataTransfer.effectAllowed = 'copy';
      });
      document.body.appendChild(source);
    }, text);
    await page.locator('#drag-source').dragTo(page.locator('[data-fixture="composer"]'));
  }

  async function logText() {
    return page.locator('[data-fixture="log"]').innerText();
  }

  function scans() {
    return stand.state.bodies;
  }

  async function noticeIs(title, ms) {
    await until(async () => (await readNotice(page))?.title === title, ms, title);
    return readNotice(page);
  }

  for (const failMode of ['closed', 'open']) {
    test(`paste a clean text, fail ${failMode}: not sent until Enter, one scan, nothing shown`, async () => {
      await arm('up');
      await use('claude.ai', failMode);
      await paste(CLEAN);
      await until(() => scans().length === 1, 4000, 'clean scan');
      await sleep(150);
      assert.equal(await readNotice(page), null);
      assert.equal(await logText(), '');
      assert.equal(scans()[0].role, 'user');
      assert.equal(scans()[0].text, CLEAN);
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      await until(async () => (await logText()).includes(CLEAN), 4000, 'clean send');
      assert.equal(scans().length, 1);
      assert.equal(await readNotice(page), null);
      assert.equal(stand.state.badKey, false);
    });

    test(`paste the sample id, fail ${failMode}: shown at once, Enter does not send it`, async () => {
      await arm('up');
      await use('claude.ai', failMode);
      await paste(TC_TEXT);
      const shown = await noticeIs('Tamga will not let this text be sent', 4000);
      assert.match(shown.body, /tc_kimlik/);
      assert.equal(shown.body.includes(TCKN), false);
      assert.equal(await logText(), '');
      assert.equal(scans().length, 1);
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      await sleep(300);
      const after = await readNotice(page);
      assert.equal(after.title, 'Tamga stopped this message');
      assert.equal(after.body.includes(TCKN), false);
      assert.equal(await logText(), '');
      assert.equal(scans().length, 1);
    });

    test(`paste a long text, fail ${failMode}: the whole text is scanned, then Enter sends it`, async () => {
      await arm('up');
      await use('claude.ai', failMode);
      await paste(LONG);
      await until(() => scans().length === 1, 4000, 'long scan');
      await sleep(150);
      assert.equal(scans()[0].text.length, LONG.length);
      assert.ok(scans()[0].text.endsWith('end'));
      assert.equal(scans()[0].text.includes('Hello'), false);
      assert.equal(await readNotice(page), null);
      assert.equal(await logText(), '');
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      await until(async () => (await logText()).includes('end'), 4000, 'long send');
      assert.equal(scans().length, 1);
    });

    test(`paste followed at once by Enter, fail ${failMode}: one scan, then the message is sent`, async () => {
      await arm('up', 400);
      await use('claude.ai', failMode);
      await paste(CLEAN, { enter: true });
      await until(async () => (await logText()).includes(CLEAN), 4000, 'immediate send');
      assert.equal(scans().length, 1);
      assert.equal(scans()[0].text, CLEAN);
      const note = await readNotice(page);
      assert.equal(note, null);
    });

    test(`drag and drop of text, fail ${failMode}: nothing is scanned until Enter, then it is sent`, async () => {
      await arm('up');
      await use('claude.ai', failMode);
      await dropText(DROP);
      await until(() => boxHas(DROP), 4000, 'drop landed');
      await sleep(250);
      assert.equal(scans().length, 0);
      assert.equal(await readNotice(page), null);
      assert.equal(await logText(), '');
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      await until(() => scans().length === 1, 4000, 'drop scan');
      await until(async () => (await logText()).includes(DROP), 4000, 'drop send');
      assert.equal(scans()[0].text.includes(DROP), true);
      assert.equal(scans()[0].role, 'user');
      assert.equal(await readNotice(page), null);
    });

    test(`Tamga down (connection refused), fail ${failMode}`, async () => {
      await arm('down');
      await use('claude.ai', failMode);
      await paste(CLEAN);
      const quiet = await noticeIs('Tamga cannot be reached', 4000);
      assert.match(quiet.body, /could not be reached/);
      assert.match(quiet.body, failMode === 'open' ? /unchecked/ : /held when you send/);
      assert.equal(await logText(), '');
      assert.equal(scans().length, 0);
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      if (failMode === 'closed') {
        const held = await noticeIs('Tamga is holding this message', 4000);
        assert.match(held.body, /could not be reached/);
        assert.equal(await logText(), '');
      } else {
        const sent = await noticeIs('Tamga did not check this message', 4000);
        assert.match(sent.body, /could not be reached/);
        await until(async () => (await logText()).includes(CLEAN), 4000, 'open send while down');
      }
      assert.equal(scans().length, 0);
    });

    test(`Tamga hangs past the timeout, fail ${failMode}`, async () => {
      await arm('hang');
      await use('claude.ai', failMode);
      await paste(CLEAN);
      const quiet = await noticeIs('Tamga cannot be reached', TIMEOUT_MS + 2500);
      assert.match(quiet.body, /did not answer in time/);
      assert.equal(await logText(), '');
      assert.equal(scans().length, 1);
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      if (failMode === 'closed') {
        const held = await noticeIs('Tamga is holding this message', TIMEOUT_MS + 2500);
        assert.match(held.body, /did not answer in time/);
        assert.equal(await logText(), '');
      } else {
        await noticeIs('Tamga did not check this message', TIMEOUT_MS + 2500);
        await until(async () => (await logText()).includes(CLEAN), TIMEOUT_MS + 2500, 'open send while hung');
      }
      assert.equal(scans().length, 2);
    });

    for (const status of ['401', '503', '500']) {
      test(`Tamga answers ${status}, fail ${failMode}`, async () => {
        await arm(status);
        await use('claude.ai', failMode);
        await paste(CLEAN);
        const pasteTitle = status === '401' ? 'Tamga could not check this text' : 'Tamga cannot be reached';
        const quiet = await noticeIs(pasteTitle, 4000);
        if (status === '401') assert.match(quiet.body, /refused the key/);
        if (status === '503' || status === '500') assert.match(quiet.body, /could not complete the check/);
        assert.equal(await logText(), '');
        assert.equal(scans().length, 1);
        await page.locator('[data-fixture="composer"]').click();
        await page.keyboard.press('Enter');
        if (failMode === 'closed') {
          const held = await noticeIs('Tamga is holding this message', 4000);
          if (status === '401') assert.match(held.body, /refused the key/);
          if (status === '503') assert.match(held.body, /Try again in 1 s/);
          if (status === '500') assert.match(held.body, /could not complete the check/);
          assert.equal(await logText(), '');
        } else {
          const sent = await noticeIs('Tamga did not check this message', 4000);
          if (status === '401') assert.match(sent.body, /refused the key/);
          if (status === '500' || status === '503') assert.match(sent.body, /could not complete the check/);
          await until(async () => (await logText()).includes(CLEAN), 4000, `open send on ${status}`);
        }
        assert.equal(scans().length, 2);
        assert.equal(stand.state.badKey, false);
      });
    }
  }

  test('Tamga comes back, fail closed: Try again sends the held text', async () => {
    await arm('down');
    await use('claude.ai', 'closed');
    await paste(CLEAN);
    await noticeIs('Tamga cannot be reached', 4000);
    await page.locator('[data-fixture="composer"]').click();
    await page.keyboard.press('Enter');
    await noticeIs('Tamga is holding this message', 4000);
    assert.equal(await logText(), '');
    await arm('up');
    await clickLabel(page, 'Try again');
    await until(async () => (await logText()).includes(CLEAN), 4000, 'retry send');
    assert.equal(scans().length, 1);
    assert.equal(scans()[0].text, CLEAN);
    await sleep(150);
    assert.equal(await readNotice(page), null);
  });

  test('Tamga comes back, fail open: the missed send went out, the next one is checked', async () => {
    await arm('down');
    await use('claude.ai', 'open');
    await paste(CLEAN);
    await noticeIs('Tamga cannot be reached', 4000);
    await page.locator('[data-fixture="composer"]').click();
    await page.keyboard.press('Enter');
    await noticeIs('Tamga did not check this message', 4000);
    await until(async () => (await logText()).includes(CLEAN), 4000, 'unchecked send');
    assert.equal(scans().length, 0);
    await arm('up');
    await paste(BACK);
    await until(() => scans().length === 1, 4000, 'scan after recovery');
    await sleep(150);
    assert.equal(scans()[0].text, BACK);
    assert.equal(await readNotice(page), null);
    await page.locator('[data-fixture="composer"]').click();
    await page.keyboard.press('Enter');
    await until(async () => (await logText()).includes(BACK), 4000, 'checked send after recovery');
    assert.equal(scans().length, 1);
  });

  for (const host of ['chatgpt.com', 'gemini.google.com']) {
    test(`${host}: a clean paste is scanned and Enter sends it`, async () => {
      await arm('up');
      await use(host, 'closed');
      await paste(CLEAN);
      await until(() => scans().length === 1, 4000, `${host} scan`);
      await sleep(150);
      assert.equal(await readNotice(page), null);
      assert.equal(scans()[0].text, CLEAN);
      await page.locator('[data-fixture="composer"]').click();
      await page.keyboard.press('Enter');
      await until(async () => (await logText()).includes(CLEAN), 4000, `${host} send`);
      assert.equal(scans().length, 1);
    });
  }

  test('no request was allowed to leave the machine', async () => {
    const outside = aborted.filter((host) => !Object.hasOwn(HOSTS, host));
    assert.deepEqual(outside, []);
  });
});
