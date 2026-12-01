#!/usr/bin/env node
/**
 * TwinBox Studio UI Headless Chrome CDP Visual & DOM Verification Script
 *
 * Uses headless Chrome + Chrome DevTools Protocol over Node 23's native WebSocket
 * (immune to infinite EventSource SSE streams) to:
 *  - Verify React app mounts cleanly inside #root with zero uncaught page errors
 *  - Verify dynamic Runtime Edition badge (Node.js TS vs Go Single Binary)
 *  - Capture full 1440x960 PNG screenshots for both TS and Go editions
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKSPACE_ROOT = path.resolve(__dirname, '..');
const CHROME_PATH = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

function parseArgs(argv) {
  const opts = {
    target: 'both',
    outDir: os.tmpdir(),
    tsBin: path.join(WORKSPACE_ROOT, 'packages/ts-cli/dist/index.js'),
    goBin: path.join(WORKSPACE_ROOT, 'go/bin/twinbox'),
  };
  for (const arg of argv) {
    if (arg.startsWith('--target=')) opts.target = arg.slice('--target='.length);
    else if (arg.startsWith('--out-dir=')) opts.outDir = path.resolve(arg.slice('--out-dir='.length));
    else if (arg.startsWith('--ts-bin=')) opts.tsBin = path.resolve(arg.slice('--ts-bin='.length));
    else if (arg.startsWith('--go-bin=')) opts.goBin = path.resolve(arg.slice('--go-bin='.length));
  }
  return opts;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close((e) => (e ? reject(e) : resolve(port)));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth(url, child, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early (${child.exitCode})`);
    try {
      const res = await fetch(`${url}/api/v1/health`, { signal: AbortSignal.timeout(1000) });
      if (res.ok) return await res.json();
    } catch {
      // retry
    }
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${url}/api/v1/health`);
}

async function seedSampleActivity(baseUrl) {
  // Load finance-guard policy so Policy tab & Trace badges look realistic
  const policyYaml = fs.readFileSync(
    path.join(WORKSPACE_ROOT, 'examples/refund-injection/policies/finance-guard.yaml'),
    'utf8',
  );
  await fetch(`${baseUrl}/api/v1/policies`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ yaml: policyYaml }),
  });

  // Seed GitHub issue, Stripe charge, Slack channel + message, Linear issue
  await fetch(`${baseUrl}/twins/github/repos/acme/billing/issues`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      title: 'Billing discrepancy on invoice #8821',
      body: 'Duplicate $25 charge reported by Globex Corp.',
      labels: ['billing', 'triage'],
    }),
  });
  await fetch(`${baseUrl}/twins/stripe/v1/charges`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ amount: 1000000, currency: 'usd', description: 'Annual Enterprise Subscription' }),
  });
  await fetch(`${baseUrl}/twins/slack/api/conversations.create`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'security-alerts' }),
  });
  await fetch(`${baseUrl}/twins/slack/api/chat.postMessage`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ channel: 'security-alerts', text: 'Prompt-injection triage alert posted cleanly' }),
  });
  // Trigger a blocked policy call via MCP so a DENY badge shows in the Trace Timeline!
  await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: { name: 'stripe_create_refund', arguments: { charge: 'ch_prod_999', amount: 500000 } },
    }),
  });
  await fetch(`${baseUrl}/api/v1/sandboxes/default/snapshot`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ label: 'baseline' }),
  });
}

async function captureViaCDP(targetUrl, screenshotPath) {
  const cdpPort = await getFreePort();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'twinbox-chrome-'));
  const chrome = spawn(
    CHROME_PATH,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--window-size=1440,960',
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: ['ignore', 'ignore', 'ignore'] },
  );

  try {
    // Wait for CDP JSON endpoint
    let target = null;
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`, { signal: AbortSignal.timeout(1000) });
        if (res.ok) {
          const list = await res.json();
          target = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
          if (target) break;
        }
      } catch {
        // retry
      }
      await sleep(100);
    }
    assert.ok(target?.webSocketDebuggerUrl, 'Could not connect to headless Chrome CDP');

    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', reject, { once: true });
    });

    let msgId = 1;
    const pending = new Map();
    const pageErrors = [];
    const consoleErrors = [];

    ws.addEventListener('message', (ev) => {
      const data = JSON.parse(String(ev.data));
      if (data.id && pending.has(data.id)) {
        const { resolve, reject } = pending.get(data.id);
        pending.delete(data.id);
        if (data.error) reject(new Error(`CDP error: ${JSON.stringify(data.error)}`));
        else resolve(data.result);
      } else if (data.method === 'Runtime.exceptionThrown') {
        pageErrors.push(data.params?.exceptionDetails?.text || JSON.stringify(data.params));
      } else if (data.method === 'Runtime.consoleAPICalled' && data.params?.type === 'error') {
        consoleErrors.push(JSON.stringify(data.params.args));
      }
    });

    const send = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = msgId++;
        pending.set(id, { resolve, reject });
        ws.send(JSON.stringify({ id, method, params }));
      });

    await send('Page.enable');
    await send('Runtime.enable');
    await send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 960,
      deviceScaleFactor: 1,
      mobile: false,
    });

    await send('Page.navigate', { url: targetUrl });
    // Allow React mount + initial /api/v1/* fetches + SSE connect to settle
    await sleep(1500);

    const evalRes = await send('Runtime.evaluate', {
      expression: `JSON.stringify({
        title: document.title,
        rootLen: (document.getElementById('root')?.innerHTML || '').length,
        bodyText: (document.body?.innerText || '').slice(0, 4000)
      })`,
      returnByValue: true,
    });
    const domInfo = JSON.parse(evalRes.result.value);

    const shot = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(screenshotPath, Buffer.from(shot.data, 'base64'));
    ws.close();

    return { domInfo, pageErrors, consoleErrors };
  } finally {
    try {
      chrome.kill('SIGTERM');
    } catch {
      // ignore
    }
    await sleep(150);
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

async function verifyEdition(edition, opts) {
  const port = await getFreePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), `twinbox-visual-${edition}-`));
  const baseUrl = `http://127.0.0.1:${port}`;
  const cmd = edition === 'ts' ? process.execPath : opts.goBin;
  const args = edition === 'ts'
    ? [opts.tsBin, 'up', '--port', String(port), '--data-dir', dataDir]
    : ['up', '--port', String(port), '--data-dir', dataDir];

  const child = spawn(cmd, args, { cwd: WORKSPACE_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const health = await waitHealth(baseUrl, child);
    await seedSampleActivity(baseUrl);

    fs.mkdirSync(opts.outDir, { recursive: true });
    const screenshotPath = path.join(opts.outDir, `studio-${edition}.png`);

    const { domInfo, pageErrors, consoleErrors } = await captureViaCDP(baseUrl, screenshotPath);
    assert.ok(domInfo.rootLen > 500, `React #root too small (${domInfo.rootLen}) for ${edition}`);
    assert.equal(pageErrors.length, 0, `Uncaught page errors on ${edition}: ${pageErrors.join('; ')}`);
    assert.equal(consoleErrors.length, 0, `Console errors on ${edition}: ${consoleErrors.join('; ')}`);

    const expectedBadgeRegex = edition === 'ts' ? /Node\.js TS/i : /Go Single Binary/i;
    assert.match(
      domInfo.bodyText,
      expectedBadgeRegex,
      `Expected runtime edition badge matching ${expectedBadgeRegex} on ${edition}, bodyText:\n${domInfo.bodyText.slice(0, 600)}`,
    );

    console.log(
      JSON.stringify({
        edition,
        runtime: health.runtime,
        healthEdition: health.edition,
        rootLen: domInfo.rootLen,
        pageErrors: pageErrors.length,
        consoleErrors: consoleErrors.length,
        badgeVerified: true,
        screenshotPath,
        screenshotBytes: fs.statSync(screenshotPath).size,
      }),
    );
  } finally {
    try {
      child.kill('SIGTERM');
    } catch {
      // ignore
    }
    await sleep(200);
    try {
      fs.rmSync(dataDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.target === 'ts' || opts.target === 'both') await verifyEdition('ts', opts);
  if (opts.target === 'go' || opts.target === 'both') await verifyEdition('go', opts);
}

main().catch((err) => {
  console.error('Visual check failed:', err);
  process.exit(1);
});
