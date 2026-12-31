import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCS_DIR = path.join(ROOT_DIR, 'docs');
const SNAPSHOT = JSON.parse(await readFile(path.join(ROOT_DIR, 'telemetry', 'bsc-rpc-snapshot.json'), 'utf8'));
const EXPECTED_MAINNET_BLOCK = Number(SNAPSHOT.networks.mainnet.blockNumber).toLocaleString('en-US');
const EXPECTED_TESTNET_BLOCK = Number(SNAPSHOT.networks.testnet.blockNumber).toLocaleString('en-US');
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const SHOT_OUT = process.argv[2] || '';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.mp4': 'video/mp4',
  '.json': 'application/json',
};

function startServer() {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = (req.url || '/').split('?')[0];
      const rel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
      const fullPath = path.join(DOCS_DIR, rel);
      try {
        const buf = await readFile(fullPath);
        const ext = path.extname(fullPath).toLowerCase();
        res.writeHead(200, { 'content-type': MIME[ext] || 'application/octet-stream' });
        res.end(buf);
      } catch {
        res.writeHead(404);
        res.end('Not Found');
      }
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function waitForJson(url, tries = 40) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 1;
    this.pending = new Map();
    this.consoleErrors = [];
    this.exceptions = [];
    this.httpErrors = [];
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve);
      this.ws.addEventListener('error', reject);
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.exceptions.push(msg.params?.exceptionDetails?.text || 'exception');
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        this.consoleErrors.push(
          (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' '),
        );
      } else if (msg.method === 'Log.entryAdded' && msg.params?.entry?.level === 'error') {
        this.consoleErrors.push(msg.params.entry.text);
      } else if (msg.method === 'Network.responseReceived' && msg.params?.response?.status >= 400) {
        this.httpErrors.push({
          url: msg.params.response.url,
          status: msg.params.response.status,
        });
      }
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.id++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  close() {
    this.ws.close();
  }
}

const { server, port } = await startServer();
const profileDir = await mkdtemp(path.join(tmpdir(), 'quietslip-cdp-'));
const debugPort = 9333 + Math.floor(Math.random() * 400);
const chrome = spawn(
  CHROME,
  [
    '--headless=new',
    `--remote-debugging-port=${debugPort}`,
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--window-size=1280,720',
    `http://127.0.0.1:${port}/`,
  ],
  { stdio: 'ignore' },
);

let client;
try {
  const targets = await waitForJson(`http://127.0.0.1:${debugPort}/json/list`);
  const page = targets.find((t) => t.type === 'page') || targets[0];
  client = new CdpClient(page.webSocketDebuggerUrl);
  await client.send('Page.enable');
  await client.send('Network.enable');
  await client.send('Runtime.enable');
  await client.send('Log.enable');
  await client.send('Emulation.setDeviceMetricsOverride', {
    width: 1280,
    height: 800,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await client.send('Page.navigate', { url: `http://127.0.0.1:${port}/` });

  // Wait until ARM WASM initializes
  let ready = false;
  for (let i = 0; i < 40; i++) {
    const res = await client.send('Runtime.evaluate', {
      expression: `Boolean(document.querySelector('[data-testid="arm-wasm-pill"]'))`,
      returnByValue: true,
    });
    if (res.result?.value) {
      ready = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  if (!ready) throw new Error('ARM WASM pill did not render in headless Chrome');

  const viewports = [
    { width: 1280, height: 800, label: '1280x800' },
    { width: 1440, height: 900, label: '1440x900' },
  ];
  const tabs = ['vault', 'payroll', 'simulator', 'inspector'];
  const report = {};
  for (const vp of viewports) {
    await client.send('Emulation.setDeviceMetricsOverride', {
      width: vp.width,
      height: vp.height,
      deviceScaleFactor: 1,
      mobile: false,
    });
    report[vp.label] = {};
    for (const tab of tabs) {
      await client.send('Runtime.evaluate', {
        expression: `document.querySelector('[data-tab="${tab}"]')?.click();`,
      });
      await new Promise((r) => setTimeout(r, 250));
      const check = await client.send('Runtime.evaluate', {
        expression: `({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          overflowPx: Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
          scrollHeight: document.documentElement.scrollHeight,
          hasOverflow: document.documentElement.scrollWidth > window.innerWidth,
          heading: document.querySelector('h2')?.innerText || '',
          bodyHasContract: document.body.innerText.includes('QuietSlipIntentEscrow.sol'),
          bodyHasMainnetBlock: document.body.innerText.includes(${JSON.stringify(EXPECTED_MAINNET_BLOCK)}),
          bodyHasTestnetBlock: document.body.innerText.includes(${JSON.stringify(EXPECTED_TESTNET_BLOCK)}),
          bodyHasTestCounts: document.body.innerText.includes('33/33') && document.body.innerText.includes('54/54')
        })`,
        returnByValue: true,
      });
      report[vp.label][tab] = check.result.value;
      if (SHOT_OUT && vp.label === '1280x800' && tab === 'inspector') {
        await client.send('Runtime.evaluate', { expression: 'window.scrollTo(0, document.body.scrollHeight);' });
        await new Promise((r) => setTimeout(r, 200));
        const shot = await client.send('Page.captureScreenshot', { format: 'jpeg', quality: 90 });
        await writeFile(SHOT_OUT, Buffer.from(shot.data, 'base64'));
      }
    }
  }

  const allTabChecks = viewports.flatMap((vp) => Object.values(report[vp.label]));
  const out = {
    url: `http://127.0.0.1:${port}/`,
    viewports: viewports.map((v) => v.label),
    expectedMainnetBlock: EXPECTED_MAINNET_BLOCK,
    expectedTestnetBlock: EXPECTED_TESTNET_BLOCK,
    wasmInitialized: ready,
    consoleErrors: client.consoleErrors,
    exceptions: client.exceptions,
    httpErrors: client.httpErrors,
    results: report,
  };
  console.log(JSON.stringify(out, null, 2));
  if (
    client.consoleErrors.length > 0 ||
    client.exceptions.length > 0 ||
    client.httpErrors.length > 0 ||
    allTabChecks.some((t) => t.hasOverflow) ||
    !report['1280x800'].inspector.bodyHasContract ||
    !report['1280x800'].inspector.bodyHasMainnetBlock ||
    !report['1280x800'].inspector.bodyHasTestnetBlock ||
    !report['1280x800'].inspector.bodyHasTestCounts
  ) {
    process.exitCode = 1;
  }
} finally {
  client?.close();
  chrome.kill('SIGTERM');
  server.close();
  await rm(profileDir, { recursive: true, force: true }).catch(() => {});
}
