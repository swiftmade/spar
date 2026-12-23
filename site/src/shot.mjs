// node shot.mjs <url> <out> <w> <h> [scale] [js] [cookieFile] [full]
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
const [url, out, w, h, scale = '1', js = '', cookie = '', full = ''] = process.argv.slice(2);
const port = 9300 + Math.floor(Math.random() * 500);
const chrome = spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${mkdtempSync(process.env.CLAUDE_JOB_DIR + '/tmp/chr-')}`, '--no-first-run', '--hide-scrollbars', 'about:blank'], { stdio: 'ignore' });
let t; for (let i = 0; i < 60 && !t; i++) { await new Promise((r) => setTimeout(r, 150)); t = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).then((l) => l.find((x) => x.type === 'page')).catch(() => null); }
const ws = new WebSocket(t.webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r));
let id = 0; const send = (method, params = {}) => new Promise((res) => { const n = ++id; const f = (e) => { const m = JSON.parse(e.data); if (m.id === n) { ws.removeEventListener('message', f); res(m.result ?? m.error); } }; ws.addEventListener('message', f); ws.send(JSON.stringify({ id: n, method, params })); });
await send('Emulation.setDeviceMetricsOverride', { width: +w, height: +h, deviceScaleFactor: +scale, mobile: false });
if (cookie) { const line = readFileSync(cookie, 'utf8').split('\n').find((l) => l.includes('spar_session')).split('\t'); await send('Network.setCookie', { name: line[5], value: line[6], url: new URL(url).origin }); }
await send('Page.navigate', { url }); await new Promise((r) => setTimeout(r, 2500));
if (js) { const r = await send('Runtime.evaluate', { expression: js, awaitPromise: true, returnByValue: true }); console.log(JSON.stringify(r.result?.value ?? r)); await new Promise((r) => setTimeout(r, 700)); }
const shot = await send('Page.captureScreenshot', { format: out.endsWith('webp') ? 'webp' : 'png', quality: out.endsWith('webp') ? 88 : undefined, captureBeyondViewport: !!full, ...(full ? { clip: { x: 0, y: 0, width: +w, height: (await send('Page.getLayoutMetrics')).cssContentSize.height, scale: 1 } } : {}) });
writeFileSync(out, Buffer.from(shot.data, 'base64')); chrome.kill(); process.exit(0);
