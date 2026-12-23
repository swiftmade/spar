// node render.mjs <spec json: [{obj,w,h,dot,out,raw}]>
import { spawn } from 'node:child_process'; import { writeFileSync, mkdtempSync } from 'node:fs';
const jobs = JSON.parse(process.argv[2]); const port = 9900 + Math.floor(Math.random() * 90);
const ch = spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${mkdtempSync(process.env.CLAUDE_JOB_DIR + '/tmp/chr-')}`, '--no-first-run', '--use-angle=metal', '--enable-gpu', new URL('objects.html', import.meta.url).href], { stdio: 'ignore' });
let t; for (let i = 0; i < 80 && !t; i++) { await new Promise((r) => setTimeout(r, 150)); t = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).then((l) => l.find((x) => x.type === 'page' && x.url.includes('objects'))).catch(() => null); }
const ws = new WebSocket(t.webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r)); let id = 0;
const send = (method, params = {}) => new Promise((res) => { const n = ++id; ws.addEventListener('message', function f(e) { const m = JSON.parse(e.data); if (m.id === n) { ws.removeEventListener('message', f); res(m.result ?? m.error); } }); ws.send(JSON.stringify({ id: n, method, params })); });
for (const j of jobs) { const s = Date.now(); const r = await send('Runtime.evaluate', { expression: `print(${j.obj},${j.w},${j.h},${j.dot ?? 7},${!!j.raw})`, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails || !r.result?.value) { console.log(JSON.stringify(r).slice(0, 900)); break; } writeFileSync(j.out, Buffer.from(r.result.value, 'base64')); console.log(j.out, Date.now() - s, 'ms'); }
ch.kill(); process.exit(0);
