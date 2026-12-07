// Private two-person chat. Password + two-user limit enforced on the SERVER.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PASSWORD = process.env.CHAT_PASSWORD || '0403';
const RESET_KEY = process.env.RESET_KEY || '';           // optional: lets you free the two seats
const TTL = 48 * 60 * 60 * 1000;                          // 48 hours
const MAX_LEN = 2000;
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PORT = process.env.PORT || 3000;

let db = { users: [], messages: [] };                     // users: [{h: sha256(token)}]
try { db = JSON.parse(fs.readFileSync(DATA, 'utf8')); } catch {}
let saveT = null;
const save = () => { clearTimeout(saveT); saveT = setTimeout(() => fs.writeFile(DATA, JSON.stringify(db), () => {}), 300); };
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const safeEq = (a, b) => { const x = Buffer.from(sha(a)), y = Buffer.from(sha(b)); return crypto.timingSafeEqual(x, y); };
const userOf = token => { if (!token) return -1; const h = sha(token); return db.users.findIndex(u => u.h === h); };
const live = () => { const c = Date.now() - TTL; return db.messages.filter(m => m.ts > c); };

// brute-force protection: 5 wrong tries per IP -> 15 min lock; 30 wrong tries overall -> 15 min lock
const fails = new Map(); let gFails = 0, gUntil = 0;
const ipOf = req => (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
setInterval(() => { gFails = 0; fails.clear(); }, 15 * 60 * 1000);

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
const server = http.createServer((req, res) => {
  const hdr = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' };
  const json = (code, obj) => { res.writeHead(code, { ...hdr, 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };

  if (req.method === 'GET' && (req.url === '/' || req.url.startsWith('/?'))) {
    res.writeHead(200, { ...hdr, 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' }); return res.end(html);
  }
  if (req.method === 'GET' && req.url === '/robots.txt') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('User-agent: *\nDisallow: /'); }
  if (req.method === 'GET' && req.url === '/health') return json(200, { ok: true });

  if (req.method === 'POST' && req.url === '/api/login') {
    let body = ''; req.on('data', c => { body += c; if (body.length > 1024) req.destroy(); });
    req.on('end', () => {
      let b; try { b = JSON.parse(body); } catch { return json(400, { error: 'Bad request' }); }
      const ip = ipOf(req), f = fails.get(ip) || { n: 0 };
      if (Date.now() < gUntil || f.n >= 5) return json(429, { error: 'Too many attempts. Try again in 15 minutes.' });
      const existing = userOf(b.token);
      if (existing >= 0) return json(200, { token: b.token, slot: existing + 1 });   // returning device
      if (typeof b.password !== 'string' || !safeEq(b.password, PASSWORD)) {
        f.n++; fails.set(ip, f); if (++gFails >= 30) gUntil = Date.now() + 15 * 60 * 1000;
        return json(401, { error: 'Wrong password' });
      }
      if (db.users.length >= 2) return json(403, { error: 'This chat already has its two people.' });
      const token = crypto.randomBytes(32).toString('hex');
      db.users.push({ h: sha(token) }); save();
      json(200, { token, slot: db.users.length });
    });
    return;
  }
  if (req.method === 'POST' && req.url.startsWith('/api/reset') && RESET_KEY) {
    const k = new URL(req.url, 'http://x').searchParams.get('key') || '';
    if (!safeEq(k, RESET_KEY)) return json(401, { error: 'no' });
    db.users = []; save(); return json(200, { ok: true, note: 'Seats freed' });
  }
  json(404, { error: 'Not found' });
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 8 * 1024 });
const send = (ws, o) => ws.readyState === 1 && ws.send(JSON.stringify(o));
const broadcast = o => wss.clients.forEach(c => c.slot && send(c, o));
const presence = () => broadcast({ type: 'presence', online: [...new Set([...wss.clients].filter(c => c.slot).map(c => c.slot))] });

wss.on('connection', ws => {
  ws.slot = 0; ws.times = [];
  const kill = setTimeout(() => { if (!ws.slot) ws.close(); }, 10000);           // must auth fast
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (!m || typeof m !== 'object') return;
    if (!ws.slot) {
      const i = userOf(m.token); if (m.type !== 'auth' || i < 0) { send(ws, { type: 'denied' }); return ws.close(); }
      clearTimeout(kill); ws.slot = i + 1;
      send(ws, { type: 'ready', me: ws.slot, ttl: TTL, messages: live() }); return presence();
    }
    if (m.type === 'send' && typeof m.text === 'string') {                         // text only
      const text = m.text.trim().slice(0, MAX_LEN); if (!text) return;
      const now = Date.now(); ws.times = ws.times.filter(t => now - t < 10000);
      if (ws.times.length >= 15) return; ws.times.push(now);                       // flood limit
      const msg = { id: crypto.randomBytes(6).toString('hex'), from: ws.slot, text, ts: now };
      db.messages.push(msg); save(); broadcast({ type: 'msg', msg });
    }
  });
  ws.on('close', () => { clearTimeout(kill); if (ws.slot) presence(); });
});

// permanent deletion of anything older than 48h
setInterval(() => {
  const before = db.messages.length; db.messages = live();
  if (db.messages.length !== before) { save(); broadcast({ type: 'purge', cutoff: Date.now() - TTL }); }
}, 60 * 1000);

server.listen(PORT, () => console.log('Private chat on :' + PORT));
