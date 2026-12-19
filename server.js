// Fils Pay: a Stripe-style payment platform demo (simulated money only).
// Zero dependencies. Run: node server.js   then open http://localhost:4242
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const createPlatform = require('./public/core.js');

const PORT = Number(process.env.PORT || 4242);
const DATA_FILE = path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

const platform = createPlatform({
  load: () => (fs.existsSync(DATA_FILE) ? JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) : null),
  save: (db) => fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)),
  sha256: (s) => crypto.createHash('sha256').update(s).digest('hex'),
  randomString: (n) => crypto.randomBytes(n).toString('base64url').slice(0, n),
  hmacHex: async (key, msg) => crypto.createHmac('sha256', key).update(msg).digest('hex'),
  fetch: (...a) => fetch(...a),
  checkoutUrl: (id, secret) => `http://localhost:${PORT}/checkout.html?pi=${id}&secret=${encodeURIComponent(secret)}`,
  settlementSeconds: process.env.SETTLEMENT_SECONDS || 60,
});

// Only trust X-Forwarded-For behind your own proxy (TRUST_PROXY=1); otherwise attackers could spoof it to dodge IP velocity rules.
function clientIp(req) { const xff = process.env.TRUST_PROXY ? req.headers['x-forwarded-for'] : ''; return String(xff || req.socket.remoteAddress || '').split(',')[0].trim(); }

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) { reject(new Error('too_large')); req.destroy(); } });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { reject(new Error('invalid_json')); }
    });
  });
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };
function serveStatic(res, file) {
  const fp = path.join(PUBLIC_DIR, file);
  if (!fp.startsWith(PUBLIC_DIR) || !fs.existsSync(fp)) { res.writeHead(404); return res.end('Not found'); }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream' });
  fs.createReadStream(fp).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname;
  if (req.method === 'GET') {
    if (pathname === '/') return serveStatic(res, 'index.html');
    if (pathname === '/admin') return serveStatic(res, 'admin.html');
    // Tells the pages to call this server instead of running the platform in the browser.
    if (pathname === '/config.js') { res.writeHead(200, { 'Content-Type': 'text/javascript' }); return res.end('window.FILS_SERVER_MODE = true;'); }
    if (/^\/[\w-]+\.(css|js|html)$/.test(pathname)) return serveStatic(res, pathname.slice(1));
  }
  let body = {};
  if (req.method === 'POST') {
    try { body = await readBody(req); } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: { type: 'invalid_request_error', code: e.message, message: 'Body must be JSON under 1 MB' } }));
    }
  }
  const out = await platform.handle({ method: req.method, pathname, query: url.searchParams, headers: req.headers, body, ip: clientIp(req) });
  res.writeHead(out.status, { 'Content-Type': 'application/json', ...out.headers });
  res.end(JSON.stringify(out.body, null, 2));
});

if (require.main === module) {
  platform.flush();
  server.listen(PORT, () => {
    console.log(`Fils Pay demo running at http://localhost:${PORT}`);
    console.log(`  Merchant dashboard: http://localhost:${PORT}/`);
    console.log(`  Platform admin:     http://localhost:${PORT}/admin  (admin token is in data.json -> admin_token)`);
  });
}
module.exports = { server, platform };
