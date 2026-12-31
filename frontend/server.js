'use strict';
// Static file server + reverse proxy for /api (no dependencies). Browsers only ever talk to this origin.
const http = require('http');
const fs = require('fs');
const path = require('path');

const PUBLIC = path.join(__dirname, 'public');
const API = new URL(process.env.API_URL || 'http://api:8481');
const PORT = parseInt(process.env.UI_PORT || '8480', 10);
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json' };
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

http.createServer((req, res) => {
  const sec = { 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' };
  if (req.url === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
  if (req.url.startsWith('/api/')) {
    const p = http.request({ host: API.hostname, port: API.port, path: req.url, method: req.method, timeout: 300000,
      headers: { ...req.headers, host: API.host, 'x-forwarded-for': req.socket.remoteAddress } }, (r) => {
      res.writeHead(r.statusCode, { ...r.headers, ...sec }); r.pipe(res);
    });
    p.on('error', () => { if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'application/json' }); res.end('{"error":"api unavailable"}'); });
    return req.pipe(p);
  }
  let f;
  try { f = path.normalize(decodeURIComponent(req.url.split('?')[0])).replace(/^(\.\.[/\\])+/, ''); }
  catch { res.writeHead(400, { 'Content-Type': 'text/plain', ...sec }); return res.end('bad request'); }     // malformed %-escape: must never throw out of the handler
  if (f === '/' || f === '\\') f = '/index.html';
  if (f.includes('\0')) { res.writeHead(400, { 'Content-Type': 'text/plain', ...sec }); return res.end('bad request'); }
  const full = path.join(PUBLIC, f);
  if (full !== PUBLIC && !full.startsWith(PUBLIC + path.sep)) { res.writeHead(403); return res.end(); }
  fs.readFile(full, (e, data) => {
    if (e) { res.writeHead(404, { 'Content-Type': 'text/plain', ...sec }); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(full)] || 'application/octet-stream', 'Cache-Control': 'no-cache', ...sec });
    res.end(data);
  });
}).listen(PORT, '0.0.0.0', () => console.log('siem-ui on :' + PORT));
process.on('uncaughtException', (e) => console.error('uncaught:', e && e.message));      // last-resort: one bad request must not take the console down
