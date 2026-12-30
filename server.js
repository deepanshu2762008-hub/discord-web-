'use strict';

/**
 * Soulmates Hub™ — Ratings & Reviews backend
 * Zero-dependency Node.js server (built-in http + node:sqlite).
 * Serves index.html and JSON APIs for public reviews + admin moderation.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT = __dirname;

// ---------------------------------------------------------------------------
//  Environment (.env is gitignored — never commit secrets)
// ---------------------------------------------------------------------------
(function loadDotEnv() {
  try {
    const envPath = path.join(ROOT, '.env');
    if (!fs.existsSync(envPath)) return;
    for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (!m) continue;
      // PORT=0 may be pre-set by the host environment; let .env define the real port.
      const canOverride = m[1] === 'PORT' && (process.env.PORT === '0' || process.env.PORT === '');
      if (m[1] in process.env && !canOverride) continue;
      let v = m[2];
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      process.env[m[1]] = v;
    }
  } catch {
    /* ignore bad .env */
  }
})();

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const ADMIN_KEY = String(process.env.ADMIN_PASSWORD || '');
const IP_SALT = String(process.env.IP_SALT || 'soulmates-hub-ip-salt');

// ---------------------------------------------------------------------------
//  Database (SQLite file — persistent storage, not localStorage)
// ---------------------------------------------------------------------------
const DATA_DIR = path.join(ROOT, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'reviews.db'));

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS reviews (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL DEFAULT 'Anonymous',
    rating       INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
    review       TEXT    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    visitor_id   TEXT    NOT NULL UNIQUE,
    ip_hash      TEXT    NOT NULL,
    created_at   TEXT    NOT NULL,
    moderated_at TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_reviews_status ON reviews (status);
  CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews (created_at);
`);

// ---------------------------------------------------------------------------
//  Helpers
// ---------------------------------------------------------------------------
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data:",
    "connect-src 'self'",
    "base-uri 'self'",
    "form-action 'self'"
  ].join('; ')
};

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
    ...extraHeaders
  });
  res.end(body);
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  const ip = (typeof fwd === 'string' && fwd.trim()) ? fwd.split(',')[0].trim() : (req.socket.remoteAddress || 'unknown');
  return ip;
}

function hashIp(ip) {
  return crypto.createHash('sha256').update(`${ip}|${IP_SALT}`).digest('hex');
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// Simple in-memory sliding-window rate limiter (per key)
const rateBuckets = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  let bucket = rateBuckets.get(key);
  if (!bucket) {
    bucket = [];
    rateBuckets.set(key, bucket);
  }
  while (bucket.length && bucket[0] <= now - windowMs) bucket.shift();
  if (bucket.length >= limit) {
    const retryAfter = Math.max(1, Math.ceil((bucket[0] + windowMs - now) / 1000));
    return { ok: false, retryAfter };
  }
  bucket.push(now);
  return { ok: true };
}

// Prune stale rate-limit entries
setInterval(() => {
  const cutoff = Date.now() - 60 * 60 * 1000;
  for (const [k, bucket] of rateBuckets) {
    while (bucket.length && bucket[0] < cutoff) bucket.shift();
    if (!bucket.length) rateBuckets.delete(k);
  }
}, 10 * 60 * 1000).unref();

// Read a JSON body with a strict size limit
function readJsonBody(req, maxBytes = 16 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    let aborted = false;
    req.on('data', (chunk) => {
      if (aborted) return;
      size += chunk.length;
      if (size > maxBytes) {
        aborted = true;
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (aborted) return;
      if (!chunks.length) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
      }
    });
    req.on('error', () => reject(Object.assign(new Error('Request failed'), { status: 400 })));
  });
}

// Strip control characters, HTML tags and collapse whitespace
function sanitizeText(input, maxLen) {
  if (typeof input !== 'string') return '';
  let s = input.normalize('NFKC');
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  s = s.replace(/<[^>]*>/g, ' ');
  s = s.replace(/[<>]/g, '');
  s = s.replace(/\s+/g, ' ').trim();
  if (s.length > maxLen) s = s.slice(0, maxLen).trim();
  return s;
}

function computeStats(status) {
  const where = status ? 'WHERE status = ?' : '';
  const stmt = db.prepare(`
    SELECT
      COUNT(*) AS total,
      COALESCE(AVG(rating), 0) AS average,
      SUM(CASE WHEN rating = 5 THEN 1 ELSE 0 END) AS r5,
      SUM(CASE WHEN rating = 4 THEN 1 ELSE 0 END) AS r4,
      SUM(CASE WHEN rating = 3 THEN 1 ELSE 0 END) AS r3,
      SUM(CASE WHEN rating = 2 THEN 1 ELSE 0 END) AS r2,
      SUM(CASE WHEN rating = 1 THEN 1 ELSE 0 END) AS r1
    FROM reviews ${where}
  `);
  const row = status ? stmt.get(status) : stmt.get();
  const total = Number(row.total) || 0;
  const average = total ? Number(Number(row.average).toFixed(2)) : 0;
  const breakdown = [5, 4, 3, 2, 1].map((stars) => {
    const count = Number(row['r' + stars]) || 0;
    return {
      stars,
      count,
      percent: total ? Math.round((count / total) * 1000) / 10 : 0
    };
  });
  return { total, average, breakdown };
}

function isValidRating(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 5;
}

// ---------------------------------------------------------------------------
//  Request handlers
// ---------------------------------------------------------------------------
async function handlePublicReviews(req, res, url) {
  if (req.method === 'GET') {
    const limitRaw = Number(url.searchParams.get('limit') || 6);
    const offsetRaw = Number(url.searchParams.get('offset') || 0);
    const limit = Number.isFinite(limitRaw) ? Math.min(24, Math.max(1, Math.floor(limitRaw))) : 6;
    const offset = Number.isFinite(offsetRaw) ? Math.min(100000, Math.max(0, Math.floor(offsetRaw))) : 0;

    const stats = computeStats('approved');
    const rows = db.prepare(`
      SELECT id, name, rating, review, created_at
      FROM reviews
      WHERE status = 'approved'
      ORDER BY datetime(created_at) DESC, id DESC
      LIMIT ? OFFSET ?
    `).all(limit, offset);

    const reviews = rows.map((r) => ({
      id: Number(r.id),
      name: r.name,
      rating: Number(r.rating),
      review: r.review,
      created_at: r.created_at
    }));

    return sendJson(res, 200, {
      stats,
      reviews,
      limit,
      offset,
      total: stats.total,
      hasMore: offset + reviews.length < stats.total
    });
  }

  if (req.method === 'POST') {
    const ip = clientIp(req);
    const rl = rateLimit(`submit:${ip}`, 6, 10 * 60 * 1000);
    if (!rl.ok) {
      return sendJson(res, 429, { error: 'Too many submissions. Please try again later.' }, { 'Retry-After': String(rl.retryAfter) });
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, err.status || 400, { error: err.status === 413 ? 'Request is too large.' : 'Invalid request body.' });
    }

    // Honeypot trap: silently accept (do not store) so bots think they succeeded
    if (typeof body.website === 'string' && body.website.trim() !== '') {
      return sendJson(res, 201, { message: 'Thanks! Your review was submitted.' });
    }

    const rating = body.rating;
    if (!isValidRating(rating)) {
      return sendJson(res, 400, { error: 'Please select a star rating from 1 to 5.' });
    }

    const review = sanitizeText(body.review, 1000);
    if (review.length < 3) {
      return sendJson(res, 400, { error: 'Please write a review of at least 3 characters.' });
    }

    const rawName = sanitizeText(body.name, 40);
    const name = rawName || 'Anonymous';

    // Visitor identity via HttpOnly cookie (server-issued)
    const cookies = parseCookies(req);
    let visitorId = typeof cookies.sm_vid === 'string' && /^[a-f0-9]{32}$/.test(cookies.sm_vid) ? cookies.sm_vid : '';
    const isNewVisitor = !visitorId;
    if (!visitorId) visitorId = crypto.randomBytes(16).toString('hex');

    const setCookie = isNewVisitor
      ? {
          'Set-Cookie': `sm_vid=${visitorId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000${
            req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''
          }`
        }
      : {};

    // Duplicate vote prevention (identity based)
    const existing = db.prepare('SELECT id, status FROM reviews WHERE visitor_id = ?').get(visitorId);
    if (existing) {
      return sendJson(res, 409, { error: 'You have already submitted a review from this browser.' }, setCookie);
    }

    const createdAt = new Date().toISOString();
    try {
      const info = db.prepare(`
        INSERT INTO reviews (name, rating, review, status, visitor_id, ip_hash, created_at)
        VALUES (?, ?, ?, 'pending', ?, ?, ?)
      `).run(name, rating, review, visitorId, hashIp(ip), createdAt);

      return sendJson(res, 201, {
        message: 'Thanks! Your review was submitted and is awaiting approval.',
        review: { id: Number(info.lastInsertRowid), status: 'pending' }
      }, setCookie);
    } catch (err) {
      if (String(err.message || '').includes('UNIQUE')) {
        return sendJson(res, 409, { error: 'You have already submitted a review from this browser.' }, setCookie);
      }
      console.error('Review insert failed:', err);
      return sendJson(res, 500, { error: 'Could not save your review. Please try again.' });
    }
  }

  res.writeHead(405, { Allow: 'GET, POST', ...SECURITY_HEADERS });
  res.end('Method Not Allowed');
}

function requireAdmin(req, res) {
  if (ADMIN_KEY.length < 8) {
    sendJson(res, 503, { error: 'Admin dashboard is not configured. Set ADMIN_PASSWORD in .env.' });
    return false;
  }
  const provided = req.headers['x-admin-key'];
  if (typeof provided !== 'string' || !safeEqual(provided, ADMIN_KEY)) {
    sendJson(res, 401, { error: 'Unauthorized.' });
    return false;
  }
  return true;
}

async function handleAdmin(req, res, url) {
  const pathname = url.pathname;

  if (pathname === '/api/admin/login' && req.method === 'POST') {
    const ip = clientIp(req);
    const rl = rateLimit(`admin-login:${ip}`, 8, 15 * 60 * 1000);
    if (!rl.ok) {
      return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, { 'Retry-After': String(rl.retryAfter) });
    }
    if (ADMIN_KEY.length < 8) {
      return sendJson(res, 503, { error: 'Admin dashboard is not configured. Set ADMIN_PASSWORD in .env.' });
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, err.status || 400, { error: 'Invalid request body.' });
    }
    if (typeof body.password !== 'string' || !safeEqual(body.password, ADMIN_KEY)) {
      return sendJson(res, 401, { error: 'Incorrect password.' });
    }
    return sendJson(res, 200, { ok: true });
  }

  if (!requireAdmin(req, res)) return;

  if (pathname === '/api/admin/reviews' && req.method === 'GET') {
    const status = String(url.searchParams.get('status') || 'all');
    const valid = ['all', 'pending', 'approved', 'rejected'];
    const filter = valid.includes(status) ? status : 'all';

    const rows = filter === 'all'
      ? db.prepare('SELECT id, name, rating, review, status, created_at, moderated_at FROM reviews ORDER BY datetime(created_at) DESC, id DESC LIMIT 500').all()
      : db.prepare('SELECT id, name, rating, review, status, created_at, moderated_at FROM reviews WHERE status = ? ORDER BY datetime(created_at) DESC, id DESC LIMIT 500').all(filter);

    const reviews = rows.map((r) => ({
      id: Number(r.id),
      name: r.name,
      rating: Number(r.rating),
      review: r.review,
      status: r.status,
      created_at: r.created_at,
      moderated_at: r.moderated_at || null
    }));

    const counts = { total: 0, pending: 0, approved: 0, rejected: 0 };
    for (const row of db.prepare('SELECT status, COUNT(*) AS c FROM reviews GROUP BY status').all()) {
      counts[row.status] = Number(row.c);
      counts.total += Number(row.c);
    }

    return sendJson(res, 200, {
      reviews,
      counts,
      statsAll: computeStats(null),
      statsApproved: computeStats('approved')
    });
  }

  const statusMatch = pathname.match(/^\/api\/admin\/reviews\/(\d+)$/);
  if (statusMatch) {
    const id = Number(statusMatch[1]);

    if (req.method === 'PATCH') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.status || 400, { error: 'Invalid request body.' });
      }
      const newStatus = body.status;
      if (!['pending', 'approved', 'rejected'].includes(newStatus)) {
        return sendJson(res, 400, { error: 'Invalid status.' });
      }
      const info = db.prepare('UPDATE reviews SET status = ?, moderated_at = ? WHERE id = ?')
        .run(newStatus, new Date().toISOString(), id);
      if (!info.changes) return sendJson(res, 404, { error: 'Review not found.' });
      return sendJson(res, 200, { ok: true, id, status: newStatus });
    }

    if (req.method === 'DELETE') {
      const info = db.prepare('DELETE FROM reviews WHERE id = ?').run(id);
      if (!info.changes) return sendJson(res, 404, { error: 'Review not found.' });
      return sendJson(res, 200, { ok: true, id });
    }

    res.writeHead(405, { Allow: 'PATCH, DELETE', ...SECURITY_HEADERS });
    return res.end('Method Not Allowed');
  }

  return sendJson(res, 404, { error: 'Not found.' });
}

function serveIndex(res) {
  try {
    const html = fs.readFileSync(path.join(ROOT, 'index.html'));
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-cache',
      ...SECURITY_HEADERS
    });
    res.end(html);
  } catch (err) {
    console.error('Could not read index.html:', err);
    res.writeHead(500, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Server error.');
  }
}

// ---------------------------------------------------------------------------
//  HTTP server
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  } catch {
    res.writeHead(400, SECURITY_HEADERS);
    return res.end('Bad request');
  }

  try {
    if (url.pathname === '/' || url.pathname === '/index.html') {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD', ...SECURITY_HEADERS });
        return res.end('Method Not Allowed');
      }
      return serveIndex(res);
    }

    if (url.pathname === '/favicon.ico') {
      res.writeHead(204, SECURITY_HEADERS);
      return res.end();
    }

    if (url.pathname === '/api/reviews') {
      return handlePublicReviews(req, res, url);
    }

    if (url.pathname.startsWith('/api/admin/')) {
      return await handleAdmin(req, res, url);
    }

    // Never serve source, env or database files. Only index.html is public.
    sendJson(res, 404, { error: 'Not found.' });
  } catch (err) {
    console.error('Unhandled request error:', err);
    if (!res.headersSent) sendJson(res, 500, { error: 'Server error.' });
    else res.end();
  }
});

server.on('error', (err) => {
  console.error('Server failed to start:', err.message);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  console.log(`Soulmates Hub is running at http://${HOST}:${PORT}`);
  console.log(`Admin dashboard: http://${HOST}:${PORT}/?admin=1`);
  console.log(ADMIN_KEY.length >= 8 ? 'Admin password: configured' : 'Admin password: NOT configured (set ADMIN_PASSWORD in .env)');
  console.log(`Database: ${path.join(DATA_DIR, 'reviews.db')}`);
});
