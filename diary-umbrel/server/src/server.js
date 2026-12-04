'use strict';
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');

const PORT = +(process.env.PORT || 3743);
const APP_SECRET = process.env.APP_SECRET || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const MAX_MEDIA = (+(process.env.MAX_MEDIA_MB || 1024)) * 1024 * 1024;
const SESSION_DAYS = 30;
const PUBLIC = path.join(__dirname, '..', 'public');
const SETTING_KEYS = ['theme', 'startTab', 'weekStartsOnMonday', 'backupEnabled', 'notifyHour'];

if (!DATABASE_URL || APP_SECRET.length < 16) {
  console.error('Нужны переменные DATABASE_URL и APP_SECRET (APP_SECRET не короче 16 символов)');
  process.exit(1);
}

const pool = new Pool({ connectionString: DATABASE_URL, max: 5 });
const q = (text, params = []) => pool.query(text, params);

class HttpError extends Error {
  constructor(code, msg) { super(msg); this.code = code; }
}
const bad = msg => new HttpError(400, msg);

/* ---------- Схема БД ---------- */
async function migrate() {
  await q(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    pass_hash TEXT NOT NULL,
    totp_enc TEXT NOT NULL DEFAULT '',
    totp_pending TEXT,
    backup_hash TEXT NOT NULL,
    created BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS docs (
    collection TEXT NOT NULL, id TEXT NOT NULL, data JSONB NOT NULL, updated BIGINT NOT NULL,
    PRIMARY KEY (collection, id))`);
  await q(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value JSONB NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS media (
    id TEXT PRIMARY KEY, date TEXT NOT NULL, kind TEXT NOT NULL, mime TEXT NOT NULL,
    name TEXT, size INT NOT NULL, data BYTEA NOT NULL, created BIGINT NOT NULL)`);
  await q(`CREATE INDEX IF NOT EXISTS media_date ON media (date)`);
  await q(`CREATE TABLE IF NOT EXISTS app_icon (id INT PRIMARY KEY, mime TEXT NOT NULL, data BYTEA NOT NULL)`);
}

/* ---------- Пароли и шифрование ---------- */
const scrypt = (pw, salt) => new Promise((res, rej) =>
  crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? rej(e) : res(k))));
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  const k = await scrypt(pw, salt);
  return `s1$${salt.toString('base64')}$${k.toString('base64')}`;
}
async function checkPw(pw, stored) {
  const [v, sb, kb] = String(stored).split('$');
  if (v !== 's1' || !sb || !kb) return false;
  const k = await scrypt(String(pw), Buffer.from(sb, 'base64'));
  const e = Buffer.from(kb, 'base64');
  return e.length === k.length && crypto.timingSafeEqual(e, k);
}
const encKey = crypto.createHash('sha256').update(APP_SECRET).digest();
function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', encKey, iv);
  const d = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), d].map(b => b.toString('base64')).join('.');
}
function decrypt(s) {
  const [iv, tag, d] = s.split('.').map(x => Buffer.from(x, 'base64'));
  const c = crypto.createDecipheriv('aes-256-gcm', encKey, iv);
  c.setAuthTag(tag);
  return Buffer.concat([c.update(d), c.final()]).toString('utf8');
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

/* ---------- TOTP (RFC 6238), без внешних библиотек ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) {
  let bits = 0, val = 0, out = '';
  for (const b of buf) {
    val = ((val << 8) | b) & 0xffffff;
    bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32dec(str) {
  let bits = 0, val = 0;
  const out = [];
  for (const c of str.replace(/=+$/, '').toUpperCase()) {
    const i = B32.indexOf(c);
    if (i < 0) continue;
    val = ((val << 5) | i) & 0xffffff;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totpAt(secret, counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', b32dec(secret)).update(buf).digest();
  const o = h[h.length - 1] & 15;
  const n = (h.readUInt32BE(o) & 0x7fffffff) % 1000000;
  return String(n).padStart(6, '0');
}
function totpOk(secret, code) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  const t = Math.floor(Date.now() / 1000 / 30);
  return [-1, 0, 1].some(d => totpAt(secret, t + d) === c);
}
const otpauthUri = (user, secret) =>
  `otpauth://totp/${encodeURIComponent('Дневник:' + user)}?secret=${secret}&issuer=Diary&digits=6&period=30`;

/* ---------- Сессии и вход ---------- */
const attempts = new Map();
function locked(k) {
  const a = attempts.get(k);
  if (!a) return false;
  if (a.until && a.until < Date.now()) { attempts.delete(k); return false; }
  return a.n >= 5;
}
function failed(k) {
  const a = attempts.get(k) || { n: 0, until: 0 };
  a.n++;
  if (a.n >= 5) a.until = Date.now() + 15 * 60e3;
  attempts.set(k, a);
}
async function needsSetup() {
  const r = await q(`SELECT 1 FROM users WHERE totp_enc <> '' LIMIT 1`);
  return r.rowCount === 0;
}
function cookieToken(req) {
  const m = /(?:^|;\s*)diary_sid=([^;]+)/.exec(req.headers.cookie || '');
  return m ? m[1] : null;
}
async function currentUser(req) {
  const t = cookieToken(req);
  if (!t) return null;
  const r = await q(`SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = $1 AND s.expires > $2 AND u.totp_enc <> ''`, [sha(t), Date.now()]);
  return r.rows[0] || null;
}
async function openSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await q('DELETE FROM sessions WHERE expires < $1', [Date.now()]);
  await q('INSERT INTO sessions (token_hash, user_id, expires) VALUES ($1, $2, $3)',
    [sha(token), userId, Date.now() + SESSION_DAYS * 864e5]);
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie',
    `diary_sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure}`);
}
async function userRow(id) {
  const r = await q('SELECT * FROM users WHERE id = $1', [id]);
  return r.rows[0];
}

async function setupStart(req, res) {
  if (!(await needsSetup())) throw new HttpError(403, 'Настройка уже выполнена');
  const b = await readJSON(req);
  const username = String(b.username || '').trim();
  const pw = String(b.password || '');
  const bk = String(b.backup || '');
  if (username.length < 3) throw bad('Логин — минимум 3 символа');
  if (pw.length < 10) throw bad('Основной пароль — минимум 10 символов');
  if (bk.length < 12) throw bad('Запасной пароль — минимум 12 символов');
  if (bk === pw) throw bad('Запасной пароль должен отличаться от основного');
  const secret = b32enc(crypto.randomBytes(20));
  await q(`DELETE FROM users WHERE totp_enc = ''`);
  await q(`INSERT INTO users (username, pass_hash, totp_enc, totp_pending, backup_hash, created)
    VALUES ($1, $2, '', $3, $4, $5)`,
    [username, await hashPw(pw), encrypt(secret), await hashPw(bk), Date.now()]);
  return send(res, 200, { secret, otpauth: otpauthUri(username, secret) });
}

async function setupConfirm(req, res) {
  if (!(await needsSetup())) throw new HttpError(403, 'Настройка уже выполнена');
  const b = await readJSON(req);
  const r = await q(`SELECT * FROM users WHERE totp_enc = '' AND totp_pending IS NOT NULL ORDER BY id DESC LIMIT 1`);
  const u = r.rows[0];
  if (!u) throw bad('Сначала задай логин и пароль');
  if (!totpOk(decrypt(u.totp_pending), b.code)) throw new HttpError(401, 'Код не подошёл. Проверь время на телефоне');
  await q('UPDATE users SET totp_enc = totp_pending, totp_pending = NULL WHERE id = $1', [u.id]);
  await openSession(req, res, u.id);
  return send(res, 200, { ok: true });
}

async function login(req, res, useBackup) {
  const b = await readJSON(req);
  const username = String(b.username || '').trim();
  const key = 'login:' + username;
  if (locked(key)) throw new HttpError(429, 'Слишком много попыток. Подожди 15 минут');
  const r = await q(`SELECT * FROM users WHERE username = $1 AND totp_enc <> ''`, [username]);
  const u = r.rows[0];
  let ok = false;
  if (u) {
    if (useBackup) ok = await checkPw(b.backup, u.backup_hash);
    else ok = (await checkPw(b.password, u.pass_hash)) && totpOk(decrypt(u.totp_enc), b.code);
  }
  if (!ok) { failed(key); throw new HttpError(401, 'Неверные данные для входа'); }
  attempts.delete(key);
  await openSession(req, res, u.id);
  return send(res, 200, { ok: true, username: u.username, backupLogin: useBackup });
}

/* ---------- Экспорт и импорт SQL ---------- */
function lit(v) {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'boolean') return v ? 'TRUE' : 'FALSE';
  if (typeof v === 'number' || typeof v === 'bigint') return String(v);
  if (Buffer.isBuffer(v)) return `'\\x${v.toString('hex')}'::bytea`;
  if (typeof v === 'object') return `'${JSON.stringify(v).replace(/'/g, "''")}'::jsonb`;
  const s = String(v).replace(/'/g, "''").replace(/\r/g, "'||chr(13)||'").replace(/\n/g, "'||chr(10)||'");
  return `'${s}'`;
}
const DUMP_TABLES = [
  ['users', ['id', 'username', 'pass_hash', 'totp_enc', 'totp_pending', 'backup_hash', 'created']],
  ['docs', ['collection', 'id', 'data', 'updated']],
  ['settings', ['key', 'value']],
  ['media', ['id', 'date', 'kind', 'mime', 'name', 'size', 'data', 'created']],
  ['app_icon', ['id', 'mime', 'data']],
];
async function dumpSql() {
  let out = '-- diary-export v1\n';
  out += `-- created ${new Date().toISOString()}\n`;
  out += '-- Внимание: файл содержит хеши паролей и зашифрованный ключ 2FA. Восстановление требует тот же APP_SECRET.\n';
  out += 'TRUNCATE users, docs, settings, media, app_icon CASCADE;\n';
  for (const [table, cols] of DUMP_TABLES) {
    const r = await q(`SELECT ${cols.join(', ')} FROM ${table} ORDER BY 1`);
    for (const row of r.rows) {
      out += `INSERT INTO ${table} (${cols.join(', ')}) VALUES (${cols.map(c => lit(row[c])).join(', ')});\n`;
    }
  }
  return out;
}
const SAFE_LINE = /^(INSERT INTO (users|docs|settings|media|app_icon) \(|TRUNCATE users, docs, settings, media, app_icon CASCADE;|--|\s*$)/;
async function importSql(text) {
  if (!text.startsWith('-- diary-export v1')) throw bad('Файл не похож на экспорт дневника');
  for (const line of text.split('\n')) {
    if (!SAFE_LINE.test(line)) throw bad('В файле есть недопустимые команды. Импорт отменён');
  }
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query(text);
    await c.query('COMMIT');
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw bad('Импорт не выполнен: ' + e.message);
  } finally {
    c.release();
  }
}

/* ---------- Иконка приложения ---------- */
async function sendIcon(res) {
  const r = await q('SELECT mime, data FROM app_icon WHERE id = 1');
  if (r.rows[0]) {
    res.writeHead(200, { 'Content-Type': r.rows[0].mime, 'Cache-Control': 'no-cache' });
    return res.end(r.rows[0].data);
  }
  res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'no-cache' });
  res.end(fs.readFileSync(path.join(PUBLIC, 'icon-512.png')));
}

/* ---------- HTTP-утилиты ---------- */
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > limit) { req.destroy(); reject(new HttpError(413, 'Слишком большой файл')); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJSON(req, limit = 1e6) {
  const b = await readBody(req, limit);
  if (!b.length) return {};
  try { return JSON.parse(b.toString('utf8')); } catch { throw bad('Некорректные данные'); }
}
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}
const MIME = { '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml',
  '.json': 'application/json', '.js': 'text/javascript', '.webmanifest': 'application/manifest+json' };
function serveStatic(res, p) {
  if (p === '/') p = '/index.html';
  const file = path.normalize(path.join(PUBLIC, p));
  if (!file.startsWith(PUBLIC)) { res.writeHead(403).end(); return; }
  fs.readFile(file, (e, buf) => {
    if (e) { res.writeHead(404).end('Not found'); return; }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(buf);
  });
}

/* ---------- Маршруты API ---------- */
async function handle(req, res, url) {
  const p = url.pathname, m = req.method;
  if (m !== 'GET' && !sameOrigin(req)) throw new HttpError(403, 'Запрос с другого сайта запрещён');

  if (p === '/api/health') return send(res, 200, { ok: true });
  if (p === '/api/auth/status' && m === 'GET') {
    const u = await currentUser(req);
    return send(res, 200, { setup: await needsSetup(), user: u ? u.username : null });
  }
  if (p === '/api/setup' && m === 'POST') return setupStart(req, res);
  if (p === '/api/setup/confirm' && m === 'POST') return setupConfirm(req, res);
  if (p === '/api/login' && m === 'POST') return login(req, res, false);
  if (p === '/api/login/backup' && m === 'POST') return login(req, res, true);
  if (p === '/api/logout' && m === 'POST') {
    const t = cookieToken(req);
    if (t) await q('DELETE FROM sessions WHERE token_hash = $1', [sha(t)]);
    res.setHeader('Set-Cookie', 'diary_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return send(res, 200, { ok: true });
  }

  if (p === '/api/icon' && m === 'GET') return sendIcon(res);

  const user = await currentUser(req);
  if (!user) throw new HttpError(401, 'Нужен вход');

  if (p === '/api/icon' && m === 'POST') {
    const data = await readBody(req, 2 * 1024 * 1024);
    if (data.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') throw bad('Нужен PNG-файл');
    await q(`INSERT INTO app_icon (id, mime, data) VALUES (1, 'image/png', $1)
      ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data`, [data]);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/icon' && m === 'DELETE') {
    await q('DELETE FROM app_icon WHERE id = 1');
    return send(res, 200, { ok: true });
  }

  if (p === '/api/state') {
    if (m === 'GET') {
      const r = await q(`SELECT data FROM docs WHERE collection = 'state' AND id = 'main'`);
      return send(res, 200, r.rows[0] ? r.rows[0].data : {});
    }
    if (m === 'PUT') {
      const body = await readJSON(req, 50 * 1024 * 1024);
      await q(`INSERT INTO docs (collection, id, data, updated) VALUES ('state', 'main', $1, $2)
        ON CONFLICT (collection, id) DO UPDATE SET data = EXCLUDED.data, updated = EXCLUDED.updated`,
        [body, Date.now()]);
      return send(res, 200, { ok: true });
    }
  }

  if (p === '/api/settings') {
    if (m === 'GET') {
      const r = await q('SELECT key, value FROM settings');
      return send(res, 200, Object.fromEntries(r.rows.map(x => [x.key, x.value])));
    }
    if (m === 'PUT') {
      const body = await readJSON(req);
      for (const k of Object.keys(body)) {
        if (!SETTING_KEYS.includes(k)) continue;
        await q(`INSERT INTO settings (key, value) VALUES ($1, $2)
          ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [k, JSON.stringify(body[k])]);
      }
      return send(res, 200, { ok: true });
    }
  }

  if (p === '/api/db/status' && m === 'GET') {
    const r = await q('SELECT version() AS v, current_database() AS db');
    return send(res, 200, { connected: true, server: r.rows[0].v.split(' ').slice(0, 2).join(' '), database: r.rows[0].db });
  }
  if (p === '/api/db/export' && m === 'GET') {
    const sql = await dumpSql();
    const name = `diary-${new Date().toISOString().slice(0, 10)}.sql`;
    res.writeHead(200, { 'Content-Type': 'application/sql; charset=utf-8',
      'Content-Disposition': `attachment; filename="${name}"`, 'Cache-Control': 'no-store' });
    return res.end(sql);
  }
  if (p === '/api/db/import' && m === 'POST') {
    const text = (await readBody(req, 200 * 1024 * 1024)).toString('utf8');
    await importSql(text);
    return send(res, 200, { ok: true, message: 'Импорт выполнен. Войди заново.' });
  }

  if (p === '/api/2fa/start' && m === 'POST') {
    const b = await readJSON(req);
    const u = await userRow(user.id);
    if (!(await checkPw(b.password, u.pass_hash))) throw new HttpError(401, 'Неверный пароль');
    const secret = b32enc(crypto.randomBytes(20));
    await q('UPDATE users SET totp_pending = $1 WHERE id = $2', [encrypt(secret), user.id]);
    return send(res, 200, { secret, otpauth: otpauthUri(user.username, secret) });
  }
  if (p === '/api/2fa/confirm' && m === 'POST') {
    const b = await readJSON(req);
    const u = await userRow(user.id);
    if (!u.totp_pending) throw bad('Сначала запусти смену 2FA');
    if (!totpOk(decrypt(u.totp_pending), b.code)) throw new HttpError(401, 'Код не подошёл');
    await q('UPDATE users SET totp_enc = totp_pending, totp_pending = NULL WHERE id = $1', [user.id]);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/account/password' && m === 'POST') {
    const b = await readJSON(req);
    const u = await userRow(user.id);
    if (!(await checkPw(b.password, u.pass_hash))) throw new HttpError(401, 'Неверный текущий пароль');
    if (String(b.newPassword || '').length < 10) throw bad('Новый пароль — минимум 10 символов');
    await q('UPDATE users SET pass_hash = $1 WHERE id = $2', [await hashPw(b.newPassword), user.id]);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/account/backup' && m === 'POST') {
    const b = await readJSON(req);
    const u = await userRow(user.id);
    if (!(await checkPw(b.password, u.pass_hash))) throw new HttpError(401, 'Неверный пароль');
    if (String(b.backup || '').length < 12) throw bad('Запасной пароль — минимум 12 символов');
    if (b.backup === b.password) throw bad('Запасной пароль должен отличаться от основного');
    await q('UPDATE users SET backup_hash = $1 WHERE id = $2', [await hashPw(b.backup), user.id]);
    return send(res, 200, { ok: true });
  }

  if (p === '/api/media' && m === 'GET') {
    const date = url.searchParams.get('date');
    const cols = 'id, date, kind, mime, name, size, created';
    const r = date
      ? await q(`SELECT ${cols} FROM media WHERE date = $1 ORDER BY created`, [date])
      : await q(`SELECT ${cols} FROM media ORDER BY created`);
    return send(res, 200, r.rows);
  }
  if (p === '/api/media' && m === 'POST') {
    const mime = String(req.headers['content-type'] || '').split(';')[0];
    if (!/^(image|video)\//.test(mime)) throw bad('Нужен файл фото или видео');
    const date = url.searchParams.get('date') || '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw bad('Некорректная дата');
    const kind = mime.startsWith('video/') ? 'v' : 'p';
    const name = (url.searchParams.get('name') || '').slice(0, 200);
    const data = await readBody(req, MAX_MEDIA);
    const id = crypto.randomBytes(12).toString('hex');
    await q(`INSERT INTO media (id, date, kind, mime, name, size, data, created)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, [id, date, kind, mime, name, data.length, data, Date.now()]);
    return send(res, 200, { id, kind, size: data.length });
  }
  const mm = /^\/api\/media\/([a-f0-9]{24})$/.exec(p);
  if (mm) {
    const id = mm[1];
    if (m === 'DELETE') {
      await q('DELETE FROM media WHERE id = $1', [id]);
      return send(res, 200, { ok: true });
    }
    if (m === 'GET') {
      const meta = await q('SELECT mime, size FROM media WHERE id = $1', [id]);
      if (!meta.rows[0]) throw new HttpError(404, 'Не найдено');
      const size = meta.rows[0].size;
      let start = 0, end = size - 1, status = 200;
      const rg = req.headers.range && /bytes=(\d*)-(\d*)/.exec(req.headers.range);
      if (rg) {
        if (rg[1] === '') start = Math.max(0, size - (+rg[2]));
        else { start = +rg[1]; end = rg[2] ? Math.min(+rg[2], size - 1) : size - 1; }
        if (start > end || start >= size) { res.writeHead(416, { 'Content-Range': `bytes */${size}` }).end(); return; }
        status = 206;
      }
      const len = end - start + 1;
      const chunk = (await q('SELECT substring(data FROM $2 FOR $3) AS c FROM media WHERE id = $1',
        [id, start + 1, len])).rows[0].c;
      const headers = { 'Content-Type': meta.rows[0].mime, 'Content-Length': len,
        'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=3600' };
      if (status === 206) headers['Content-Range'] = `bytes ${start}-${end}/${size}`;
      res.writeHead(status, headers);
      return res.end(chunk);
    }
  }

  return send(res, 404, { error: 'Не найдено' });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) return await handle(req, res, url);
    if (req.method !== 'GET') { res.writeHead(405).end(); return; }
    return serveStatic(res, url.pathname);
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.code, { error: e.message });
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: 'Внутренняя ошибка сервера' });
  }
});

migrate()
  .then(() => server.listen(PORT, () => console.log(`Дневник слушает порт ${PORT}`)))
  .catch(e => { console.error('Не удалось подключиться к базе:', e.message); process.exit(1); });
