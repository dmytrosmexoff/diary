'use strict';
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const mysql = require('mysql2/promise');

const PORT = +(process.env.PORT || 3743);
const APP_SECRET = process.env.APP_SECRET || '';
const DATA_DIR = process.env.DATA_DIR || '/data';
const MAX_MEDIA = (+(process.env.MAX_MEDIA_MB || 1024)) * 1024 * 1024;
const SESSION_DAYS = 30;
const PUBLIC = path.join(__dirname, '..', 'public');
const CONFIG_FILE = path.join(DATA_DIR, 'db.enc');
const SETTING_KEYS = ['theme', 'startTab', 'weekStartsOnMonday', 'backupEnabled', 'notifyHour'];

if (APP_SECRET.length < 16) {
  console.error('Нужна переменная APP_SECRET (не короче 16 символов)');
  process.exit(1);
}

/* ---------- Шифрование ---------- */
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
const scrypt = (pw, salt) => new Promise((res, rej) =>
  crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? rej(e) : res(k))));
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  const k = await scrypt(pw, salt);
  return `s1$${salt.toString('base64')}$${k.toString('base64')}`;
}
async function checkPw(pw, stored) {
  const [v, sb, kb] = String(stored || '').split('$');
  if (v !== 's1' || !sb || !kb) return false;
  const k = await scrypt(String(pw || ''), Buffer.from(sb, 'base64'));
  const e = Buffer.from(kb, 'base64');
  return e.length === k.length && crypto.timingSafeEqual(e, k);
}

/* ---------- TOTP (RFC 6238) ---------- */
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
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0');
}
function totpOk(secret, code) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  const t = Math.floor(Date.now() / 1000 / 30);
  return [-1, 0, 1].some(d => totpAt(secret, t + d) === c);
}
const otpauthUri = secret =>
  `otpauth://totp/${encodeURIComponent('Дневник дня')}?secret=${secret}&issuer=Diary&digits=6&period=30`;

/* ---------- Ошибки и HTTP ---------- */
class HttpError extends Error {
  constructor(code, msg) { super(msg); this.code = code; }
}
const bad = msg => new HttpError(400, msg);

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
      if (size > limit) { req.destroy(); reject(new HttpError(413, 'Файл слишком большой')); return; }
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
function cookieToken(req) {
  const m = /(?:^|;\s*)diary_sid=([^;]+)/.exec(req.headers.cookie || '');
  return m ? m[1] : null;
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

/* ---------- Подключение к MySQL ---------- */
let pool = null;
let cfg = null;

function loadConfig() {
  if (!fs.existsSync(CONFIG_FILE)) return null;
  try { return JSON.parse(decrypt(fs.readFileSync(CONFIG_FILE, 'utf8'))); } catch { return null; }
}
function saveConfig(c) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(CONFIG_FILE, encrypt(JSON.stringify(c)));
}
async function connectPool(c) {
  const p = mysql.createPool({ host: c.host, port: c.port, user: c.user, password: c.password,
    database: c.database, connectionLimit: 5, charset: 'utf8mb4', dateStrings: true });
  await p.query('SELECT 1');
  return p;
}
async function migrate(p) {
  await p.query(`CREATE TABLE IF NOT EXISTS app_user (
    id INT PRIMARY KEY, backup_hash TEXT NOT NULL, totp_enc TEXT NOT NULL,
    totp_pending TEXT, created BIGINT NOT NULL) DEFAULT CHARSET=utf8mb4`);
  await p.query(`CREATE TABLE IF NOT EXISTS sessions (
    token_hash CHAR(64) PRIMARY KEY, expires BIGINT NOT NULL) DEFAULT CHARSET=utf8mb4`);
  await p.query(`CREATE TABLE IF NOT EXISTS docs (
    collection VARCHAR(64) NOT NULL, id VARCHAR(191) NOT NULL,
    data LONGTEXT NOT NULL, updated BIGINT NOT NULL,
    PRIMARY KEY (collection, id)) DEFAULT CHARSET=utf8mb4`);
  await p.query(`CREATE TABLE IF NOT EXISTS settings (
    skey VARCHAR(64) PRIMARY KEY, value LONGTEXT NOT NULL) DEFAULT CHARSET=utf8mb4`);
  await p.query(`CREATE TABLE IF NOT EXISTS media (
    id CHAR(24) PRIMARY KEY, \`date\` CHAR(10) NOT NULL, kind CHAR(1) NOT NULL,
    mime VARCHAR(100) NOT NULL, name VARCHAR(255), size INT UNSIGNED NOT NULL,
    data LONGBLOB NOT NULL, created BIGINT NOT NULL, INDEX media_date (\`date\`)) DEFAULT CHARSET=utf8mb4`);
  await p.query(`CREATE TABLE IF NOT EXISTS app_icon (
    id INT PRIMARY KEY, mime VARCHAR(100) NOT NULL, data MEDIUMBLOB NOT NULL) DEFAULT CHARSET=utf8mb4`);
}
const q = async (sql, params = []) => (await pool.query(sql, params))[0];
const exec = async (sql, params = []) => (await pool.query(sql, params))[0];

/* ---------- Ограничение попыток входа ---------- */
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

/* ---------- Аккаунт и сессии ---------- */
async function appUser() {
  return (await q('SELECT * FROM app_user WHERE id = 1'))[0];
}
async function needsSetup() {
  return (await q(`SELECT 1 AS x FROM app_user WHERE id = 1 AND totp_enc <> ''`)).length === 0;
}
async function currentUser(req) {
  const t = cookieToken(req);
  if (!t || !pool) return null;
  const rows = await q(`SELECT s.token_hash FROM sessions s JOIN app_user u ON u.id = 1
    WHERE s.token_hash = ? AND s.expires > ? AND u.totp_enc <> ''`, [sha(t), Date.now()]);
  return rows[0] ? { ok: true } : null;
}
async function openSession(req, res) {
  const token = crypto.randomBytes(32).toString('base64url');
  await exec('DELETE FROM sessions WHERE expires < ?', [Date.now()]);
  await exec('INSERT INTO sessions (token_hash, expires) VALUES (?, ?)',
    [sha(token), Date.now() + SESSION_DAYS * 864e5]);
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie',
    `diary_sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure}`);
}
// Код 2FA или запасной пароль: нужны для смены настроек
async function verifyAuth(value, u) {
  const s = String(value || '').replace(/\s/g, '');
  return totpOk(decrypt(u.totp_enc), s) || await checkPw(s, u.backup_hash);
}

async function setupStart(req, res) {
  if (!(await needsSetup())) throw new HttpError(403, 'Регистрация уже выполнена');
  const b = await readJSON(req);
  const bk = String(b.backup || '');
  if (bk.length < 12) throw bad('Запасной пароль — минимум 12 символов');
  const secret = b32enc(crypto.randomBytes(20));
  await exec('DELETE FROM app_user');
  await exec(`INSERT INTO app_user (id, backup_hash, totp_enc, totp_pending, created) VALUES (1, ?, '', ?, ?)`,
    [await hashPw(bk), encrypt(secret), Date.now()]);
  return send(res, 200, { secret, otpauth: otpauthUri(secret) });
}
async function setupConfirm(req, res) {
  if (!(await needsSetup())) throw new HttpError(403, 'Регистрация уже выполнена');
  const b = await readJSON(req);
  const u = await appUser();
  if (!u || !u.totp_pending) throw bad('Сначала пройди регистрацию');
  if (!totpOk(decrypt(u.totp_pending), b.code)) throw new HttpError(401, 'Код не подошёл. Проверь время на телефоне');
  await exec('UPDATE app_user SET totp_enc = totp_pending, totp_pending = NULL WHERE id = 1');
  await openSession(req, res);
  return send(res, 200, { ok: true });
}
async function login(req, res, useBackup) {
  const b = await readJSON(req);
  if (locked('login')) throw new HttpError(429, 'Слишком много попыток. Подожди 15 минут');
  const u = await appUser();
  let ok = false;
  if (u && u.totp_enc) {
    ok = useBackup ? await checkPw(String(b.backup || ''), u.backup_hash)
                   : totpOk(decrypt(u.totp_enc), String(b.code || ''));
  }
  if (!ok) {
    failed('login');
    throw new HttpError(401, useBackup ? 'Неверный запасной пароль' : 'Неверный код');
  }
  attempts.delete('login');
  await openSession(req, res);
  return send(res, 200, { ok: true, backupLogin: useBackup });
}

/* ---------- Подключение к базе из интерфейса ---------- */
async function dbConfig(req, res) {
  const b = await readJSON(req);
  const old = loadConfig();
  const c = {
    host: String(b.host || '').trim(),
    port: +(b.port || 3306),
    user: String(b.user || '').trim(),
    password: (b.password === '' || b.password == null) ? ((old && old.password) || '') : String(b.password),
    database: String(b.database || '').trim(),
  };
  if (!c.host || !c.user || !c.database) throw bad('Заполни адрес, пользователя и имя базы');
  if (!(c.port > 0 && c.port < 65536)) throw bad('Некорректный порт');
  if (!/^[A-Za-z0-9_]+$/.test(c.database)) throw bad('Имя базы: только латинские буквы, цифры и _');
  let p;
  try {
    p = await connectPool(c);
    await migrate(p);
  } catch (e) {
    throw bad('Не удалось подключиться: ' + e.message + '. База должна существовать, создай её командой CREATE DATABASE ' + c.database + ';');
  }
  if (pool) await pool.end().catch(() => {});
  pool = p;
  cfg = c;
  saveConfig(c);
  return send(res, 200, { ok: true });
}

/* ---------- Экспорт и импорт SQL (MySQL) ---------- */
function lit(v) {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'number' || typeof v === 'bigint') return String(v);
  if (typeof v === 'boolean') return v ? '1' : '0';
  if (Buffer.isBuffer(v)) return "X'" + v.toString('hex') + "'";
  const s = String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r').replace(/\x00/g, '\\0').replace(/\x1a/g, '\\Z');
  return "'" + s + "'";
}
const DUMP = [
  ['app_user', ['id', 'backup_hash', 'totp_enc', 'totp_pending', 'created']],
  ['docs', ['collection', 'id', 'data', 'updated']],
  ['settings', ['skey', 'value']],
  ['media', ['id', 'date', 'kind', 'mime', 'name', 'size', 'data', 'created']],
  ['app_icon', ['id', 'mime', 'data']],
];
async function dumpSql() {
  let out = '-- diary-export v2 (mysql)\n';
  out += `-- created ${new Date().toISOString()}\n`;
  out += '-- Внимание: файл содержит запасной пароль в виде хеша и зашифрованный ключ 2FA. Восстановление требует тот же APP_SECRET.\n';
  for (const [t] of DUMP) out += `DELETE FROM ${t};\n`;
  for (const [t, cols] of DUMP) {
    const cl = cols.map(c => '`' + c + '`').join(', ');
    const rows = await q(`SELECT ${cl} FROM \`${t}\``);
    for (const r of rows) {
      out += `INSERT INTO \`${t}\` (${cl}) VALUES (${cols.map(c => lit(r[c])).join(', ')});\n`;
    }
  }
  return out;
}
const SAFE_LINE = /^(INSERT INTO `(app_user|docs|settings|media|app_icon)` \(|DELETE FROM (app_user|docs|settings|media|app_icon);$|--|\s*$)/;
async function importSql(text) {
  if (!text.startsWith('-- diary-export v2')) throw bad('Файл не похож на экспорт дневника для MySQL');
  const lines = text.split('\n');
  for (const l of lines) if (!SAFE_LINE.test(l)) throw bad('В файле есть недопустимые команды. Импорт отменён');
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.query('DELETE FROM sessions');
    for (const l of lines) {
      if (!l.startsWith('INSERT') && !l.startsWith('DELETE')) continue;
      await conn.query(l.replace(/;$/, ''));
    }
    await conn.commit();
  } catch (e) {
    await conn.rollback().catch(() => {});
    throw bad('Импорт не выполнен: ' + e.message);
  } finally {
    conn.release();
  }
}

/* ---------- Иконка ---------- */
async function sendIcon(res) {
  const rows = pool ? await q('SELECT mime, data FROM app_icon WHERE id = 1') : [];
  if (rows[0]) {
    res.writeHead(200, { 'Content-Type': rows[0].mime, 'Cache-Control': 'no-cache' });
    return res.end(rows[0].data);
  }
  res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'no-cache' });
  res.end(fs.readFileSync(path.join(PUBLIC, 'icon-512.png')));
}

/* ---------- Маршруты ---------- */
async function handle(req, res, url) {
  const p = url.pathname, m = req.method;
  if (m !== 'GET' && !sameOrigin(req)) throw new HttpError(403, 'Запрос с другого сайта запрещён');

  if (p === '/api/health') return send(res, 200, { ok: true });
  if (p === '/api/icon' && m === 'GET') return sendIcon(res);
  if (p === '/api/auth/status' && m === 'GET') {
    if (!pool) return send(res, 200, { db: false, setup: false, user: false });
    const u = await currentUser(req);
    return send(res, 200, { db: true, setup: await needsSetup(), user: !!u });
  }
  if (p === '/api/db/config' && m === 'POST') {
    if (pool && !(await currentUser(req))) throw new HttpError(401, 'Нужен вход');
    return dbConfig(req, res);
  }

  if (!pool) throw new HttpError(503, 'База не подключена');

  if (p === '/api/setup' && m === 'POST') return setupStart(req, res);
  if (p === '/api/setup/confirm' && m === 'POST') return setupConfirm(req, res);
  if (p === '/api/login' && m === 'POST') return login(req, res, false);
  if (p === '/api/login/backup' && m === 'POST') return login(req, res, true);
  if (p === '/api/logout' && m === 'POST') {
    const t = cookieToken(req);
    if (t) await exec('DELETE FROM sessions WHERE token_hash = ?', [sha(t)]);
    res.setHeader('Set-Cookie', 'diary_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return send(res, 200, { ok: true });
  }

  const user = await currentUser(req);
  if (!user) throw new HttpError(401, 'Нужен вход');

  if (p === '/api/state') {
    if (m === 'GET') {
      const r = await q(`SELECT data FROM docs WHERE collection = 'state' AND id = 'main'`);
      return send(res, 200, r[0] ? JSON.parse(r[0].data) : {});
    }
    if (m === 'PUT') {
      const body = await readJSON(req, 50 * 1024 * 1024);
      await exec(`INSERT INTO docs (collection, id, data, updated) VALUES ('state', 'main', ?, ?)
        ON DUPLICATE KEY UPDATE data = VALUES(data), updated = VALUES(updated)`,
        [JSON.stringify(body), Date.now()]);
      return send(res, 200, { ok: true });
    }
  }

  if (p === '/api/settings') {
    if (m === 'GET') {
      const rows = await q('SELECT skey, value FROM settings');
      return send(res, 200, Object.fromEntries(rows.map(x => [x.skey, JSON.parse(x.value)])));
    }
    if (m === 'PUT') {
      const body = await readJSON(req);
      for (const k of Object.keys(body)) {
        if (!SETTING_KEYS.includes(k)) continue;
        await exec(`INSERT INTO settings (skey, value) VALUES (?, ?)
          ON DUPLICATE KEY UPDATE value = VALUES(value)`, [k, JSON.stringify(body[k])]);
      }
      return send(res, 200, { ok: true });
    }
  }

  if (p === '/api/db/status' && m === 'GET') {
    const r = await q('SELECT VERSION() AS v, DATABASE() AS db');
    return send(res, 200, { connected: true, server: 'MySQL ' + r[0].v, database: r[0].db });
  }
  if (p === '/api/db/info' && m === 'GET') {
    return send(res, 200, cfg ? { host: cfg.host, port: cfg.port, user: cfg.user, database: cfg.database } : {});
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
    const u = await appUser();
    if (!(await verifyAuth(b.auth, u))) throw new HttpError(401, 'Неверный код или запасной пароль');
    const secret = b32enc(crypto.randomBytes(20));
    await exec('UPDATE app_user SET totp_pending = ? WHERE id = 1', [encrypt(secret)]);
    return send(res, 200, { secret, otpauth: otpauthUri(secret) });
  }
  if (p === '/api/2fa/confirm' && m === 'POST') {
    const b = await readJSON(req);
    const u = await appUser();
    if (!u.totp_pending) throw bad('Сначала запусти смену 2FA');
    if (!totpOk(decrypt(u.totp_pending), b.code)) throw new HttpError(401, 'Код не подошёл');
    await exec('UPDATE app_user SET totp_enc = totp_pending, totp_pending = NULL WHERE id = 1');
    return send(res, 200, { ok: true });
  }
  if (p === '/api/account/backup' && m === 'POST') {
    const b = await readJSON(req);
    const u = await appUser();
    if (!(await verifyAuth(b.auth, u))) throw new HttpError(401, 'Неверный код или запасной пароль');
    if (String(b.backup || '').length < 12) throw bad('Запасной пароль — минимум 12 символов');
    await exec('UPDATE app_user SET backup_hash = ? WHERE id = 1', [await hashPw(b.backup)]);
    return send(res, 200, { ok: true });
  }

  if (p === '/api/icon' && (m === 'POST' || m === 'DELETE')) {
    if (m === 'DELETE') {
      await exec('DELETE FROM app_icon WHERE id = 1');
      return send(res, 200, { ok: true });
    }
    const data = await readBody(req, 2 * 1024 * 1024);
    if (data.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') throw bad('Нужен PNG-файл');
    await exec(`INSERT INTO app_icon (id, mime, data) VALUES (1, 'image/png', ?)
      ON DUPLICATE KEY UPDATE data = VALUES(data)`, [data]);
    return send(res, 200, { ok: true });
  }

  if (p === '/api/media' && m === 'GET') {
    const date = url.searchParams.get('date');
    const cols = 'id, `date`, kind, mime, name, size, created';
    const rows = date
      ? await q(`SELECT ${cols} FROM media WHERE \`date\` = ? ORDER BY created`, [date])
      : await q(`SELECT ${cols} FROM media ORDER BY created`);
    return send(res, 200, rows);
  }
  if (p === '/api/media' && m === 'POST') {
    const mime = String(req.headers['content-type'] || '').split(';')[0];
    if (!/^(image|video)\//.test(mime)) throw bad('Нужен файл фото или видео');
    const date = url.searchParams.get('date') || '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw bad('Некорректная дата');
    const kind = mime.startsWith('video/') ? 'v' : 'p';
    const name = (url.searchParams.get('name') || '').slice(0, 255);
    const data = await readBody(req, MAX_MEDIA);
    const id = crypto.randomBytes(12).toString('hex');
    await exec(`INSERT INTO media (id, \`date\`, kind, mime, name, size, data, created)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, [id, date, kind, mime.slice(0, 100), name, data.length, data, Date.now()]);
    return send(res, 200, { id, kind, size: data.length });
  }
  const mm = /^\/api\/media\/([a-f0-9]{24})$/.exec(p);
  if (mm) {
    const id = mm[1];
    if (m === 'DELETE') {
      await exec('DELETE FROM media WHERE id = ?', [id]);
      return send(res, 200, { ok: true });
    }
    if (m === 'GET') {
      const meta = (await q('SELECT mime, size FROM media WHERE id = ?', [id]))[0];
      if (!meta) throw new HttpError(404, 'Не найдено');
      const size = meta.size;
      let start = 0, end = size - 1, status = 200;
      const rg = req.headers.range && /bytes=(\d*)-(\d*)/.exec(req.headers.range);
      if (rg) {
        if (rg[1] === '') start = Math.max(0, size - (+rg[2]));
        else { start = +rg[1]; end = rg[2] ? Math.min(+rg[2], size - 1) : size - 1; }
        if (start > end || start >= size) { res.writeHead(416, { 'Content-Range': `bytes */${size}` }).end(); return; }
        status = 206;
      }
      const len = end - start + 1;
      const chunk = (await q('SELECT SUBSTRING(data, ?, ?) AS c FROM media WHERE id = ?', [start + 1, len, id]))[0].c;
      const headers = { 'Content-Type': meta.mime, 'Content-Length': len,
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
    if (!res.headersSent) send(res, 500, { error: 'Внутренняя ошибка сервера: ' + e.message });
  }
});

(async () => {
  const c = loadConfig();
  if (c) {
    try {
      pool = await connectPool(c);
      await migrate(pool);
      cfg = c;
      console.log('База подключена:', c.host, c.database);
    } catch (e) {
      console.error('Не удалось подключиться к базе из сохранённых настроек:', e.message);
    }
  }
  server.listen(PORT, () => console.log(`Дневник слушает порт ${PORT}`));
})();
