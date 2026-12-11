import { Hono } from 'hono';
import { hashSync, compareSync } from 'bcryptjs';
import { SignJWT, jwtVerify } from 'jose';
import { DurableObject } from 'cloudflare:workers';

const app = new Hono();
const textEncoder = new TextEncoder();

// Common weak passwords to prevent brute force / weak accounts
const COMMON_PASSWORDS = new Set([
  '123456', '12345678', '123456789', 'password', 'qwerty', '111111', '1234567',
  '123123', 'admin123', 'admin', 'pass123', 'qwerty123', '000000', '654321'
]);

function validatePassword(pass) {
  const s = String(pass || '');
  if (s.length < 6) return 'Пароль должен быть от 6 до 64 символов';
  if (s.length > 64) return 'Пароль слишком длинный (максимум 64 символа)';
  if (COMMON_PASSWORDS.has(s.toLowerCase())) return 'Слишком простой или распространенный пароль';
  return null;
}

app.use('*', async (c, next) => {
  const len = Number(c.req.header('content-length') || 0);
  if (len > 2_500_000) return c.json({ error: 'Запрос слишком большой' }, 413);
  await next();
  c.res.headers.set('X-Content-Type-Options', 'nosniff');
  c.res.headers.set('X-Frame-Options', 'DENY');
  c.res.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  c.res.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  c.res.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  c.res.headers.set('Content-Security-Policy', "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https://www.google.com https://www.gstatic.com; connect-src 'self' https: wss:; frame-src https://www.google.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none';");
});

function secretBytes(env, name) {
  const value = String(env?.[name] || '');
  return value ? textEncoder.encode(value) : null;
}
function requireSecret(env, name) {
  const key = secretBytes(env, name);
  if (!key) throw new Error(`Missing required secret binding: ${name}`);
  return key;
}
function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomUUID()}`;
}
function randomBytesHex(size = 16) {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
}

const DEFAULT_SETTINGS = {
  clientName: 'ReflexDLC',
  game: 'Minecraft',
  version: '1.16.5 / 1.12.2',
  status: 'UNDETECTED',
  statusColor: 'green',
  loaderVersion: 'v2.4.1',
  downloadUrl: '',
  news: 'Обновление 2.4 — улучшена Aura, обновлен GUI. Статус: Undetected.',
  payInstructions: '1. Выбери тариф и нажми «Купить» — создастся заказ. 2. Оплати удобным способом ниже. 3. Нажми «Я оплатил» — админ проверит и подписка активируется. Есть ключ? Введи его в кабинете.',
  payCardLink: '',
  payCrypto: '',
  funpayLink: '',
  testPay: false,
  moderCanBan: false,
  refPercent: 10,
  recaptchaKey: '',
  seoTitle: 'ReflexDLC — чит для Minecraft | Купить ReflexDLC FunTime, HolyWorld',
  seoDescription: 'ReflexDLC — чит для Minecraft 1.12.2 и 1.16.5. KillAura, Fly, ESP, обходы FunTime, HolyWorld, Anarchy. Тарифы от 50₽, маркет конфигов, поддержка 24/7.',
  seoKeywords: 'ReflexDLC, ReflexDLC чит, чит ReflexDLC, купить ReflexDLC, Minecraft чит, чит на майнкрафт, FunTime чит, HolyWorld чит, KillAura, Fly',
  crystalpayLink: '',   yoomoneyWallet: '',   funpayLinks: '',
  products: [
    { id: 'week', name: 'Week', days: 7, price: 50, desc: 'Полный доступ на 7 дней. Все модули, все обходы.', tag: '', action: 'sub' },
    { id: 'month', name: 'Month', days: 30, price: 250, desc: 'Полный доступ на 30 дней. Приоритетная поддержка.', tag: 'ХИТ', action: 'sub' },
    { id: 'lifetime', name: 'Lifetime', days: 9999, price: 499, desc: 'Доступ навсегда. Все будущие обновления.', tag: 'ВЫГОДНО', action: 'sub' },
    { id: 'hwid', name: 'HWID Reset', days: 0, price: 120, desc: 'Сброс привязки к железу. После оплаты HWID сбрасывается.', tag: '', action: 'hwid' }
  ]
};
const SETTING_KEYS = Object.keys(DEFAULT_SETTINGS);

const sec = (env) => requireSecret(env, 'SECRET');
const internalSec = (env) => requireSecret(env, 'INTERNAL_SECRET');

async function signToken(env, id, version = 0, expiry = '15m') {
  return await new SignJWT({ id, ver: Number(version) || 0 })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(expiry)
    .sign(sec(env));
}

async function readToken(env, req) {
  const h = req.header('authorization') || '';
  if (!h.startsWith('Bearer ')) return null;
  try {
    const { payload } = await jwtVerify(h.slice(7), sec(env));
    const row = await env.DB.prepare('SELECT id, tokenVersion FROM users WHERE id = ? AND banned = 0').bind(payload.id || '').first();
    if (!row || Number(payload.ver || 0) !== Number(row.tokenVersion || 0)) return null;
    return row.id;
  } catch { return null; }
}

async function getSetting(env, key) {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  if (!row) return DEFAULT_SETTINGS[key];
  try { return JSON.parse(row.value); } catch { return row.value; }
}
async function setSetting(env, key, val) {
  await env.DB.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').bind(key, typeof val === 'string' ? val : JSON.stringify(val)).run();
}
async function getAllSettings(env) {
  const out = {};
  for (const k of SETTING_KEYS) out[k] = await getSetting(env, k);
  return out;
}
async function addLog(env, type, text, user = 'system') {
  await env.DB.prepare('INSERT INTO logs(time,type,text,user) VALUES(?,?,?,?)').bind(Date.now(), type, text, user).run();
  await env.DB.batch([env.DB.prepare('DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT 500)')]);
}
function rowToUser(r) {
  if (!r) return null;
  return { id: r.id, login: r.login, password: r.password, role: r.role, subUntil: r.subUntil, hwid: r.hwid || '', banned: !!r.banned, createdAt: r.createdAt, num: r.num || null, uuid: r.uuid || null, balance: Math.round((r.balance || 0) * 100) / 100, lastDaily: r.lastDaily || 0, avatar: r.avatar || '', referredBy: r.referredBy || '', refRewarded: !!r.refRewarded, tokenVersion: Number(r.tokenVersion || 0) };
}
function publicUser(u) {
  return { id: u.id, login: u.login, role: u.role, subUntil: u.subUntil, hwid: u.hwid || '', banned: !!u.banned, createdAt: u.createdAt, num: u.num || null, uuid: u.uuid || null, balance: Math.round((u.balance || 0) * 100) / 100, lastDaily: u.lastDaily || 0, avatar: u.avatar || '', referredBy: u.referredBy || '' };
}
function clientIp(c) {
  const h = c.req.header('cf-connecting-ip') || '';
  if (h) return h.split(',')[0].trim().slice(0, 64);
  const f = c.req.header('x-forwarded-for') || '';
  return f.split(',')[0].trim().slice(0, 64);
}

// Sliding-window rate limiter with automatic pruning
const rlMap = new Map();
function rateLimit(key, max, ms) {
  const now = Date.now();
  let timestamps = rlMap.get(key);
  if (!timestamps) {
    timestamps = [];
    rlMap.set(key, timestamps);
  }
  let i = 0;
  while (i < timestamps.length && now - timestamps[i] >= ms) i++;
  if (i > 0) timestamps.splice(0, i);
  if (timestamps.length >= max) return false;
  timestamps.push(now);

  if (rlMap.size > 2000) {
    for (const [k, v] of rlMap.entries()) {
      if (!v.length || now - v[v.length - 1] > ms) rlMap.delete(k);
    }
  }
  return true;
}

async function checkCaptcha(env, token, ip) {
  const secret = env.RECAPTCHA_SECRET || '';
  if (!secret) return true;
  const siteKey = await getSetting(env, 'recaptchaKey');
  if (!siteKey) return true;
  if (!token) return false;
  try {
    const r = await fetch('https://www.google.com/recaptcha/api/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'secret=' + encodeURIComponent(secret) + '&response=' + encodeURIComponent(token) + '&remoteip=' + encodeURIComponent(ip || '')
    });
    const j = await r.json();
    return !!j.success;
  } catch (e) { return false; }
}

async function findUser(env, loginOrUuid) {
  const s = String(loginOrUuid || '').trim();
  if (!s) return null;
  const r = await env.DB.prepare('SELECT * FROM users WHERE uuid = ? OR CAST(num AS TEXT) = ?').bind(s, s).first()
    || await env.DB.prepare('SELECT * FROM users WHERE login = ? COLLATE NOCASE').bind(s).first();
  return rowToUser(r);
}

function genKey(prefix = 'NC') {
  const chars = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
  const getChunk = (len = 4) => {
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, b => chars[b % chars.length]).join('');
  };
  return `${prefix}-${getChunk(4)}-${getChunk(4)}-${getChunk(4)}`;
}

let ready = false;
async function ensureReady(env) {
  if (ready) return;
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS configs(id TEXT PRIMARY KEY, sellerId TEXT, seller TEXT, title TEXT, descr TEXT, text TEXT, price REAL DEFAULT 0, fname TEXT DEFAULT '', cover TEXT DEFAULT '', sales INTEGER DEFAULT 0, createdAt INTEGER)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS config_sales(configId TEXT, buyerId TEXT, at INTEGER, UNIQUE(configId, buyerId))`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS txns(id INTEGER PRIMARY KEY AUTOINCREMENT, userId TEXT, amount REAL, reason TEXT, time INTEGER)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS crystal_pay(invoice TEXT PRIMARY KEY, orderId TEXT)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS cryptobot_pay(invoice TEXT PRIMARY KEY, orderId TEXT)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS promos(code TEXT PRIMARY KEY, kind TEXT, value REAL, maxUses INTEGER, used INTEGER DEFAULT 0, active INTEGER DEFAULT 1, createdAt INTEGER)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS promo_uses(code TEXT, userId TEXT, at INTEGER, UNIQUE(code, userId))`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS tickets(id TEXT PRIMARY KEY, userId TEXT, user TEXT, subject TEXT, status TEXT DEFAULT 'open', createdAt INTEGER, updatedAt INTEGER)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS ticket_msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, ticketId TEXT, userId TEXT, user TEXT, role TEXT, text TEXT, img TEXT, time INTEGER)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS config_shots(id INTEGER PRIMARY KEY AUTOINCREMENT, configId TEXT, img TEXT)`);
  
  for (const col of [
    'balance REAL DEFAULT 0',
    'tokenVersion INTEGER DEFAULT 0',
    'lastDaily INTEGER DEFAULT 0',
    'avatar TEXT DEFAULT \'\'',
    'referredBy TEXT DEFAULT \'\'',
    'refRewarded INTEGER DEFAULT 0',
    'lastDailyIp TEXT DEFAULT \'\'',
    'fname TEXT DEFAULT \'\'',
    'cover TEXT DEFAULT \'\'',
    'promo TEXT DEFAULT \'\''
  ]) {
    try {
      if (col.includes('fname') || col.includes('cover')) await env.DB.exec(`ALTER TABLE configs ADD COLUMN ${col}`);
      else if (col.startsWith('promo')) await env.DB.exec(`ALTER TABLE orders ADD COLUMN ${col}`);
      else await env.DB.exec(`ALTER TABLE users ADD COLUMN ${col}`);
    } catch {}
  }
  
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS chat_msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, userId TEXT NOT NULL, login TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', body TEXT, voice TEXT, voiceSeconds INTEGER DEFAULT 0, createdAt INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0)`);
  await env.DB.exec(`CREATE TABLE IF NOT EXISTS dm_msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, senderId TEXT NOT NULL, recipientId TEXT NOT NULL, body TEXT NOT NULL, createdAt INTEGER NOT NULL, readAt INTEGER)`);
  
  try { await env.DB.exec('CREATE INDEX IF NOT EXISTS idx_dm_pair ON dm_msgs(senderId, recipientId, id)'); } catch {}
  try { await env.DB.exec('CREATE INDEX IF NOT EXISTS idx_dm_unread ON dm_msgs(recipientId, senderId, readAt)'); } catch {}
  try { await env.DB.exec('CREATE INDEX IF NOT EXISTS idx_chat_msgs_id ON chat_msgs(id)'); } catch {}
  try { await env.DB.exec('CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, id)'); } catch {}
  try { await env.DB.exec('ALTER TABLE users ADD COLUMN lastChatAt INTEGER DEFAULT 0'); } catch {}
  
  for (const [k, v] of Object.entries(DEFAULT_SETTINGS)) {
    const has = await env.DB.prepare('SELECT key FROM settings WHERE key = ?').bind(k).first();
    if (!has) await setSetting(env, k, v);
  }
  const prods = await getSetting(env, 'products');
  if (Array.isArray(prods)) {
    let changed = false;
    for (const p of prods) if (!p.action) { p.action = 'sub'; changed = true; }
    if (!prods.find(p => p.id === 'hwid')) { prods.push(DEFAULT_SETTINGS.products[3]); changed = true; }
    if (changed) await setSetting(env, 'products', prods);
  }
  
  const rows = await env.DB.prepare('SELECT id FROM users ORDER BY createdAt ASC').all();
  let n = (await env.DB.prepare('SELECT COALESCE(MAX(num),0) m FROM users').first())?.m || 0;
  for (const r of (rows.results || [])) {
    const cur = await env.DB.prepare('SELECT num FROM users WHERE id = ?').bind(r.id).first();
    if (!cur.num) { n += 1; await env.DB.prepare('UPDATE users SET num = ? WHERE id = ?').bind(n, r.id).run(); }
  }
  await env.DB.prepare('UPDATE users SET uuid = CAST(num AS TEXT)').run();
  ready = true;
}

async function needAuth(c) {
  await ensureReady(c.env);
  const id = await readToken(c.env, c.req);
  if (!id) return c.json({ error: 'Нет токена или сессия устарела' }, 401);
  const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first());
  if (!u) return c.json({ error: 'Юзер не найден' }, 401);
  if (u.banned) return c.json({ error: 'Аккаунт заблокирован' }, 403);
  return u;
}
const needAdmin = (u, c) => (u.role === 'admin' ? null : c.json({ error: 'Только админ' }, 403));
const needStaff = (u, c) => ((u.role === 'admin' || u.role === 'moder') ? null : c.json({ error: 'Нет доступа' }, 403));

app.use('/api/*', async (c, next) => { await next(); c.res.headers.set('Cache-Control', 'no-store'); });
const actRL = (c, max = 30, ms = 60000) => rateLimit('act:' + clientIp(c), max, ms)
  ? null : c.json({ error: 'Слишком часто, подожди минуту' }, 429);

app.get('/api/settings', async (c) => {
  await ensureReady(c.env);
  const { downloadUrl, ...pub } = await getAllSettings(c.env);
  return c.json({ ...pub, crystalAuto: !!(c.env.CRYSTAL_LOGIN && c.env.CRYSTAL_SECRET), cryptobotAuto: !!c.env.CRYPTOBOT_TOKEN, yoomoneyAuto: !!c.env.YOOMONEY_NOTIFICATION_SECRET });
});

function crystalCfg(env) {
  const l = env.CRYSTAL_LOGIN || '', s = env.CRYSTAL_SECRET || '';
  return (l && s) ? { login: l, secret: s, salt: env.CRYSTAL_SALT || '' } : null;
}
async function sha1hex(s) {
  const d = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function safeEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function crystalInvoice(host, order, cfg) {
  const r = await fetch('https://api.crystalpay.io/v3/invoice/create/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      auth_login: cfg.login, auth_secret: cfg.secret,
      amount: order.price, type: 'purchase', lifetime: 60, currency: 'RUB',
      description: ('MoonStar ' + order.id).slice(0, 60),
      extra: order.id,
      redirect_url: 'https://' + host + '/cabinet.html#orders',
      callback_url: 'https://' + host + '/api/pay/crystal/callback'
    })
  });
  return r.json();
}

app.post('/api/pay/crystal', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(orderId, u.id).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  if (o.status !== 'pending') return c.json({ error: 'Заказ уже обработан' }, 400);
  const cfg = crystalCfg(c.env);
  if (!cfg) return c.json({ error: 'Автоплатеж не настроен' }, 400);
  try {
    const inv = await crystalInvoice(new URL(c.req.url).host, o, cfg);
    if (!inv || inv.error) return c.json({ error: 'CrystalPay: ' + ((inv && inv.errors || []).join(', ') || 'ошибка') }, 400);
    await c.env.DB.prepare('INSERT OR REPLACE INTO crystal_pay(invoice,orderId) VALUES(?,?)').bind(inv.id, o.id).run();
    await addLog(c.env, 'pay', `${u.login} создал CrystalPay-счет (${o.id})`, u.login);
    return c.json({ url: inv.url });
  } catch (e) { return c.json({ error: 'CrystalPay недоступен' }, 400); }
});

app.post('/api/pay/crystal/callback', async (c) => {
  const b = await c.req.json().catch(() => ({}));
  const cfg = crystalCfg(c.env);
  const sig = String(b.signature || '');
  const hash = await sha1hex(String(b.id) + ':' + (cfg ? cfg.salt : ''));
  if (!cfg || !safeEq(sig, hash)) return c.text('bad signature', 403);
  if (b.state !== 'payed') return c.text('ok');
  const m = await c.env.DB.prepare('SELECT orderId FROM crystal_pay WHERE invoice = ?').bind(String(b.id)).first();
  if (!m) return c.text('ok');
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(m.orderId).first();
  if (!o || o.status === 'paid') return c.text('ok');
  if (Number(b.rub_amount || 0) < o.price - 1) {
    await addLog(c.env, 'pay', `Недоплата ${o.id}: ${b.rub_amount} из ${o.price}`, 'crystalpay');
    return c.text('ok');
  }
  const fulfilled = await fulfill(c.env, o, 'CrystalPay');
  if (!fulfilled && o.status !== 'paid') return c.text('processing', 500);
  return c.text('ok');
});

// ===== CryptoBot (Telegram Crypto Pay) =====
function ctBotTok(env) { return env.CRYPTOBOT_TOKEN || ''; }
async function hmac256Hex(key, msg) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(key));
  const kk = await crypto.subtle.importKey('raw', digest, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const dd = await crypto.subtle.sign('HMAC', kk, textEncoder.encode(msg));
  return [...new Uint8Array(dd)].map(x => x.toString(16).padStart(2, '0')).join('');
}

app.post('/api/pay/cryptobot', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(String(orderId || '')).first();
  if (!o || o.userId !== u.id || o.status !== 'pending') return c.json({ error: 'Заказ не найден или уже оплачен' }, 400);
  const tok = ctBotTok(c.env);
  if (!tok) return c.json({ error: 'Crypto-оплата не настроена' }, 400);
  try {
    const r = await fetch('https://pay.crypt.bot/api/createInvoice', {
      method: 'POST',
      headers: { 'Crypto-Pay-API-Token': tok, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        currency_type: 'fiat',
        fiat: 'RUB',
        amount: Number(o.price),
        expires_in: 3600,
        allow_anonymous: false,
        allow_comments: false,
        payload: 'order:' + o.id,
        description: 'MoonStar ' + (o.productName || '') + ' — ' + o.price + ' RUB'
      })
    });
    const j = await r.json();
    if (!j.ok || !j.result || (!j.result.pay_url && !j.result.bot_invoice_url)) {
      throw new Error(String(JSON.stringify(j)).slice(0, 120));
    }
    await c.env.DB.prepare('INSERT OR REPLACE INTO cryptobot_pay(invoice, orderId) VALUES(?, ?)').bind(String(j.result.invoice_id), String(o.id)).run();
    await addLog(c.env, 'pay', `${u.login} создал CryptoBot-счет (${o.id})`, u.login);
    return c.json({ url: j.result.pay_url || j.result.bot_invoice_url });
  } catch (e) { return c.json({ error: 'CryptoBot недоступен: ' + (e && e.message ? e.message.slice(0, 80) : 'ошибка') }, 400); }
});

app.post('/api/pay/cryptobot/callback', async (c) => {
  const raw = await c.req.text();
  const tok = ctBotTok(c.env);
  if (!tok) return c.text('not configured', 404);
  try {
    const sig = String(c.req.header('crypto-pay-api-signature') || '');
    const mine = await hmac256Hex(tok, raw);
    if (!safeEq(sig.toLowerCase(), mine.toLowerCase())) return c.text('bad signature', 403);
    const b = JSON.parse(raw);
    if (b && b.update_type === 'invoice_paid' && b.payload) {
      let inv = b.payload;
      const marker = String(inv.payload || '');
      const orderId = marker.startsWith('order:') ? marker.slice(6) : '';
      if (!inv || inv.status !== 'paid') return c.text('ok');
      if (!orderId) return c.text('ok');
      const m = await c.env.DB.prepare('SELECT orderId FROM cryptobot_pay WHERE invoice = ?').bind(String(inv.invoice_id || inv.id)).first();
      if (!m || String(m.orderId) !== String(orderId)) return c.text('ok');
      const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(orderId).first();
      if (!o || o.status === 'paid') return c.text('ok');
      if (inv.fiat_amount !== undefined && inv.fiat_amount !== null && Number(inv.fiat_amount || 0) > 0 && Number(inv.fiat_amount) < o.price - 1) {
        await addLog(c.env, 'pay', `Недоплата ${o.id} (CryptoBot): ${inv.fiat_amount} из ${o.price}`, 'cryptobot');
        return c.text('ok');
      }
      const fulfilled = await fulfill(c.env, o, 'CryptoBot');
      if (!fulfilled && o.status !== 'paid') return c.text('processing', 500);
    }
    return c.text('ok');
  } catch (e) {
    return c.text('internal error', 500);
  }
});

// ===== YooMoney (wallet, HTTP notifications) =====
app.post('/api/pay/yoomoney', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(String(orderId || ''), u.id).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  if (o.status !== 'pending') return c.json({ error: 'Заказ уже обработан' }, 400);
  const wallet = String(await getSetting(c.env, 'yoomoneyWallet') || '').trim();
  if (!wallet) return c.json({ error: 'ЮMoney не подключён: не задан номер кошелька в настройках сайта' }, 400);
  if (!c.env.YOOMONEY_NOTIFICATION_SECRET) return c.json({ error: 'ЮMoney не подключён: не задан секрет уведомлений на сервере' }, 400);
  return c.json({ url: 'https://yoomoney.ru/quickpay/confirm', params: { receiver: wallet, 'quickpay-form': 'shop', paymentTypeId: 'AC', sum: String(o.price), label: String(o.id), targets: 'MoonStar' } });
});
app.post('/api/pay/yoomoney/notify', async (c) => {
  const secret = String(c.env.YOOMONEY_NOTIFICATION_SECRET || '');
  if (!secret) return c.text('not configured', 500);
  const form = await c.req.parseBody().catch(() => ({}));
  const f = (k) => String(form[k] || '');
  const hashStr = [secret, f('notification_type'), f('operation_id'), f('amount'), f('currency'), f('datetime'), f('sender'), f('codepro'), secret, f('label')].join('&');
  const hash = await sha1hex(hashStr);
  if (!hash || !safeEq(f('sha1_hash'), hash)) return c.text('bad signature', 403);
  const label = f('label').trim();
  if (!label) return c.text('bad label', 400);
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(label).first();
  if (!o) return c.text('order not found', 404);
  if (o.status === 'paid') return c.text('ok');
  const amt = parseFloat(f('amount'));
  if (!isFinite(amt) || Math.abs(amt - Number(o.price)) > 0.01) { await addLog(c.env, 'pay', 'Недоплата ' + o.id + ' (YooMoney): ' + f('amount') + ' из ' + o.price, 'yoomoney'); return c.text('ok'); }
  const fulfilled = await fulfill(c.env, o, 'YooMoney');
  if (!fulfilled && o.status !== 'paid') return c.text('processing', 500);
  return c.text('ok');
});
app.get('/api/admin/crystal-status', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  return c.json({ configured: !!crystalCfg(c.env) });
});
app.get('/api/products', async (c) => { await ensureReady(c.env); return c.json(await getSetting(c.env, 'products')); });

app.post('/api/register', async (c) => {
  await ensureReady(c.env);
  // Registration attempts limit: max 5 per 10 minutes per IP (separate from the shared auth bucket)
  if (!rateLimit('reg:' + clientIp(c), 5, 600000)) return c.json({ error: 'Лимит попыток регистрации: не более 5 за 10 минут с одного IP. Подожди немного и попробуй снова.' }, 429);
  if (!rateLimit('auth:' + clientIp(c), 15, 60000)) return c.json({ error: 'Слишком часто, подожди минуту' }, 429);
  const body = await c.req.json().catch(() => ({}));
  const { login, password } = body;
  if (!login || !password) return c.json({ error: 'Заполни логин и пароль' }, 400);
  if (!/^[A-Za-z0-9_]{3,16}$/.test(String(login))) return c.json({ error: 'Логин: только латиница, цифры и _, 3–16 символов' }, 400);
  const passErr = validatePassword(password);
  if (passErr) return c.json({ error: passErr }, 400);
  if (!(await checkCaptcha(c.env, body.captcha, clientIp(c)))) return c.json({ error: 'Подтверди что ты не робот' }, 400);
  const exists = await c.env.DB.prepare('SELECT id FROM users WHERE login = ? COLLATE NOCASE').bind(String(login)).first();
  if (exists) return c.json({ error: 'Такой логин уже занят' }, 400);
  const id = randomId('u');
  const maxN = (await c.env.DB.prepare('SELECT COALESCE(MAX(num),0) m FROM users').first())?.m || 0;
  let refBy = '';
  const refRaw = String(body.ref || '').trim();
  if (refRaw) {
    const inv = await c.env.DB.prepare('SELECT * FROM users WHERE uuid = ? OR CAST(num AS TEXT) = ?').bind(refRaw, refRaw).first();
    if (inv && !inv.banned) refBy = inv.uuid || String(inv.num);
  }
  await c.env.DB.prepare('INSERT INTO users(id,login,password,role,subUntil,hwid,banned,createdAt,num,uuid,referredBy,tokenVersion) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
    .bind(id, login, hashSync(password, 10), 'user', 0, '', 0, Date.now(), maxN + 1, String(maxN + 1), refBy, 1).run();
  await addLog(c.env, 'register', `Регистрация: ${login}`);
  const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first());
  return c.json({ token: await signToken(c.env, id, u.tokenVersion, '30d'), user: publicUser(u) });
});

app.post('/api/login', async (c) => {
  await ensureReady(c.env);
  if (!rateLimit('auth:' + clientIp(c), 15, 60000)) return c.json({ error: 'Слишком часто, подожди минуту' }, 429);
  const body = await c.req.json().catch(() => ({}));
  const { login, password } = body;
  const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE login = ? COLLATE NOCASE').bind(String(login || '')).first());
  if (!u) return c.json({ error: 'Неверный логин или пароль' }, 400);
  if (u.banned) return c.json({ error: 'Аккаунт заблокирован' }, 403);
  // Admins/moderators log in through the cabinet — never lock staff out over captcha.
  const isStaff = u.role === 'admin' || u.role === 'moder';
  if (!isStaff && !(await checkCaptcha(c.env, body.captcha, clientIp(c)))) return c.json({ error: 'Подтверди что ты не робот' }, 400);
  if (!compareSync(password, u.password)) return c.json({ error: 'Неверный логин или пароль' }, 400);
  await addLog(c.env, 'login', `Вход: ${u.login}`, u.login);
  return c.json({ token: await signToken(c.env, u.id, u.tokenVersion, '30d'), user: publicUser(u) });
});

app.post('/api/recover', async (c) => {
  await ensureReady(c.env);
  if (!rateLimit('recover:' + clientIp(c), 5, 600000)) return c.json({ error: 'Слишком много попыток. Подожди немного.' }, 429);
  const body = await c.req.json().catch(() => ({}));
  const login = String(body.login || '').trim();
  if (!login) return c.json({ error: 'Введи логин' }, 400);
  const u = await findUser(c.env, login);
  if (u && !u.banned) {
    const token = await new SignJWT({ id: u.id, ver: Number(u.tokenVersion || 0), purpose: 'reset' }).setProtectedHeader({ alg: 'HS256' }).setIssuedAt().setExpirationTime('1h').sign(sec(c.env));
    await addLog(c.env, 'recover', 'Код сброса ' + u.login + ': ' + token, u.login);
  }
  return c.json({ ok: true, message: 'Если аккаунт существует, код восстановления уже у администратора. Напиши в поддержку свой логин — пришлём код.' });
});
app.post('/api/reset', async (c) => {
  await ensureReady(c.env);
  if (!rateLimit('reset:' + clientIp(c), 5, 600000)) return c.json({ error: 'Слишком много попыток. Подожди немного.' }, 429);
  const body = await c.req.json().catch(() => ({}));
  const token = String(body.token || '').trim();
  const password = String(body.password || '');
  if (!token) return c.json({ error: 'Введи код восстановления' }, 400);
  const passErr = validatePassword(password);
  if (passErr) return c.json({ error: passErr }, 400);
  let payload;
  try { payload = (await jwtVerify(token, sec(c.env))).payload; } catch (e) { return c.json({ error: 'Код недействителен или истёк' }, 400); }
  if (!payload || payload.purpose !== 'reset' || !payload.id) return c.json({ error: 'Код недействителен или истёк' }, 400);
  const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.id).first());
  if (!u || u.banned) return c.json({ error: 'Код недействителен или истёк' }, 400);
  if (Number(payload.ver || 0) !== Number(u.tokenVersion || 0)) return c.json({ error: 'Код уже использован или истёк' }, 400);
  await c.env.DB.prepare('UPDATE users SET password = ?, tokenVersion = tokenVersion + 1 WHERE id = ?').bind(hashSync(password, 10), u.id).run();
  await addLog(c.env, 'recover', 'Пароль сброшен: ' + u.login, u.login);
  return c.json({ ok: true });
});
app.post('/api/cloud/login', async (c) => {
  await ensureReady(c.env);
  if (!rateLimit('cloudauth:' + clientIp(c), 20, 60000)) return c.json({ error: 'Слишком часто, подожди минуту' }, 429);
  const body = await c.req.json().catch(() => ({}));
  const { login, password } = body;
  if (!login || !password) return c.json({ error: 'Нужно ввести логин и пароль' }, 400);
  const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE login = ? COLLATE NOCASE').bind(String(login)).first());
  if (!u) return c.json({ error: 'Неверный логин или пароль' }, 400);
  if (u.banned) return c.json({ error: 'Аккаунт заблокирован' }, 403);
  if (!compareSync(password, u.password)) return c.json({ error: 'Неверный логин или пароль' }, 400);
  await addLog(c.env, 'login', `Вход в облако: ${u.login}`, u.login);
  return c.json({ ok: true, token: await signToken(c.env, u.id, u.tokenVersion, '30d'), user: publicUser(u) });
});

app.get('/api/me', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  return c.json({ user: publicUser(u) });
});

app.post('/api/keys/redeem', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  if (!rateLimit('key_redeem:' + u.id + ':' + clientIp(c), 10, 60000)) return c.json({ error: 'Слишком много попыток, подожди минуту' }, 429);
  const { code } = await c.req.json().catch(() => ({}));
  if (!code) return c.json({ error: 'Введи ключ' }, 400);
  const cleanCode = String(code).trim().toUpperCase();
  const now = Date.now();
  
  // Атомарный захват ключа
  const claim = await c.env.DB.prepare("UPDATE keys SET usedBy = ?, usedAt = ? WHERE code = ? AND (usedBy IS NULL OR usedBy = '')")
    .bind(u.login, now, cleanCode).run();
  if (!claim.meta || Number(claim.meta.changes || 0) !== 1) {
    return c.json({ error: 'Ключ не найден или уже использован' }, 400);
  }
  
  const k = await c.env.DB.prepare('SELECT days FROM keys WHERE code = ?').bind(cleanCode).first();
  const days = Number(k?.days || 0);
  const base = u.subUntil > now ? u.subUntil : now;
  const subUntil = base + days * 24 * 60 * 60 * 1000;
  await c.env.DB.prepare('UPDATE users SET subUntil = ? WHERE id = ?').bind(subUntil, u.id).run();
  await addLog(c.env, 'key', `${u.login} активировал ключ ${cleanCode} (+${days} дн.)`, u.login);
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  return c.json({ ok: true, subUntil, user: publicUser(fresh) });
});

app.post('/api/download-token', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  if (u.subUntil <= Date.now()) return c.json({ error: 'Нужна активная подписка' }, 403);
  const t = await new SignJWT({ id: u.id, dl: 1, ver: u.tokenVersion, nonce: randomBytesHex(8) })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime('5m')
    .sign(sec(c.env));
  return c.json({ url: '/api/dl?t=' + t });
});

app.get('/api/dl', async (c) => {
  try {
    const { payload } = await jwtVerify(c.req.query('t'), sec(c.env));
    if (!payload.dl) return c.text('Нет доступа', 403);
    const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.id).first());
    if (!u || u.banned || u.subUntil <= Date.now()) return c.text('Нужна активная подписка', 403);
    if (Number(payload.ver || 0) !== Number(u.tokenVersion || 0)) return c.text('Сессия устарела', 403);
    const target = await getSetting(c.env, 'downloadUrl');
    if (!target || target === '#') return c.text('Файл пока не загружен', 404);
    return c.redirect(target, 302);
  } catch { return c.text('Ссылка истекла', 403); }
});

app.post('/api/hwid/reset', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  await c.env.DB.prepare('UPDATE users SET hwid = ? WHERE id = ?').bind('', u.id).run();
  await addLog(c.env, 'hwid', `${u.login} сбросил HWID`, u.login);
  return c.json({ ok: true });
});

app.post('/api/orders/create', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { productId } = await c.req.json().catch(() => ({}));
  const products = await getSetting(c.env, 'products');
  const p = (products || []).find(x => x.id === productId);
  if (!p) return c.json({ error: 'Тариф не найден' }, 400);
  const order = {
    id: 'ORD-' + randomId('o').slice(2),
    userName: u.login, userId: u.id, productId: p.id, productName: p.name,
    days: p.days, price: p.price, promo: '', status: 'pending', createdAt: Date.now(), paidAt: null
  };
  await c.env.DB.prepare('INSERT INTO orders(id,userName,userId,productId,productName,days,price,promo,status,createdAt,paidAt) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
    .bind(order.id, order.userName, order.userId, order.productId, order.productName, order.days, order.price, '', order.status, order.createdAt, null).run();
  await addLog(c.env, 'order', `${u.login} создал заказ ${order.id} (${p.name} - ${p.price}Р)`, u.login);
  return c.json({ order });
});

app.post('/api/orders/promo', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { orderId, code: raw } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(orderId, u.id).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  if (o.status !== 'pending') return c.json({ error: 'Заказ уже обработан' }, 400);
  const products = await getSetting(c.env, 'products') || [];
  const p = products.find(x => x.id === o.productId);
  if (!p || p.action === 'hwid' || o.productId === 'topup') return c.json({ error: 'Промокод только на подписку' }, 400);
  const code = String(raw || '').trim().toUpperCase();
  const pr = await c.env.DB.prepare('SELECT * FROM promos WHERE code = ?').bind(code).first();
  if (!pr || !pr.active) return c.json({ error: 'Промокод не найден' }, 400);
  if (!['pct', 'fix'].includes(pr.kind)) return c.json({ error: 'Этот код вводится в кабинете, а не здесь' }, 400);
  if (pr.used >= pr.maxUses) return c.json({ error: 'Промокод закончился' }, 400);
  const was = await c.env.DB.prepare('SELECT 1 s FROM promo_uses WHERE code = ? AND userId = ?').bind(code, u.id).first();
  if (was) return c.json({ error: 'Уже использован' }, 400);
  const final = pr.kind === 'pct' ? Math.max(1, Math.round(p.price * (100 - pr.value) / 100)) : Math.max(1, p.price - pr.value);
  await c.env.DB.prepare('UPDATE orders SET price = ?, promo = ? WHERE id = ?').bind(final, code, o.id).run();
  const ord = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(o.id).first();
  return c.json({ ok: true, discountRub: Math.max(0, p.price - final), order: { id: ord.id, user: ord.userName, userId: ord.userId, productId: ord.productId, productName: ord.productName, days: ord.days, price: ord.price, promo: ord.promo || '', status: ord.status, createdAt: ord.createdAt, paidAt: ord.paidAt } });
});

app.get('/api/orders/mine', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const r = await c.env.DB.prepare('SELECT * FROM orders WHERE userId = ? ORDER BY createdAt DESC').bind(u.id).all();
  return c.json((r.results || []).map(o => ({ id: o.id, user: o.userName, userId: o.userId, productId: o.productId, productName: o.productName, days: o.days, price: o.price, promo: o.promo || '', status: o.status, createdAt: o.createdAt, paidAt: o.paidAt })));
});

async function addTxn(env, userId, amount, reason) {
  await env.DB.prepare('INSERT INTO txns(userId,amount,reason,time) VALUES(?,?,?,?)').bind(userId, Math.round(amount * 100) / 100, reason, Date.now()).run();
}
async function addBalance(env, userId, amount) {
  await env.DB.prepare('UPDATE users SET balance = COALESCE(balance,0) + ? WHERE id = ?').bind(Math.round(amount * 100) / 100, userId).run();
}

async function fulfill(env, o, by, claimed = false) {
  const products = await getSetting(env, 'products') || [];
  const p = products.find(x => x.id === o.productId);
  const now = Date.now();
  if (!claimed) {
    const claim = await env.DB.prepare("UPDATE orders SET status = 'processing' WHERE id = ? AND status IN ('pending','waiting')").bind(o.id).run();
    if (!claim.meta || Number(claim.meta.changes || 0) !== 1) return false;
  }
  if (o.productId === 'topup') {
    await addBalance(env, o.userId, o.price);
    await addTxn(env, o.userId, o.price, 'Пополнение баланса (' + o.id + ')');
    await addLog(env, 'pay', `${by} — пополнение баланса ${o.userName} +${o.price}₽`, o.userName);
    await awardReferral(env, o);
    await env.DB.prepare("UPDATE orders SET status = 'paid', paidAt = ? WHERE id = ? AND status = 'processing'").bind(now, o.id).run();
    return true;
  }
  const u = rowToUser(await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(o.userId).first());
  if (p && p.action === 'hwid') {
    if (u) await env.DB.prepare('UPDATE users SET hwid = ? WHERE id = ?').bind('', u.id).run();
    await addLog(env, 'hwid', `${by} — сброс HWID для ${o.userName} (${o.id})`, o.userName);
  } else {
    if (u) {
      const base = u.subUntil > now ? u.subUntil : now;
      await env.DB.prepare('UPDATE users SET subUntil = ? WHERE id = ?').bind(base + o.days * 24 * 60 * 60 * 1000, u.id).run();
    }
    await addLog(env, 'pay', `${by} — заказ ${o.id} (${o.userName}) +${o.days} дн.`, o.userName);
  }
  await awardReferral(env, o);
  await consumePromo(env, o);
  await env.DB.prepare("UPDATE orders SET status = 'paid', paidAt = ? WHERE id = ? AND status = 'processing'").bind(now, o.id).run();
  return true;
}

async function consumePromo(env, o) {
  try {
    if (!o.promo) return;
    const code = String(o.promo).trim().toUpperCase();
    const p = await env.DB.prepare('SELECT * FROM promos WHERE code = ?').bind(code).first();
    if (!p || !p.active || p.used >= p.maxUses) return;
    if (!['pct', 'fix'].includes(p.kind)) return;
    const ins = await env.DB.prepare('INSERT OR IGNORE INTO promo_uses(code,userId,at) VALUES(?,?,?)').bind(code, o.userId, Date.now()).run();
    if (ins.meta && Number(ins.meta.changes || 0) > 0) {
      await env.DB.prepare('UPDATE promos SET used = used + 1 WHERE code = ? AND used < maxUses').bind(code).run();
      await addLog(env, 'promo', `${o.userName} оплатил со скидкой ${code}`, o.userName);
    }
  } catch (e) {}
}

async function awardReferral(env, o) {
  try {
    const buyer = rowToUser(await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(o.userId).first());
    if (!buyer || !buyer.referredBy || buyer.refRewarded) return;
    const claim = await env.DB.prepare('UPDATE users SET refRewarded = 1 WHERE id = ? AND (refRewarded IS NULL OR refRewarded = 0)').bind(buyer.id).run();
    if (!claim.meta || Number(claim.meta.changes || 0) !== 1) return;
    
    const inv = await env.DB.prepare('SELECT * FROM users WHERE (uuid = ? OR CAST(num AS TEXT) = ?) AND banned = 0').bind(buyer.referredBy, buyer.referredBy).first();
    if (!inv || inv.id === buyer.id) return;
    const pct = Number(await getSetting(env, 'refPercent')) || 0;
    if (pct <= 0) return;
    const bonus = Math.round(o.price * pct / 100 * 100) / 100;
    if (bonus > 0) {
      await addBalance(env, inv.id, bonus);
      await addTxn(env, inv.id, bonus, 'Реферальный бонус: ' + buyer.login);
      await addLog(env, 'ref', `${inv.login} получил ${bonus}₽ за ${buyer.login}`, inv.login);
    }
  } catch (e) {}
}

app.post('/api/orders/pay-test', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  if (u.role !== 'admin') return c.json({ error: 'Только для админа' }, 403);
  if ((await getSetting(c.env, 'testPay')) !== true) return c.json({ error: 'Тестовая оплата отключена в настройках' }, 400);
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(orderId, u.id).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  if (o.status !== 'paid') await fulfill(c.env, o, u.login + ' (тест)');
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  const ord = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(orderId).first();
  return c.json({ ok: true, order: ord, user: publicUser(fresh) });
});

app.post('/api/orders/claim', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  return c.json({ error: 'Ручная оплата отключена. Используйте автоматическую оплату (CrystalPay / CryptoBot / ЮMoney).' }, 403);
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(orderId, u.id).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  if (o.status !== 'pending') return c.json({ error: 'Заказ уже обработан' }, 400);
  await c.env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?').bind('waiting', o.id).run();
  await addLog(c.env, 'pay', `${u.login} нажал «Я оплатил» по заказу ${o.id}`, u.login);
  return c.json({ ok: true });
});

app.get('/api/admin/users', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needStaff(u, c);
  if (no) return no;
  const r = await c.env.DB.prepare('SELECT * FROM users ORDER BY num ASC').all();
  return c.json((r.results || []).map(x => publicUser(rowToUser(x))));
});
app.get('/api/admin/keys', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  return c.json((await c.env.DB.prepare('SELECT * FROM keys ORDER BY createdAt DESC').all()).results || []);
});
app.get('/api/admin/orders', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  return c.json((await c.env.DB.prepare('SELECT * FROM orders ORDER BY createdAt DESC').all()).results || []);
});
app.get('/api/admin/logs', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needStaff(u, c);
  if (no) return no;
  return c.json((await c.env.DB.prepare('SELECT time,type,text,user FROM logs ORDER BY id DESC LIMIT 200').all()).results || []);
});
app.get('/api/admin/stats', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const now = Date.now();
  const q = async (sql, ...b) => (await c.env.DB.prepare(sql).bind(...b).first());
  return c.json({
    totalUsers: (await q('SELECT COUNT(*) c FROM users')).c,
    activeSubs: (await q('SELECT COUNT(*) c FROM users WHERE subUntil > ? AND banned = 0', now)).c,
    totalKeys: (await q('SELECT COUNT(*) c FROM keys')).c,
    pendingOrders: (await q("SELECT COUNT(*) c FROM orders WHERE status IN ('pending','waiting')")).c,
    revenue: (await q("SELECT COALESCE(SUM(price),0) s FROM orders WHERE status = 'paid'")).s
  });
});
app.get('/api/admin/export', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  return c.json({
    users: (await c.env.DB.prepare('SELECT id,login,role,subUntil,hwid,banned,createdAt FROM users').all()).results || [],
    keys: (await c.env.DB.prepare('SELECT * FROM keys').all()).results || [],
    orders: (await c.env.DB.prepare('SELECT * FROM orders').all()).results || [],
    settings: await getAllSettings(c.env)
  });
});

app.post('/api/admin/keys/create', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { days = 30, count = 1, prefix = 'NC' } = await c.req.json().catch(() => ({}));
  const created = [];
  const safeCount = Math.min(Math.max(Number(count) || 1, 1), 100);
  const safeDays = Math.min(Math.max(Number(days) || 30, 1), 3650);
  const cleanPrefix = String(prefix || 'NC').replace(/[^A-Za-z0-9]/g, '').slice(0, 8).toUpperCase() || 'NC';
  
  for (let i = 0; i < safeCount; i++) {
    const k = { code: genKey(cleanPrefix), days: safeDays, createdAt: Date.now(), createdBy: u.login };
    await c.env.DB.prepare('INSERT INTO keys(code,days,createdAt,createdBy,usedBy,usedAt) VALUES(?,?,?,?,?,?)').bind(k.code, k.days, k.createdAt, k.createdBy, null, null).run();
    created.push({ ...k, usedBy: null, usedAt: null });
  }
  await addLog(c.env, 'keygen', `Админ ${u.login} создал ${created.length} кл. по ${safeDays} дн.`, u.login);
  return c.json({ keys: created });
});

app.delete('/api/admin/keys/:code', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  await c.env.DB.prepare('DELETE FROM keys WHERE code = ?').bind(c.req.param('code')).run();
  return c.json({ ok: true });
});

app.post('/api/admin/sub', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { login, days } = await c.req.json().catch(() => ({}));
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  const d = Number(days);
  if (!d) return c.json({ error: 'Укажи дни (можно минус чтобы снять)' }, 400);
  const subUntil = d < 0 ? Date.now() : (t.subUntil > Date.now() ? t.subUntil : Date.now()) + d * 24 * 60 * 60 * 1000;
  await c.env.DB.prepare('UPDATE users SET subUntil = ? WHERE id = ?').bind(subUntil, t.id).run();
  await addLog(c.env, 'sub', `Админ выдал ${t.login} ${d} дн.`, u.login);
  return c.json({ ok: true, user: publicUser({ ...t, subUntil }) });
});

app.post('/api/admin/ban', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needStaff(u, c);
  if (no) return no;
  const { login, banned } = await c.req.json().catch(() => ({}));
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  if (t.role === 'admin') return c.json({ error: 'Нельзя банить админа' }, 400);
  if (t.id === u.id) return c.json({ error: 'Себя банить нельзя' }, 400);
  if (u.role !== 'admin' && t.role !== 'user') return c.json({ error: 'Модеру можно банить только обычных юзеров' }, 403);
  if (u.role === 'moder' && (await getSetting(c.env, 'moderCanBan')) !== true) return c.json({ error: 'Баны модерам отключены админом' }, 403);
  await c.env.DB.prepare('UPDATE users SET banned = ?, tokenVersion = COALESCE(tokenVersion,0) + 1 WHERE id = ?').bind(banned ? 1 : 0, t.id).run();
  await addLog(c.env, 'ban', `${u.role === 'admin' ? 'Админ' : 'Модер'} ${banned ? 'забанил' : 'разбанил'} ${t.login}`, u.login);
  return c.json({ ok: true });
});

app.post('/api/admin/delete-user', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needStaff(u, c);
  if (no) return no;
  const { login } = await c.req.json().catch(() => ({}));
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  if (t.id === u.id) return c.json({ error: 'Себя удалить нельзя' }, 400);
  if (t.role === 'admin') return c.json({ error: 'Нельзя удалить админа' }, 400);
  if (u.role !== 'admin' && t.role !== 'user') return c.json({ error: 'Модеру можно удалять только обычных юзеров' }, 403);
  if (u.role === 'moder' && (await getSetting(c.env, 'moderCanBan')) !== true) return c.json({ error: 'Удаление модерам отключено админом' }, 403);
  await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(t.id).run();
  await addLog(c.env, 'ban', `${u.login} удалил аккаунт ${t.login}`, u.login);
  return c.json({ ok: true });
});

app.post('/api/admin/set-password', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { login, password } = await c.req.json().catch(() => ({}));
  const passErr = validatePassword(password);
  if (passErr) return c.json({ error: passErr }, 400);
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  // Обновляем пароль и инкрементируем tokenVersion для отзыва всех сессий
  await c.env.DB.prepare('UPDATE users SET password = ?, tokenVersion = COALESCE(tokenVersion,0) + 1 WHERE id = ?')
    .bind(hashSync(password, 10), t.id).run();
  await addLog(c.env, 'ban', `Админ сменил пароль: ${t.login}`, u.login);
  return c.json({ ok: true });
});

app.post('/api/admin/role', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { login, role } = await c.req.json().catch(() => ({}));
  if (!['user', 'moder', 'admin'].includes(role)) return c.json({ error: 'Неизвестный ранг' }, 400);
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  if (t.id === u.id) return c.json({ error: 'Свой ранг менять нельзя' }, 400);
  await c.env.DB.prepare('UPDATE users SET role = ? WHERE id = ?').bind(role, t.id).run();
  await addLog(c.env, 'role', `Админ выдал ${t.login} ранг ${role}`, u.login);
  return c.json({ ok: true, user: publicUser({ ...t, role }) });
});

app.post('/api/loader/auth', async (c) => {
  await ensureReady(c.env);
  if (!rateLimit('loader_auth:' + clientIp(c), 20, 60000)) return c.json({ error: 'Слишком часто, подожди минуту' }, 429);
  const { login, password, hwid } = await c.req.json().catch(() => ({}));
  if (!login || !password) return c.json({ error: 'Нужно ввести логин и пароль' }, 400);
  const u = await findUser(c.env, login);
  if (!u || !compareSync(password, u.password)) return c.json({ error: 'Неверный логин или пароль' }, 400);
  if (u.banned) return c.json({ error: 'Аккаунт заблокирован' }, 403);
  if (u.subUntil <= Date.now()) return c.json({ error: 'Нет активной подписки' }, 403);
  const hw = String(hwid || '').slice(0, 128);
  if (!u.hwid) {
    if (!hw) return c.json({ error: 'Нет HWID' }, 400);
    await c.env.DB.prepare('UPDATE users SET hwid = ? WHERE id = ?').bind(hw, u.id).run();
    await addLog(c.env, 'hwid', `${u.login} привязал HWID из лоадера`, u.login);
    return c.json({ ok: true, user: publicUser({ ...u, hwid: hw }), subUntil: u.subUntil, token: await signToken(c.env, u.id, u.tokenVersion, '30d') });
  }
  if (hw && hw !== u.hwid) return c.json({ error: 'Другой компьютер. Сбрось HWID в кабинете' }, 403);
  await addLog(c.env, 'login', `Вход в лоадер: ${u.login}`, u.login);
  return c.json({ ok: true, user: publicUser(u), subUntil: u.subUntil, token: await signToken(c.env, u.id, u.tokenVersion, '30d') });
});

// ReflexDLC Cloud realtime: чат/ЛС/присутствие поверх Durable Object (ws)
const rawSec = (env) => internalSec(env);
const isInternal = (env, req) => {
  const provided = req.headers.get('x-internal') || '';
  const expected = rawSec(env);
  if (!provided || provided.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= provided.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
};

async function cloudBroadcast(env, payload) {
  try {
    const id = env.CHAT.idFromName('chat');
    const stub = env.CHAT.get(id);
    await stub.fetch('http://chat-hub/broadcast', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-internal': rawSec(env) },
      body: JSON.stringify(payload)
    });
    return true;
  } catch (e) {
    return false;
  }
}
globalThis.cloudBroadcast = cloudBroadcast;

const dmPublic = (r) => ({
  id: Number(r.id),
  sender_id: Number(r.senderNum),
  recipient_id: Number(r.recipientNum),
  body: r.body || '',
  created_at: new Date(Number(r.createdAt) || 0).toISOString(),
  read_at: r.readAt ? new Date(Number(r.readAt)).toISOString() : null
});

export class ChatHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
  }

  memberOf(ws) {
    try { const att = ws.deserializeAttachment(); return att && att.member ? att.member : null; } catch { return null; }
  }

  roster() {
    const out = [];
    const seen = new Set();
    for (const sock of this.ctx.getWebSockets()) {
      const m = this.memberOf(sock);
      if (m && !seen.has(m.mc_nick || ('uid:' + m.user_id))) { seen.add(m.mc_nick || ('uid:' + m.user_id)); out.push(m); }
    }
    return out;
  }

  broadcast(payload) {
    const message = JSON.stringify(payload);
    for (const sock of this.ctx.getWebSockets()) {
      try { sock.send(message); } catch {}
    }
  }

  sendTo(payload, predicate) {
    const message = JSON.stringify(payload);
    for (const sock of this.ctx.getWebSockets()) {
      const att = (() => { try { return sock.deserializeAttachment(); } catch { return null; } })();
      if (!att || !att.uid) continue;
      if (predicate(att)) { try { sock.send(message); } catch {} }
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/broadcast') {
      if (!isInternal(this.env, request)) return new Response('no', { status: 403 });
      const payload = await request.json();
      this.broadcast(payload);
      return new Response('ok');
    }
    if (url.pathname === '/dmcast') {
      if (!isInternal(this.env, request)) return new Response('no', { status: 403 });
      const payload = await request.json();
      const toUid = String(payload.to_uid || '');
      const msg = payload.msg || null;
      if (msg) this.sendTo({ type: 'dm', msg }, (att) => String(att.uid) === toUid);
      return new Response('ok');
    }
    if (url.pathname === '/readcast') {
      if (!isInternal(this.env, request)) return new Response('no', { status: 403 });
      const payload = await request.json();
      this.broadcast({ type: 'read', peer_id: Number(payload.peer_id || 0) });
      return new Response('ok');
    }
    if (request.headers.get('Upgrade') === 'websocket') {
      const pair = new WebSocketPair();
      const client = pair[0], server = pair[1];
      this.ctx.acceptWebSocket(server);
      // Тайм-аут 10 секунд на успешную авторизацию в вебсокете
      setTimeout(() => {
        try {
          if (!this.memberOf(server)) {
            server.close(4001, 'auth timeout');
          }
        } catch {}
      }, 10000);
      return new Response(null, { status: 101, webSocket: client });
    }
    return new Response('ok');
  }

  async webSocketMessage(ws, message) {
    let data;
    try {
      data = JSON.parse(typeof message === 'string' ? message : message.toString());
    } catch { return; }

    if (data.type === 'auth') {
      const att = this.memberOf(ws);
      if (att) return;
      const u = await loaderUser(this.env, data.token);
      if (!u) {
        try { ws.send(JSON.stringify({ type: 'auth-error', message: 'недействительный токен' })); } catch {}
        try { ws.close(4001, 'auth'); } catch {}
        return;
      }
      const mcNick = String(data.mc_nick || '').trim().slice(0, 32);
      const mcUuid = String(data.mc_uuid || '').trim().slice(0, 64);
      const member = {
        user_id: Number(u.num || 0),
        name: u.login,
        role: roleLabel(u.role),
        avatar_path: u.avatar || null,
        mc_nick: mcNick,
        mc_uuid: mcUuid
      };
      try { ws.serializeAttachment({ uid: String(u.id), member }); } catch {}
      try { await chatTouch(this.env, u); } catch {}
      try { ws.send(JSON.stringify({ type: 'online', users: this.roster() })); } catch {}
      this.broadcast({ type: 'join', member });
      return;
    }

    if (!this.memberOf(ws)) {
      try { ws.close(4001, 'auth first'); } catch {}
      return;
    }

    if (data.type === 'ping') {
      try { ws.send(JSON.stringify({ type: 'pong' })); } catch {}
    }
  }

  handleLeave(ws) {
    const att = (() => { try { return ws.deserializeAttachment(); } catch { return null; } })();
    if (att && att.member) {
      const m = att.member;
      this.broadcast({ type: 'leave', user_id: m.user_id, mc_nick: m.mc_nick || '' });
    }
  }

  async webSocketClose(ws) { this.handleLeave(ws); }
  async webSocketError(ws) { this.handleLeave(ws); }
}

const wsUpgrade = async (c) => {
  if (c.req.header('Upgrade') !== 'websocket') return c.text('expected websocket', 400);
  if (!c.env.CHAT) return c.text('cloud hub not configured', 503);
  const stub = c.env.CHAT.get(c.env.CHAT.idFromName('chat'));
  return stub.fetch(c.req.raw);
};
app.get('/chat/ws', wsUpgrade);
app.get('/dm/ws', wsUpgrade);

const dmHandleThreads = async (c) => {
  await ensureReady(c.env);
  const { token } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  await chatTouch(c.env, u);
  const rows = (await c.env.DB.prepare(
    `WITH pairs AS (
       SELECT CASE WHEN senderId = ? THEN recipientId ELSE senderId END AS peer, MAX(id) AS last_id
       FROM dm_msgs WHERE senderId = ? OR recipientId = ? GROUP BY peer
     )
     SELECT p.peer AS peerId, m.body AS last_body, m.createdAt AS last_at, (m.senderId = ?) AS last_mine, m.id AS last_id,
            (SELECT COUNT(*) FROM dm_msgs WHERE senderId = p.peer AND recipientId = ? AND readAt IS NULL) AS unread,
            u2.num AS peerNum, u2.login AS peerName, u2.avatar AS peerAvatar
     FROM pairs p JOIN dm_msgs m ON m.id = p.last_id
     LEFT JOIN users u2 ON u2.id = p.peer
     ORDER BY m.id DESC`
  ).bind(u.id, u.id, u.id, u.id, u.id).all()).results || [];
  const threads = rows.map((r) => ({
    peer_id: Number(r.peerNum || 0),
    peer_name: r.peerName || 'друг',
    peer_avatar_path: r.peerAvatar || null,
    last_body: r.last_body || '',
    last_at: new Date(Number(r.last_at) || 0).toISOString(),
    last_mine: !!r.last_mine,
    unread: Number(r.unread || 0)
  }));
  const unreadTotal = (await c.env.DB.prepare('SELECT COUNT(*) c FROM dm_msgs WHERE recipientId = ? AND readAt IS NULL').bind(u.id).first())?.c || 0;
  return c.json({ ok: true, threads, unread_total: Number(unreadTotal) });
};

const dmFindPeerByNum = async (env, num) => rowToUser(await env.DB.prepare('SELECT * FROM users WHERE num = ?').bind(num).first());

const dmHandleHistory = async (c) => {
  await ensureReady(c.env);
  const { token, peer_id, limit } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  const peerNum = Number(peer_id) || 0;
  if (!peerNum) return c.json({ error: 'bad peer' }, 400);
  const peer = await dmFindPeerByNum(c.env, peerNum);
  if (!peer) return c.json({ error: 'пользователь не найден' }, 404);
  const lim = Math.max(1, Math.min(200, Number(limit) || 100));
  const rows = (await c.env.DB.prepare(
    `SELECT m.id, m.senderId, m.recipientId, m.body, m.createdAt, m.readAt,
            s.num AS senderNum, r.num AS recipientNum
     FROM dm_msgs m
     JOIN users s ON s.id = m.senderId
     JOIN users r ON r.id = m.recipientId
     WHERE (m.senderId = ? AND m.recipientId = ?) OR (m.senderId = ? AND m.recipientId = ?)
     ORDER BY m.id DESC LIMIT ?`
  ).bind(u.id, peer.id, peer.id, u.id, lim).all()).results || [];
  const messages = rows.reverse().map(dmPublic);
  const updated = await c.env.DB.prepare('UPDATE dm_msgs SET readAt = ? WHERE recipientId = ? AND senderId = ? AND readAt IS NULL')
    .bind(Date.now(), u.id, peer.id).run();
  if (updated && updated.meta && (updated.meta.changes || 0) > 0) {
    await cloudBroadcast(c.env, { type: 'read', peer_id: Number(u.num || 0) });
  }
  await chatTouch(c.env, u);
  return c.json({ ok: true, messages, unread_total: 0 });
};

const dmHandleSend = async (c) => {
  await ensureReady(c.env);
  const { token, peer_id, body } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  if (!rateLimit('dm_send:' + u.id, 20, 60000)) return c.json({ error: 'Слишком частые сообщения в ЛС' }, 429);
  const peerNum = Number(peer_id) || 0;
  const text = String(body || '').slice(0, 1000).trim();
  if (!peerNum || !text) return c.json({ error: 'bad peer or empty body' }, 400);
  const peer = await dmFindPeerByNum(c.env, peerNum);
  if (!peer) return c.json({ error: 'пользователь не найден' }, 404);
  const createdAt = Date.now();
  const row = await c.env.DB.prepare('INSERT INTO dm_msgs(senderId, recipientId, body, createdAt) VALUES(?,?,?,?) RETURNING id')
    .bind(u.id, peer.id, text, createdAt).first();
  await chatTouch(c.env, u);
  const message_data = {
    id: Number(row && row.id ? row.id : 0),
    sender_id: Number(u.num || 0),
    recipient_id: Number(peer.num || 0),
    body: text,
    created_at: new Date(createdAt).toISOString(),
    read_at: null
  };
  if (c.env.CHAT) {
    try {
      await c.env.CHAT.get(c.env.CHAT.idFromName('chat')).fetch('http://chat-hub/dmcast', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-internal': rawSec(c.env) },
        body: JSON.stringify({ msg: message_data, to_uid: peer.id })
      });
    } catch (e) {}
  }
  return c.json({ ok: true, message_data });
};

const dmHandleUnread = async (c) => {
  await ensureReady(c.env);
  const { token } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  const unreadTotal = (await c.env.DB.prepare('SELECT COUNT(*) c FROM dm_msgs WHERE recipientId = ? AND readAt IS NULL').bind(u.id).first())?.c || 0;
  return c.json({ ok: true, unread_total: Number(unreadTotal) });
};

app.post('/api/dm/threads', dmHandleThreads);
app.post('/dm/threads', dmHandleThreads);
app.post('/api/dm/history', dmHandleHistory);
app.post('/dm/history', dmHandleHistory);
app.post('/api/dm/send', dmHandleSend);
app.post('/dm/send', dmHandleSend);
app.post('/api/dm/unread', dmHandleUnread);
app.post('/dm/unread', dmHandleUnread);

app.get('/net/region', async (c) => {
  const base = 'https://star.moonstars.workers.dev';
  return c.json({
    status: 0,
    region: 'ru',
    ttl: 21600,
    hosts: { api: [base], site: [base], files: [base], nexus: ['wss://star.moonstars.workers.dev/nexus/ws'] }
  });
});

// ===== Общий чат ReflexDLC =====
const roleLabel = (r) => (r === 'admin' ? 'Admin' : (r === 'moder' ? 'Moder' : 'User'));
const chatStartToday = () => { const d = new Date(); return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(); };

async function loaderUser(env, token) {
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(String(token), sec(env));
    if (!payload || !payload.id) return null;
    const u = rowToUser(await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.id).first());
    if (!u || u.banned) return null;
    if (payload.ver !== undefined && Number(payload.ver) !== Number(u.tokenVersion || 0)) return null;
    return u;
  } catch { return null; }
}

const chatTouch = async (env, u) => { try { await env.DB.prepare('UPDATE users SET lastChatAt = ? WHERE id = ?').bind(Date.now(), u.id).run(); } catch {} };
const chatPublic = (r) => ({
  id: Number(r.id),
  user_id: Number(r.userNum || 0),
  name: r.login || '?',
  role: roleLabel(r.role),
  avatar_path: r.avatar || null,
  body: r.body || '',
  created_at: new Date(Number(r.createdAt) || 0).toISOString(),
  pinned: !!r.pinned,
  title: '',
  has_voice: !!r.voice,
  voice_seconds: Number(r.voiceSeconds || 0)
});

const handleChatHistory = async (c) => {
  await ensureReady(c.env);
  const { token, limit } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  await chatTouch(c.env, u);
  const lim = Math.max(1, Math.min(200, Number(limit) || 100));
  const rows = (await c.env.DB.prepare('SELECT m.id, m.userId, u2.num AS userNum, m.login, m.role, m.body, m.voice, m.voiceSeconds, m.createdAt, m.pinned FROM chat_msgs m LEFT JOIN users u2 ON u2.id = m.userId ORDER BY m.id DESC LIMIT ?').bind(lim).all()).results || [];
  const messages = rows.reverse().map(chatPublic);
  const online = ((await c.env.DB.prepare('SELECT num, login, role, avatar FROM users WHERE lastChatAt > ? AND (banned IS NULL OR banned = 0)').bind(Date.now() - 70000).all()).results || [])
    .filter(r => r.num != null)
    .map(r => ({ user_id: Number(r.num), name: r.login, role: roleLabel(r.role), avatar_path: r.avatar || null }));
  const tot = (await c.env.DB.prepare('SELECT COUNT(*) c FROM chat_msgs').first())?.c || 0;
  const today = (await c.env.DB.prepare('SELECT COUNT(*) c FROM chat_msgs WHERE createdAt > ?').bind(chatStartToday()).first())?.c || 0;
  const usersTotal = (await c.env.DB.prepare('SELECT COUNT(*) c FROM users').first())?.c || 0;
  const usersToday = (await c.env.DB.prepare('SELECT COUNT(DISTINCT id) c FROM users WHERE lastChatAt > ?').bind(chatStartToday()).first())?.c || 0;
  return c.json({
    ok: true,
    me: { login: u.login, id: Number(u.num || 0), role_label: roleLabel(u.role), is_staff: u.role !== 'user' },
    messages,
    online,
    stats: { messages_total: tot, messages_today: today, users_total: usersTotal, users_today: usersToday },
    pinned: null
  });
};
app.post('/api/chat/history', handleChatHistory);
app.post('/chat/history', handleChatHistory);

const handleChatSend = async (c) => {
  await ensureReady(c.env);
  const { token, body, voice, voiceSeconds } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  if (!rateLimit('chat_send:' + u.id, 20, 60000)) return c.json({ error: 'Слишком частые сообщения в чате' }, 429);
  const text = String(body || '').slice(0, 500).trim();
  const voiceData = voice ? String(voice) : '';
  if (voiceData) {
    if (voiceData.length > 1100000) return c.json({ error: 'голосовое слишком длинное (макс ~12 сек)' }, 400);
    if (!/^[A-Za-z0-9+/=]+$/.test(voiceData)) return c.json({ error: 'некорректные данные голоса' }, 400);
  }
  if (!text && !voiceData) return c.json({ error: 'пустое сообщение' }, 400);
  await chatTouch(c.env, u);
  const createdAt = Date.now();
  const secs = Math.max(0, Math.min(60, Number(voiceSeconds) || 0));
  const row = await c.env.DB.prepare('INSERT INTO chat_msgs(userId, login, role, body, voice, voiceSeconds, createdAt) VALUES(?,?,?,?,?,?,?) RETURNING id')
    .bind(u.id, u.login, u.role, text || '🎤 Голосовое сообщение', voiceData || null, secs, createdAt).first();
  try { await c.env.DB.prepare('DELETE FROM chat_msgs WHERE id NOT IN (SELECT id FROM chat_msgs ORDER BY id DESC LIMIT 500)').run(); } catch {}
  const message_data = {
    id: Number(row && row.id ? row.id : 0), user_id: Number(u.num || 0), name: u.login, role: roleLabel(u.role),
    avatar_path: u.avatar || null, body: text || '🎤 Голосовое сообщение', created_at: new Date(createdAt).toISOString(),
    pinned: false, title: '', has_voice: !!voiceData, voice_seconds: secs
  };
  if (globalThis.cloudBroadcast) await globalThis.cloudBroadcast(c.env, { type: 'message', msg: message_data });
  return c.json({ ok: true, message_data });
};
app.post('/api/chat/send', handleChatSend);
app.post('/chat/send', handleChatSend);

const handleChatDelete = async (c) => {
  await ensureReady(c.env);
  const { token, message_id } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  const id = Number(message_id) || 0;
  if (!id) return c.json({ error: 'bad id' }, 400);
  const row = await c.env.DB.prepare('SELECT userId FROM chat_msgs WHERE id = ?').bind(id).first();
  if (!row) return c.json({ error: 'не найдено' }, 404);
  if (String(row.userId) !== String(u.id) && u.role === 'user') return c.json({ error: 'можно удалять только свои сообщения' }, 403);
  await c.env.DB.prepare('DELETE FROM chat_msgs WHERE id = ?').bind(id).run();
  await chatTouch(c.env, u);
  if (globalThis.cloudBroadcast) await globalThis.cloudBroadcast(c.env, { type: 'delete', message_id: id });
  return c.json({ ok: true });
};
app.post('/api/chat/delete', handleChatDelete);
app.post('/chat/delete', handleChatDelete);

const handleChatVoice = async (c) => {
  await ensureReady(c.env);
  const { token, message_id } = await c.req.json().catch(() => ({}));
  const u = await loaderUser(c.env, token);
  if (!u) return c.json({ error: 'нет авторизации' }, 401);
  const id = Number(message_id) || 0;
  if (!id) return c.json({ error: 'bad id' }, 400);
  const row = await c.env.DB.prepare('SELECT voice FROM chat_msgs WHERE id = ?').bind(id).first();
  if (!row || !row.voice) return c.json({ error: 'не найдено' }, 404);
  await chatTouch(c.env, u);
  return c.json({ ok: true, voice: row.voice, message_id: id });
};
app.post('/api/chat/voice', handleChatVoice);
app.post('/chat/voice', handleChatVoice);

app.post('/api/loader/register', async (c) => {
  await ensureReady(c.env);
  if (!rateLimit('auth:' + clientIp(c), 15, 60000)) return c.json({ error: 'Слишком часто, подожди минуту' }, 429);
  const { login, password, ref } = await c.req.json().catch(() => ({}));
  if (!login || !password) return c.json({ error: 'Заполни логин и пароль' }, 400);
  if (!/^[A-Za-z0-9_-]{3,24}$/.test(String(login))) return c.json({ error: 'Логин: A-Z a-z 0-9 _ - (3-24)' }, 400);
  const passErr = validatePassword(password);
  if (passErr) return c.json({ error: passErr }, 400);
  const exists = await c.env.DB.prepare('SELECT id FROM users WHERE login = ? COLLATE NOCASE').bind(String(login)).first();
  if (exists) return c.json({ error: 'Такой логин уже занят' }, 400);
  const id = randomId('u');
  const maxN = (await c.env.DB.prepare('SELECT COALESCE(MAX(num),0) m FROM users').first())?.m || 0;
  let refBy = '';
  const refRaw = String(ref || '').trim();
  if (refRaw) {
    const inv = await c.env.DB.prepare('SELECT * FROM users WHERE uuid = ? OR CAST(num AS TEXT) = ?').bind(refRaw, refRaw).first();
    if (inv && !inv.banned) refBy = inv.uuid || String(inv.num);
  }
  await c.env.DB.prepare('INSERT INTO users(id,login,password,role,subUntil,hwid,banned,createdAt,num,uuid,referredBy,tokenVersion) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
    .bind(id, login, hashSync(password, 10), 'user', 0, '', 0, Date.now(), maxN + 1, String(maxN + 1), refBy, 1).run();
  await addLog(c.env, 'register', `Регистрация из мода: ${login}`);
  const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first());
  return c.json({ ok: true, user: publicUser(u) });
});

app.post('/api/balance/topup', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { amount: raw } = await c.req.json().catch(() => ({}));
  const amount = Math.floor(Number(raw));
  if (!amount || amount < 10 || amount > 50000) return c.json({ error: 'Сумма от 10 до 50000₽' }, 400);
  const order = {
    id: 'ORD-' + randomId('o').slice(2),
    userName: u.login, userId: u.id, productId: 'topup', productName: 'Баланс +' + amount + '₽',
    days: 0, price: amount, status: 'pending', createdAt: Date.now(), paidAt: null
  };
  await c.env.DB.prepare('INSERT INTO orders(id,userName,userId,productId,productName,days,price,status,createdAt,paidAt) VALUES(?,?,?,?,?,?,?,?,?,?)')
    .bind(order.id, order.userName, order.userId, order.productId, order.productName, order.days, order.price, order.status, order.createdAt, null).run();
  await addLog(c.env, 'order', `${u.login} пополняет баланс на ${amount}₽ (${order.id})`, u.login);
  return c.json({ order });
});

app.post('/api/orders/pay-balance', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(orderId, u.id).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  if (o.status !== 'pending') return c.json({ error: 'Заказ уже обработан' }, 400);
  if (o.productId === 'topup') return c.json({ error: 'Пополнение оплачивается деньгами' }, 400);
  
  // Атомарно переводим заказ в статус processing
  const claim = await c.env.DB.prepare("UPDATE orders SET status = 'processing' WHERE id = ? AND status = 'pending' AND userId = ?").bind(o.id, u.id).run();
  if (!claim.meta || Number(claim.meta.changes || 0) !== 1) {
    return c.json({ error: 'Заказ уже обрабатывается' }, 400);
  }

  // Атомарно списываем баланс с проверкой достаточности
  const debit = await c.env.DB.prepare('UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?').bind(o.price, u.id, o.price).run();
  if (!debit.meta || Number(debit.meta.changes || 0) !== 1) {
    await c.env.DB.prepare("UPDATE orders SET status = 'pending' WHERE id = ? AND status = 'processing'").bind(o.id).run();
    return c.json({ error: 'Не хватает баланса' }, 400);
  }

  await addTxn(c.env, u.id, -o.price, 'Покупка: ' + o.productName + ' (' + o.id + ')');
  await fulfill(c.env, o, u.login + ' (баланс)', true);
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  return c.json({ ok: true, user: publicUser(fresh) });
});

app.get('/api/balance', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const r = await c.env.DB.prepare('SELECT amount,reason,time FROM txns WHERE userId = ? ORDER BY id DESC LIMIT 20').bind(u.id).all();
  return c.json({ balance: publicUser(u).balance, txns: r.results || [] });
});

app.post('/api/daily/claim', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const now = Date.now();
  const dayMs = 24 * 60 * 60 * 1000;
  const cutoff = now - dayMs;
  
  const ip = clientIp(c);
  if (ip) {
    const ipc = await c.env.DB.prepare('SELECT COUNT(DISTINCT id) c FROM users WHERE lastDailyIp = ? AND lastDaily > ?').bind(ip, cutoff).first();
    if (ipc && ipc.c >= 3) return c.json({ error: 'С этого IP уже забрали 3 награды за сутки (антифарм)' }, 400);
  }

  // Атомарно обновляем дату забора награды
  const claim = await c.env.DB.prepare('UPDATE users SET lastDaily = ?, lastDailyIp = ? WHERE id = ? AND (lastDaily IS NULL OR lastDaily <= ?)')
    .bind(now, ip || '', u.id, cutoff).run();
  if (!claim.meta || Number(claim.meta.changes || 0) !== 1) {
    const cur = await c.env.DB.prepare('SELECT lastDaily FROM users WHERE id = ?').bind(u.id).first();
    const nextAt = ((cur?.lastDaily || 0) + dayMs);
    return c.json({ error: 'Уже забрано. Приходи позже.', nextAt }, 400);
  }

  const r = Math.random();
  let drop;
  if (r < 0.45) drop = { kind: 'money', amount: 2 + Math.floor(Math.random() * 3) };
  else if (r < 0.70) drop = { kind: 'money', amount: 5 + Math.floor(Math.random() * 2) };
  else if (r < 0.85) drop = { kind: 'money', amount: 10 + Math.floor(Math.random() * 11) };
  else if (r < 0.92) drop = { kind: 'sub', days: 1 };
  else if (r < 0.97) drop = { kind: 'money', amount: 30 + Math.floor(Math.random() * 46) };
  else drop = { kind: 'hwid' };

  let text;
  if (drop.kind === 'money') {
    await addBalance(c.env, u.id, drop.amount);
    await addTxn(c.env, u.id, drop.amount, 'Ежедневная награда');
    text = '+' + drop.amount + '₽ на баланс';
  } else if (drop.kind === 'sub') {
    const base = u.subUntil > now ? u.subUntil : now;
    await c.env.DB.prepare('UPDATE users SET subUntil = ? WHERE id = ?').bind(base + drop.days * dayMs, u.id).run();
    text = '+' + drop.days + ' день подписки';
  } else {
    await c.env.DB.prepare('UPDATE users SET hwid = ? WHERE id = ?').bind('', u.id).run();
    text = 'Бесплатный сброс HWID';
  }
  await addLog(c.env, 'daily', `${u.login} забрал награду: ${text}`, u.login);
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  return c.json({ drop, text, user: publicUser(fresh) });
});

app.get('/api/configs', async (c) => {
  await ensureReady(c.env);
  const r = await c.env.DB.prepare('SELECT id,seller,title,descr,price,sales,createdAt,cover FROM configs ORDER BY sales DESC, createdAt DESC LIMIT 30').all();
  return c.json((r.results || []).map(k => ({ ...k, cover: k.cover || '' })));
});

app.post('/api/configs', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { title, descr, text, price, fname, cover, shots } = await c.req.json().catch(() => ({}));
  const t = String(title || '').trim(), d = String(descr || '').trim(), x = String(text || '');
  const pr = Math.round(Number(price) || 0);
  if (t.length < 3 || t.length > 60) return c.json({ error: 'Название от 3 до 60 символов' }, 400);
  if (x.length < 10 || x.length > 200000) return c.json({ error: 'Файл от 10 символов до 200К' }, 400);
  if (pr < 0 || pr > 1000) return c.json({ error: 'Цена от 0 до 1000₽' }, 400);
  const fn = String(fname || '').slice(0, 100);
  const cv = String(cover || '').slice(0, 200000);
  if (cv) {
    const imCheck = checkImg(cv, 200000);
    if (imCheck === 'big' || imCheck === 'bad') return c.json({ error: 'Обложка: только JPG/PNG/WebP до 200КБ' }, 400);
  }
  const sh = Array.isArray(shots) ? shots.slice(0, 3) : [];
  for (const s of sh) {
    const imCheck = checkImg(s, 800000);
    if (imCheck === 'big' || imCheck === 'bad') return c.json({ error: 'Скриншоты: до 3 штук, JPG/PNG/WebP до 800КБ' }, 400);
  }
  const id = randomId('cfg');
  await c.env.DB.prepare('INSERT INTO configs(id,sellerId,seller,title,descr,text,price,fname,cover,sales,createdAt) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
    .bind(id, u.id, u.login, t, d.slice(0, 300), x, pr, fn, cv, 0, Date.now()).run();
  for (const s of sh) await c.env.DB.prepare('INSERT INTO config_shots(configId,img) VALUES(?,?)').bind(id, s).run();
  await addLog(c.env, 'cfg', `${u.login} выставил конфиг «${t}» за ${pr}₽`, u.login);
  return c.json({ ok: true, id });
});

async function cfgEntitled(env, k, user) {
  if (!k) return false;
  if (!k.price) return true;
  if (!user) return false;
  if (k.sellerId === user.id) return true;
  return !!(await env.DB.prepare('SELECT 1 s FROM config_sales WHERE configId = ? AND buyerId = ?').bind(k.id, user.id).first());
}
async function cfgUser(c) {
  const h = c.req.header('authorization') || '';
  if (!h.startsWith('Bearer ')) return null;
  try {
    const { payload } = await jwtVerify(h.slice(7), sec(c.env));
    const u = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.id).first());
    if (u && u.banned) return null;
    if (payload.ver !== undefined && Number(payload.ver) !== Number(u?.tokenVersion || 0)) return null;
    return u;
  } catch { return null; }
}

app.get('/api/configs/:id', async (c) => {
  await ensureReady(c.env);
  const k = await c.env.DB.prepare('SELECT * FROM configs WHERE id = ?').bind(c.req.param('id')).first();
  if (!k) return c.json({ error: 'Конфиг не найден' }, 404);
  const user = await cfgUser(c);
  const sr = await c.env.DB.prepare('SELECT img FROM config_shots WHERE configId = ? ORDER BY id ASC').bind(k.id).all();
  const shots = (sr.results || []).map(r => r.img);
  const ok = await cfgEntitled(c.env, k, user);
  return c.json({ id: k.id, seller: k.seller, title: k.title, descr: k.descr, price: k.price, sales: k.sales, createdAt: k.createdAt, cover: k.cover || '', shots, owned: ok, text: ok ? k.text : null, fname: ok ? (k.fname || 'config.cfg') : null });
});

app.get('/api/configs/:id/download', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const k = await c.env.DB.prepare('SELECT * FROM configs WHERE id = ?').bind(c.req.param('id')).first();
  if (!k) return c.json({ error: 'Конфиг не найден' }, 404);
  if (!(await cfgEntitled(c.env, k, u))) return c.json({ error: 'Сначала купи конфиг' }, 403);
  return c.json({ title: k.title, text: k.text, fname: k.fname || 'config.cfg' });
});

app.post('/api/configs/:id/buy', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const cfgId = c.req.param('id');
  const k = await c.env.DB.prepare('SELECT * FROM configs WHERE id = ?').bind(cfgId).first();
  if (!k) return c.json({ error: 'Конфиг не найден' }, 404);
  if (!k.price) return c.json({ error: 'Конфиг бесплатный — просто скачай' }, 400);
  if (k.sellerId === u.id) return c.json({ error: 'Это твой конфиг' }, 400);
  
  // Вставляем продажу с UNIQUE(configId, buyerId)
  const saleIns = await c.env.DB.prepare('INSERT OR IGNORE INTO config_sales(configId,buyerId,at) VALUES(?,?,?)').bind(k.id, u.id, Date.now()).run();
  if (!saleIns.meta || Number(saleIns.meta.changes || 0) !== 1) {
    return c.json({ error: 'Уже куплен' }, 400);
  }

  // Атомарно списываем баланс покупателя
  const debit = await c.env.DB.prepare('UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?').bind(k.price, u.id, k.price).run();
  if (!debit.meta || Number(debit.meta.changes || 0) !== 1) {
    await c.env.DB.prepare('DELETE FROM config_sales WHERE configId = ? AND buyerId = ?').bind(k.id, u.id).run();
    return c.json({ error: 'Не хватает баланса' }, 400);
  }

  await addTxn(c.env, u.id, -k.price, 'Конфиг «' + k.title + '»');
  await addBalance(c.env, k.sellerId, k.price);
  await addTxn(c.env, k.sellerId, k.price, 'Продажа конфига «' + k.title + '»');
  await c.env.DB.prepare('UPDATE configs SET sales = sales + 1 WHERE id = ?').bind(k.id).run();
  await addLog(c.env, 'cfg', `${u.login} купил конфиг «${k.title}» за ${k.price}₽`, u.login);
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  return c.json({ ok: true, user: publicUser(fresh) });
});

app.delete('/api/admin/configs/:id', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  await c.env.DB.prepare('DELETE FROM configs WHERE id = ?').bind(c.req.param('id')).run();
  await c.env.DB.prepare('DELETE FROM config_sales WHERE configId = ?').bind(c.req.param('id')).run();
  await c.env.DB.prepare('DELETE FROM config_shots WHERE configId = ?').bind(c.req.param('id')).run();
  return c.json({ ok: true });
});

function checkImg(img, maxLen = 400000) {
  if (!img) return '';
  if (typeof img !== 'string' || img.length > maxLen) return 'big';
  if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(img)) return 'bad';
  return img;
}

function ticketAccess(u, t) {
  if (!t) return null;
  if (u.role === 'admin' || u.role === 'moder') return t;
  if (t.userId === u.id) return t;
  return null;
}

app.get('/api/tickets/mine', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const r = await c.env.DB.prepare('SELECT * FROM tickets WHERE userId = ? ORDER BY updatedAt DESC').bind(u.id).all();
  return c.json(r.results || []);
});

app.post('/api/tickets', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { subject, text, img } = await c.req.json().catch(() => ({}));
  const s = String(subject || '').trim(), t = String(text || '').trim();
  if (s.length < 3 || s.length > 80) return c.json({ error: 'Тема от 3 до 80 символов' }, 400);
  if (t.length < 1 || t.length > 2000) return c.json({ error: 'Сообщение до 2000 символов' }, 400);
  const im = checkImg(img, 400000);
  if (im === 'big' || im === 'bad') return c.json({ error: 'Фото: JPG/PNG/WebP до ~300КБ' }, 400);
  const id = randomId('tk');
  const now = Date.now();
  await c.env.DB.prepare('INSERT INTO tickets(id,userId,user,subject,status,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)')
    .bind(id, u.id, u.login, s, 'open', now, now).run();
  await c.env.DB.prepare('INSERT INTO ticket_msgs(ticketId,userId,user,role,text,img,time) VALUES(?,?,?,?,?,?,?)')
    .bind(id, u.id, u.login, u.role, t, im || null, now).run();
  await addLog(c.env, 'ticket', `${u.login} создал тикет «${s}»`, u.login);
  return c.json({ ok: true, id });
});

app.get('/api/tickets/:id', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const t = await c.env.DB.prepare('SELECT * FROM tickets WHERE id = ?').bind(c.req.param('id')).first();
  if (!ticketAccess(u, t)) return c.json({ error: 'Тикет не найден' }, 404);
  const r = await c.env.DB.prepare('SELECT user,role,text,img,time FROM ticket_msgs WHERE ticketId = ? ORDER BY id ASC').bind(t.id).all();
  return c.json({ ticket: t, msgs: r.results || [] });
});

app.post('/api/tickets/:id/reply', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const t = await c.env.DB.prepare('SELECT * FROM tickets WHERE id = ?').bind(c.req.param('id')).first();
  if (!ticketAccess(u, t)) return c.json({ error: 'Тикет не найден' }, 404);
  const isStaff = u.role === 'admin' || u.role === 'moder';
  if (t.status === 'closed' && !isStaff) return c.json({ error: 'Тикет закрыт' }, 400);
  const { text, img } = await c.req.json().catch(() => ({}));
  const txt = String(text || '').trim();
  if (txt.length < 1 || txt.length > 2000) return c.json({ error: 'Сообщение до 2000 символов' }, 400);
  const im = checkImg(img, 400000);
  if (im === 'big' || im === 'bad') return c.json({ error: 'Фото: JPG/PNG/WebP до ~300КБ' }, 400);
  const now = Date.now();
  await c.env.DB.prepare('INSERT INTO ticket_msgs(ticketId,userId,user,role,text,img,time) VALUES(?,?,?,?,?,?,?)')
    .bind(t.id, u.id, u.login, u.role, txt, im || null, now).run();
  await c.env.DB.prepare("UPDATE tickets SET updatedAt = ?, status = 'open' WHERE id = ?").bind(now, t.id).run();
  return c.json({ ok: true });
});

app.post('/api/tickets/:id/close', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const t = await c.env.DB.prepare('SELECT * FROM tickets WHERE id = ?').bind(c.req.param('id')).first();
  if (!ticketAccess(u, t)) return c.json({ error: 'Тикет не найден' }, 404);
  await c.env.DB.prepare("UPDATE tickets SET status = ?, updatedAt = ? WHERE id = ?").bind('closed', Date.now(), t.id).run();
  await addLog(c.env, 'ticket', `${u.login} закрыл тикет «${t.subject}»`, u.login);
  return c.json({ ok: true });
});

app.get('/api/staff/tickets', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  if (u.role !== 'admin' && u.role !== 'moder') return c.json({ error: 'Нет доступа' }, 403);
  const r = await c.env.DB.prepare('SELECT * FROM tickets ORDER BY updatedAt DESC LIMIT 100').all();
  return c.json(r.results || []);
});

app.delete('/api/admin/tickets/:id', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  await c.env.DB.prepare('DELETE FROM tickets WHERE id = ?').bind(c.req.param('id')).run();
  await c.env.DB.prepare('DELETE FROM ticket_msgs WHERE ticketId = ?').bind(c.req.param('id')).run();
  return c.json({ ok: true });
});

app.post('/api/promo/check', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { code: raw, orderId } = await c.req.json().catch(() => ({}));
  const code = String(raw || '').trim().toUpperCase();
  if (!code) return c.json({ error: 'Введи промокод' }, 400);
  const p = await c.env.DB.prepare('SELECT * FROM promos WHERE code = ?').bind(code).first();
  if (!p || !p.active) return c.json({ error: 'Промокод не найден' }, 400);
  if (p.used >= p.maxUses) return c.json({ error: 'Промокод закончился' }, 400);
  const was = await c.env.DB.prepare('SELECT 1 s FROM promo_uses WHERE code = ? AND userId = ?').bind(code, u.id).first();
  if (was) return c.json({ error: 'Уже использован' }, 400);
  if (p.kind === 'pct' || p.kind === 'fix') {
    if (!orderId) return c.json({ error: 'Скидочный код вводится в окне оплаты при покупке', kind: p.kind, value: p.value }, 400);
    const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ? AND userId = ?').bind(String(orderId), u.id).first();
    if (!o) return c.json({ error: 'Заказ не найден' }, 404);
    const products = await getSetting(c.env, 'products') || [];
    const prod = products.find(x => x.id === o.productId);
    const base = prod ? prod.price : o.price;
    const final = p.kind === 'pct' ? Math.max(1, Math.round(base * (100 - p.value) / 100)) : Math.max(1, base - p.value);
    return c.json({ ok: true, kind: p.kind, value: p.value, price: base, finalPrice: final, discountRub: base - final });
  }
  if (p.kind === 'sub') return c.json({ ok: true, kind: 'sub', days: p.value, text: '+' + p.value + ' дн. подписки' });
  return c.json({ ok: true, kind: 'balance', amountRub: p.value, text: '+' + p.value + '₽ на баланс' });
});
app.post('/api/promo/redeem', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { code: raw } = await c.req.json().catch(() => ({}));
  const code = String(raw || '').trim().toUpperCase();
  if (!code) return c.json({ error: 'Введи промокод' }, 400);
  const p = await c.env.DB.prepare('SELECT * FROM promos WHERE code = ?').bind(code).first();
  if (!p || !p.active) return c.json({ error: 'Промокод не найден' }, 400);
  if (p.used >= p.maxUses) return c.json({ error: 'Промокод закончился' }, 400);
  if (p.kind === 'pct' || p.kind === 'fix') return c.json({ error: 'Скидочный код вводится в окне оплаты' }, 400);
  
  const now = Date.now();
  const useIns = await c.env.DB.prepare('INSERT OR IGNORE INTO promo_uses(code,userId,at) VALUES(?,?,?)').bind(code, u.id, now).run();
  if (!useIns.meta || Number(useIns.meta.changes || 0) !== 1) {
    return c.json({ error: 'Уже использован' }, 400);
  }

  const promoUpd = await c.env.DB.prepare('UPDATE promos SET used = used + 1 WHERE code = ? AND used < maxUses AND active = 1').bind(code).run();
  if (!promoUpd.meta || Number(promoUpd.meta.changes || 0) !== 1) {
    await c.env.DB.prepare('DELETE FROM promo_uses WHERE code = ? AND userId = ?').bind(code, u.id).run();
    return c.json({ error: 'Промокод закончился' }, 400);
  }

  let text;
  if (p.kind === 'sub') {
    const base = u.subUntil > now ? u.subUntil : now;
    await c.env.DB.prepare('UPDATE users SET subUntil = ? WHERE id = ?').bind(base + p.value * 24 * 60 * 60 * 1000, u.id).run();
    text = '+' + p.value + ' дн. подписки';
  } else {
    await addBalance(c.env, u.id, p.value);
    await addTxn(c.env, u.id, p.value, 'Промокод ' + code);
    text = '+' + p.value + '₽ на баланс';
  }
  await addLog(c.env, 'promo', `${u.login} активировал промокод ${code}`, u.login);
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  return c.json({ ok: true, text, kind: p.kind, amountRub: p.kind === 'sub' ? null : p.value, days: p.kind === 'sub' ? p.value : null, user: publicUser(fresh) });
});

app.post('/api/admin/promos', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { code: raw, kind: k, value: v, maxUses: mu } = await c.req.json().catch(() => ({}));
  const code = String(raw || '').trim().toUpperCase();
  const kind = ['sub', 'pct', 'fix'].includes(k) ? k : 'balance';
  const value = Math.round(Number(v) || 0);
  const maxUses = Math.min(Math.max(parseInt(mu) || 1, 1), 100000);
  if (!/^[A-Z0-9-]{3,24}$/.test(code)) return c.json({ error: 'Код: 3-24 символа A-Z 0-9 -' }, 400);
  if (kind === 'pct' && (value < 1 || value > 90)) return c.json({ error: 'Скидка %: от 1 до 90' }, 400);
  else if (kind === 'fix' && (value < 1 || value > 10000)) return c.json({ error: 'Скидка ₽: от 1 до 10000' }, 400);
  else if (kind === 'sub' && (value < 1 || value > 365)) return c.json({ error: 'Дни: от 1 до 365' }, 400);
  else if (kind === 'balance' && (value < 1 || value > 100000)) return c.json({ error: 'Рубли: от 1 до 100000' }, 400);
  await c.env.DB.prepare('INSERT OR REPLACE INTO promos(code,kind,value,maxUses,used,active,createdAt) VALUES(?,?,?,?,0,1,?)')
    .bind(code, kind, value, maxUses, Date.now()).run();
  return c.json({ ok: true });
});

app.get('/api/admin/promos', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const r = await c.env.DB.prepare('SELECT * FROM promos ORDER BY createdAt DESC').all();
  return c.json(r.results || []);
});

app.patch('/api/admin/promos/:code', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const code = String(c.req.param('code') || '').toUpperCase();
  const { maxUses, value, active } = await c.req.json().catch(() => ({}));
  const sets = [], vals = [];
  if (maxUses !== undefined) { const mu = Math.min(Math.max(parseInt(maxUses) || 1, 1), 100000); sets.push('maxUses = ?'); vals.push(mu); }
  if (value !== undefined) { const v = Math.round(Number(value) || 0); if (v <= 0) return c.json({ error: 'Значение должно быть больше 0' }, 400); sets.push('value = ?'); vals.push(v); }
  if (active !== undefined) { sets.push('active = ?'); vals.push(active ? 1 : 0); }
  if (!sets.length) return c.json({ error: 'Нечего менять' }, 400);
  vals.push(code);
  const r = await c.env.DB.prepare('UPDATE promos SET ' + sets.join(', ') + ' WHERE code = ?').bind(...vals).run();
  if (!r.meta || Number(r.meta.changes || 0) !== 1) return c.json({ error: 'Промокод не найден' }, 404);
  return c.json({ ok: true });
});
app.delete('/api/admin/promos/:code', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  await c.env.DB.prepare('DELETE FROM promos WHERE code = ?').bind(c.req.param('code')).run();
  return c.json({ ok: true });
});

app.post('/api/avatar', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const rl = actRL(c); if (rl) return rl;
  const { img } = await c.req.json().catch(() => ({}));
  const im = checkImg(img, 200000);
  if (im === 'big' || im === 'bad') return c.json({ error: 'Только JPG/PNG/WebP до ~150КБ' }, 400);
  await c.env.DB.prepare('UPDATE users SET avatar = ? WHERE id = ?').bind(im, u.id).run();
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first());
  return c.json({ ok: true, user: publicUser(fresh) });
});

app.get('/api/ref/stats', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const ic = await c.env.DB.prepare('SELECT COUNT(*) c FROM users WHERE referredBy = ? OR referredBy = ?').bind(u.uuid || '', String(u.num || '')).first();
  const er = await c.env.DB.prepare("SELECT COALESCE(SUM(amount),0) s FROM txns WHERE userId = ? AND reason LIKE 'Реферальный%'").bind(u.id).first();
  return c.json({ invited: ic?.c || 0, earned: er?.s || 0, code: u.uuid || String(u.num || '') });
});

async function approveOrder(env, orderId, adminLogin) {
  const o = await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(orderId).first();
  if (!o) return null;
  if (o.status !== 'paid') await fulfill(env, o, 'Админ ' + adminLogin);
  return await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(orderId).first();
}

app.post('/api/admin/orders/approve', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await approveOrder(c.env, orderId, u.login);
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  return c.json({ ok: true, order: o });
});

app.post('/api/admin/orders/reject', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { orderId } = await c.req.json().catch(() => ({}));
  const o = await c.env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(orderId).first();
  if (!o) return c.json({ error: 'Заказ не найден' }, 404);
  await c.env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?').bind('rejected', o.id).run();
  await addLog(c.env, 'pay', `Админ отклонил заказ ${o.id}`, u.login);
  return c.json({ ok: true });
});

app.put('/api/admin/settings', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const s = await c.req.json().catch(() => ({}));
  if (s.products) await setSetting(c.env, 'products', s.products);
  for (const k of ['clientName', 'game', 'version', 'status', 'statusColor', 'loaderVersion', 'downloadUrl', 'news', 'payInstructions', 'payCardLink', 'payCrypto', 'funpayLink', 'testPay', 'moderCanBan', 'refPercent', 'recaptchaKey', 'seoTitle', 'seoDescription', 'seoKeywords', 'crystalpayLink']) {
    if (s[k] !== undefined) await setSetting(c.env, k, s[k]);
  }
  await addLog(c.env, 'settings', 'Админ изменил настройки сайта', u.login);
  return c.json(await getAllSettings(c.env));
});

app.post('/api/admin/reset-hwid', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { login } = await c.req.json().catch(() => ({}));
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  await c.env.DB.prepare('UPDATE users SET hwid = ? WHERE id = ?').bind('', t.id).run();
  return c.json({ ok: true });
});

app.post('/api/admin/balance', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { login, amount: raw } = await c.req.json().catch(() => ({}));
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  const amount = Math.round(Number(raw) || 0);
  if (!amount || Math.abs(amount) > 100000) return c.json({ error: 'Сумма от 1 до 100000, минус — снять' }, 400);
  await addBalance(c.env, t.id, amount);
  await addTxn(c.env, t.id, amount, 'Начисление админом');
  await addLog(c.env, 'pay', `Админ ${amount > 0 ? 'пополнил' : 'снял'} ${t.login}: ${amount}₽`, u.login);
  const fresh = rowToUser(await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(t.id).first());
  return c.json({ ok: true, user: publicUser(fresh) });
});

app.post('/api/admin/daily-reset', async (c) => {
  const u = await needAuth(c);
  if (u instanceof Response) return u;
  const no = needAdmin(u, c);
  if (no) return no;
  const { login } = await c.req.json().catch(() => ({}));
  const t = await findUser(c.env, login);
  if (!t) return c.json({ error: 'Юзер не найден' }, 404);
  await c.env.DB.prepare('UPDATE users SET lastDaily = 0 WHERE id = ?').bind(t.id).run();
  await addLog(c.env, 'daily', `Админ сбросил ежедневку: ${t.login}`, u.login);
  return c.json({ ok: true });
});

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (/^\/(api|chat|dm|net)(\/|$)/.test(url.pathname)) return app.fetch(req, env);
    try {
      return await env.ASSETS.fetch(req);
    } catch (e) {
      return new Response("<!DOCTYPE html>\n<html lang=\"ru\">\n<head>\n<meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Страница не найдена — ReflexDLC</title>\n<meta name=\"robots\" content=\"noindex\">\n<link rel=\"icon\" type=\"image/svg+xml\" href=\"/icon.svg\">\n<style>\n  :root{--bg:#0b0b0e;--card:#14131b;--line:#232330;--txt:#e8e8ef;--mut:#9a9ab0;--acc:#8b5cf6}\n  *{margin:0;padding:0;box-sizing:border-box;font-family:'Segoe UI',system-ui,-apple-system,sans-serif}\n  body{background:radial-gradient(1200px 700px at 50% -10%,#1d1a33 0%,var(--bg) 55%);color:var(--txt);min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:24px}\n  img{width:64px;height:64px;border-radius:16px;box-shadow:0 0 60px rgba(139,92,246,.35)}\n  h1{font-size:clamp(72px,18vw,140px);font-weight:800;letter-spacing:-.03em;margin:18px 0 4px;background:linear-gradient(180deg,#fff 20%,#7a7a99 100%);-webkit-background-clip:text;background-clip:text;color:transparent}\n  p{color:var(--mut);max-width:46ch;line-height:1.6;font-size:16px}\n  .hint{margin-top:10px;font-size:13px;color:#6d6d84}\n  .row{display:flex;gap:12px;margin-top:26px;flex-wrap:wrap;justify-content:center}\n  a.btn{display:inline-flex;align-items:center;gap:8px;text-decoration:none;border-radius:12px;padding:12px 20px;font-size:14px;font-weight:600;background:var(--acc);color:#0b0b0e}\n  a.btn:hover{filter:brightness(1.08)}\n  a.ghost{background:transparent;color:var(--txt);border:1px solid var(--line)}\n  a.ghost:hover{border-color:#3a3a4f}\n</style>\n</head>\n<body>\n  <img src=\"/icon.svg\" alt=\"ReflexDLC\" width=\"64\" height=\"64\">\n  <h1>404</h1>\n  <p>Такого адреса нет — возможно, ссылка устарела или вы ошиблись в адресе.</p>\n  <p class=\"hint\">ReflexDLC — чит для Minecraft 1.12.2 / 1.16.5: FunTime · VonTime · SpookyTime · HolyWorld.</p>\n  <div class=\"row\">\n    <a class=\"btn\" href=\"/\">На главную</a>\n    <a class=\"btn ghost\" href=\"/cabinet.html\">Личный кабинет</a>\n  </div>\n</body>\n</html>", {
        status: 404,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY'
        }
      });
    }
  },
  
  // Фолбэк-опрос платежных шлюзов (каждую минуту)
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      try {
        await ensureReady(env);
        
        // 1. CryptoBot опрос неоплаченных инвойсов
        const tok = env.CRYPTOBOT_TOKEN || '';
        if (tok) {
          const rows = await env.DB.prepare('SELECT cp.invoice, cp.orderId, o.status, o.price FROM cryptobot_pay cp JOIN orders o ON o.id = cp.orderId WHERE o.status IN (\'pending\', \'processing\')').all();
          const list = rows.results || [];
          if (list.length) {
            const ids = list.slice(0, 60).map(r => r.invoice).join(',');
            const r2 = await fetch('https://pay.crypt.bot/api/getInvoices?invoice_ids=' + encodeURIComponent(ids), { headers: { 'Crypto-Pay-API-Token': tok } });
            const j2 = await r2.json();
            const items = (j2 && j2.result && j2.result.items) || [];
            for (const it of items) {
              if (!it || it.status !== 'paid') continue;
              const row = list.find(x => String(x.invoice) === String(it.invoice_id));
              if (!row || row.status === 'paid') continue;
              const o = await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(row.orderId).first();
              if (!o || o.status === 'paid') continue;
              const fa = it.fiat_amount !== undefined && it.fiat_amount !== null ? Number(it.fiat_amount) : 0;
              if (fa > 0 && Number(o.price) > 0 && fa < o.price - 1) {
                await addLog(env, 'pay', `Недоплата ${o.id} (CryptoBot cron): ${fa} из ${o.price}`, 'cryptobot');
                continue;
              }
              await fulfill(env, o, 'CryptoBot (cron)');
            }
          }
        }

        // 2. CrystalPay опрос через актуальный эндпоинт /v3/invoice/info/
        const clogin = env.CRYSTAL_LOGIN || '', csecret = env.CRYSTAL_SECRET || '';
        if (clogin && csecret) {
          const crows = await env.DB.prepare('SELECT c.invoice AS invoice, c.orderId AS orderId FROM crystal_pay c JOIN orders o ON o.id = c.orderId WHERE o.status IN (\'pending\', \'processing\') LIMIT 15').all();
          for (const row of (crows.results || [])) {
            try {
              const rr = await fetch('https://api.crystalpay.io/v3/invoice/info/', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  auth_login: clogin,
                  auth_secret: csecret,
                  id: row.invoice
                })
              });
              const jj = await rr.json();
              if (jj && !jj.error) {
                const inv = jj.result || jj;
                const st = String(inv.state || inv.status || '');
                if (/^pay(ed)?$/i.test(st)) {
                  const o2 = await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(row.orderId).first();
                  if (o2 && o2.status !== 'paid') {
                    const paid = Number(inv.amount || inv.rub_amount || inv.amount_payed || 0);
                    if (paid > 0 && Number(o2.price) > 0 && paid < o2.price - 1) {
                      await addLog(env, 'pay', `Недоплата ${o2.id} (CrystalPay cron): ${paid} из ${o2.price}`, 'crystalpay');
                      continue;
                    }
                    await fulfill(env, o2, 'CrystalPay (cron)');
                  }
                }
              }
            } catch (e) {}
          }
        }
      } catch (e) {}
    })());
  }
};
