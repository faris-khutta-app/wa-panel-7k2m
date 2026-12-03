const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const QRCode = require('qrcode');
const { Client, LocalAuth } = require('whatsapp-web.js');

const PORT = process.env.PORT || 3000;
const PANEL_PASSWORD = process.env.PANEL_PASSWORD || '';
if (!PANEL_PASSWORD) {
  console.error('PANEL_PASSWORD is not set. Refusing to start.');
  process.exit(1);
}
const SECRET = process.env.SESSION_SECRET ||
  crypto.createHash('sha256').update('wa-panel:' + PANEL_PASSWORD).digest('hex');
const COOKIE = 'wa_panel';
const MAX_AGE_MS = 12 * 60 * 60 * 1000;
const CHROME = process.env.CHROME_PATH || (fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));

// ---------- auth (stateless signed cookie) ----------
function sign(v) { return crypto.createHmac('sha256', SECRET).update(v).digest('hex'); }
function makeToken() { const exp = String(Date.now() + MAX_AGE_MS); return exp + '.' + sign(exp); }
function safeEq(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function isAuthed(req) {
  const t = parseCookies(req)[COOKIE];
  if (!t) return false;
  const [exp, sig] = t.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return safeEq(sig, sign(exp));
}
function requireAuth(req, res, next) {
  if (isAuthed(req)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ success: false, error: 'يجب تسجيل الدخول أولاً.' });
  return res.redirect('/login');
}
const fails = new Map();
function locked(ip) {
  const f = fails.get(ip);
  return f && f.count >= 5 && Date.now() - f.last < 10 * 60 * 1000;
}

app.get('/healthz', (req, res) => res.type('text').send('ok'));
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'login.html')));
app.post('/login', (req, res) => {
  const ip = req.ip;
  if (locked(ip)) return res.redirect('/login?e=locked');
  if (safeEq(req.body.password || '', PANEL_PASSWORD)) {
    fails.delete(ip);
    res.setHeader('Set-Cookie', `${COOKIE}=${encodeURIComponent(makeToken())}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${MAX_AGE_MS / 1000}`);
    return res.redirect('/');
  }
  const f = fails.get(ip) || { count: 0, last: 0 };
  f.count += 1; f.last = Date.now(); fails.set(ip, f);
  return res.redirect('/login?e=bad');
});
app.post('/panel-logout', (req, res) => {
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`);
  res.redirect('/login');
});

// ---------- WhatsApp client ----------
let state = 'idle'; // idle | starting | waiting_code | authenticated | ready | disconnected | error
let pairingCode = null;
let pairingPhone = null;
let lastQr = null;
let clientInfo = null;
let lastError = null;
let waClient = null;

function cleanDigits(raw) {
  let d = String(raw || '').replace(/[^\d]/g, '');
  if (d.startsWith('00')) d = d.slice(2);
  return d;
}

async function destroyClient() {
  const c = waClient;
  waClient = null;
  if (c) { try { await c.destroy(); } catch (e) { /* ignore */ } }
}

function startClient({ phone, restoreOnly } = {}) {
  state = 'starting'; pairingCode = null; lastQr = null; clientInfo = null; lastError = null;
  pairingPhone = phone || null;
  const opts = {
    authStrategy: new LocalAuth({ dataPath: path.join(__dirname, '.wwebjs_auth') }),
    puppeteer: {
      headless: true,
      executablePath: CHROME,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-gpu',
        '--no-zygote', '--disable-extensions', '--disable-background-networking',
        '--js-flags=--max-old-space-size=256']
    }
  };
  if (phone) opts.pairWithPhoneNumber = { phoneNumber: phone, showNotification: true, intervalMs: 160000 };
  const client = new Client(opts);
  waClient = client;
  client.on('code', (code) => { if (waClient !== client) return; pairingCode = code; state = 'waiting_code'; });
  client.on('qr', (qr) => {
    if (waClient !== client) return;
    lastQr = qr;
    if (restoreOnly) { // no saved session; do not keep a browser open for nothing
      state = 'idle'; destroyClient();
    }
  });
  client.on('authenticated', () => { if (waClient !== client) return; state = 'authenticated'; pairingCode = null; });
  client.on('ready', () => {
    if (waClient !== client) return;
    state = 'ready'; pairingCode = null;
    clientInfo = { name: client.info?.pushname || '', number: client.info?.wid?.user || '' };
  });
  client.on('auth_failure', (m) => { if (waClient !== client) return; state = 'error'; lastError = 'فشل التحقق من الجلسة'; console.error('auth_failure', m); });
  client.on('disconnected', (r) => { if (waClient !== client) return; state = 'disconnected'; clientInfo = null; console.log('disconnected', r); });
  client.initialize().catch((e) => {
    if (waClient !== client) return;
    state = 'error'; lastError = 'تعذر تشغيل المتصفح الداخلي: ' + (e.message || e); console.error(e);
  });
}

// resume a saved session after restart, if one exists
if (fs.existsSync(path.join(__dirname, '.wwebjs_auth'))) startClient({ restoreOnly: true });

const STATE_AR = {
  idle: 'غير مربوط. أدخل رقم جوالك لطلب كود الربط.',
  starting: 'جارٍ تشغيل الاتصال. قد يستغرق الأمر حتى دقيقة.',
  waiting_code: 'كود الربط جاهز. أدخله في واتساب على جوالك.',
  authenticated: 'تم قبول الكود، جارٍ تجهيز الحساب.',
  ready: 'متصل وجاهز للإرسال.',
  disconnected: 'انقطع الاتصال. اطلب كود ربط جديد.',
  error: 'حدث خطأ. اطلب كود ربط جديد.'
};

function statusPayload() {
  return {
    state, message: STATE_AR[state] || state, ready: state === 'ready',
    code: pairingCode, phone: pairingPhone, info: clientInfo, error: lastError
  };
}

app.use('/api', requireAuth);
app.get('/api/status', (req, res) => res.json(statusPayload()));

app.post('/api/pair', async (req, res) => {
  const phone = cleanDigits(req.body && req.body.number);
  if (phone.length < 8 || phone.length > 15) {
    return res.status(400).json({ success: false, error: 'رقم الجوال غير صحيح. اكتبه بصيغة دولية بدون علامة زائد، مثل 966555745881.' });
  }
  await destroyClient();
  startClient({ phone });
  res.json({ success: true });
});

app.post('/api/cancel', async (req, res) => {
  await destroyClient();
  state = 'idle'; pairingCode = null; res.json({ success: true });
});

// Fallback only (not used by the page): request a QR, then GET /api/qr.png
app.post('/api/start-qr', async (req, res) => { await destroyClient(); startClient({}); res.json({ success: true }); });
app.get('/api/qr.png', async (req, res) => {
  if (!lastQr) return res.status(404).json({ success: false, error: 'لا يوجد رمز حاليًا.' });
  res.type('png').send(await QRCode.toBuffer(lastQr, { width: 300, margin: 2 }));
});

app.post('/api/send', async (req, res) => {
  if (state !== 'ready' || !waClient) {
    return res.status(503).json({ success: false, error: 'واتساب غير مربوط حاليًا. اربطه أولاً.' });
  }
  const number = cleanDigits(req.body && req.body.number);
  const message = req.body && req.body.message;
  if (number.length < 8 || number.length > 15) return res.status(400).json({ success: false, error: 'رقم المستلم غير صحيح. اكتبه بصيغة دولية بدون علامة زائد.' });
  if (!message || !String(message).trim()) return res.status(400).json({ success: false, error: 'اكتب نص الرسالة.' });
  try {
    const id = await waClient.getNumberId(number);
    if (!id) return res.status(404).json({ success: false, error: 'هذا الرقم غير مسجل في واتساب.' });
    const sent = await waClient.sendMessage(id._serialized, String(message));
    res.json({ success: true, to: number, messageId: sent.id?._serialized || null });
  } catch (e) {
    console.error('send error', e);
    res.status(500).json({ success: false, error: 'تعذر الإرسال: ' + (e.message || 'خطأ غير معروف') });
  }
});

app.post('/api/logout', async (req, res) => {
  try { if (waClient) await waClient.logout(); } catch (e) { /* ignore */ }
  await destroyClient();
  state = 'idle'; pairingCode = null; clientInfo = null;
  res.json({ success: true });
});

app.get('/', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.use((req, res) => res.status(404).type('text').send('غير موجود'));

app.listen(PORT, () => console.log('listening on ' + PORT));

// keep the free instance awake (it sleeps after ~15 min without inbound traffic)
const SELF = process.env.RENDER_EXTERNAL_URL;
if (SELF && process.env.KEEP_ALIVE !== '0') {
  setInterval(() => { fetch(SELF + '/healthz').catch(() => {}); }, 10 * 60 * 1000);
}
