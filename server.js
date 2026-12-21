'use strict';

// Braspag/Cielo MPI V3 (server-to-server) - captura de Cavv/Xid/Eci/Version/ReferenceID.
// O access_token NUNCA é enviado ao front-end: fica em memória, associado a um sessionId.

const path = require('path');
const crypto = require('crypto');
const express = require('express');

const app = express();
const PORT = process.env.PORT || 3000;

const MPI_HOSTS = {
  PRD: 'https://mpi.braspag.com.br',
  SDB: 'https://mpisandbox.braspag.com.br',
};

const SESSION_TTL_MS = 18 * 60 * 1000; // < 20 min de validade do access_token
const sessions = new Map();

app.disable('x-powered-by');
app.set('trust proxy', true);
app.use(express.json({ limit: '32kb' }));

function envName() {
  const e = String(process.env.BRASPAG_ENV || 'PRD').toUpperCase();
  return MPI_HOSTS[e] ? e : 'PRD';
}
function mpiBase() {
  return MPI_HOSTS[envName()];
}

function cleanIp(raw) {
  if (!raw) return '';
  let ip = String(raw).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') ip = '127.0.0.1';
  return ip;
}
function clientIp(req) {
  const candidates = [];
  const xff = req.headers['x-forwarded-for'];
  if (xff) candidates.push(...String(xff).split(',').map((s) => s.trim()));
  if (req.headers['x-real-ip']) candidates.push(String(req.headers['x-real-ip']).trim());
  if (req.socket && req.socket.remoteAddress) candidates.push(req.socket.remoteAddress);
  const cleaned = candidates.map(cleanIp).filter(Boolean);
  return cleaned.find((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) || cleaned[0] || '';
}
function requestOrigin(req) {
  const o = req.headers.origin;
  if (o && /^https?:\/\//.test(o)) return o;
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
  return proto + '://' + req.get('host');
}

function isConfigured() {
  return Boolean(
    process.env.BRASPAG_CLIENT_ID &&
      process.env.BRASPAG_CLIENT_SECRET &&
      process.env.BRASPAG_EC &&
      process.env.BRASPAG_MERCHANT_NAME &&
      process.env.BRASPAG_MCC
  );
}

async function callMpi(pathname, { headers = {}, body }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);
  try {
    const r = await fetch(mpiBase() + pathname, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...headers },
      body: JSON.stringify(body || {}),
      signal: controller.signal,
    });
    const text = await r.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = null;
    }
    return { ok: r.ok, status: r.status, data, text };
  } finally {
    clearTimeout(timer);
  }
}

function upstreamError(res, step, r) {
  console.error('[' + step + '] Braspag respondeu HTTP', r.status);
  const status = r.status >= 400 && r.status < 600 ? r.status : 502;
  return res.status(status).json({
    error: 'braspag_' + step + '_error',
    step,
    status: r.status,
    message: 'Falha na operação ' + step.toUpperCase() + ' do MPI V3.',
    details: r.data !== null ? r.data : String(r.text || '').slice(0, 1000),
  });
}

// AUTH: obtém um access_token novo (uso exclusivo no back-end).
async function authToken() {
  const basic = Buffer.from(
    process.env.BRASPAG_CLIENT_ID + ':' + process.env.BRASPAG_CLIENT_SECRET,
    'utf8'
  ).toString('base64');
  return callMpi('/v3/auth/token', {
    headers: { Authorization: 'Basic ' + basic },
    body: {
      EstablishmentCode: process.env.BRASPAG_EC,
      MerchantName: process.env.BRASPAG_MERCHANT_NAME,
      MCC: process.env.BRASPAG_MCC,
    },
  });
}

function sweepSessions() {
  const now = Date.now();
  for (const [id, s] of sessions) if (now - s.createdAt > SESSION_TTL_MS) sessions.delete(id);
}
setInterval(sweepSessions, 60 * 1000).unref();

function getSession(id) {
  if (!id || typeof id !== 'string') return null;
  const s = sessions.get(id);
  if (!s) return null;
  if (Date.now() - s.createdAt > SESSION_TTL_MS) {
    sessions.delete(id);
    return null;
  }
  return s;
}

const digits = (v) => String(v == null ? '' : v).replace(/\D/g, '');
const str = (v, max) => {
  const s = String(v == null ? '' : v).trim();
  return max ? s.slice(0, max) : s;
};

function normalizeAuthentication(a) {
  a = a || {};
  return {
    Cavv: a.Cavv ?? a.cavv ?? null,
    Xid: a.Xid ?? a.xid ?? null,
    Eci: a.Eci ?? a.eci ?? null,
    Version: a.Version ?? a.version ?? null,
    DirectoryServerTransactionId: a.DirectoryServerTransactionId ?? a.directoryServerTransactionId ?? null,
  };
}
function normalizeChallenge(c) {
  if (!c) return null;
  return {
    AcsUrl: c.AcsUrl ?? c.acsUrl ?? null,
    Pareq: c.Pareq ?? c.pareq ?? null,
    TransactionId: c.TransactionId ?? c.transactionId ?? null,
  };
}
function normalizeStatus(d) {
  const s = d && (d.Status ?? d.status);
  return s === undefined || s === null ? null : Number(s);
}
function normalizeReason(d) {
  const r = d && (d.Reason ?? d.reason);
  if (!r) return null;
  return { Code: r.Code ?? r.code ?? null, Message: r.Message ?? r.message ?? null };
}

app.get('/health', (req, res) => res.status(200).json({ ok: true }));

app.get('/api/ip', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ ip: clientIp(req) });
});

app.get('/api/config', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ environment: envName(), mpi: 'V3', configured: isConfigured() });
});

// Verificação de credenciais: faz AUTH + INIT e responde só se funcionou (sem tokens).
app.post('/api/auth-check', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!isConfigured()) {
    return res.status(500).json({ ok: false, error: 'server_not_configured' });
  }
  try {
    const a = await authToken();
    if (!a.ok || !a.data || !a.data.access_token) {
      return res.status(a.ok ? 502 : a.status).json({
        ok: false, step: 'auth', status: a.status,
        details: a.data !== null ? a.data : String(a.text || '').slice(0, 500),
      });
    }
    const i = await callMpi('/v3/3ds/init', {
      headers: { Authorization: 'Bearer ' + a.data.access_token },
      body: { orderNumber: 'CHK-' + Date.now(), currency: '986', amount: '100' },
    });
    const initOk = Boolean(i.ok && i.data && (i.data.referenceId || i.data.ReferenceId));
    return res.status(initOk ? 200 : 502).json({
      ok: initOk,
      environment: envName(),
      auth: { ok: true, token_type: a.data.token_type || 'bearer', expires_in: a.data.expires_in },
      init: { ok: initOk, status: i.status, referenceIdReceived: initOk, initTokenReceived: Boolean(i.data && (i.data.token || i.data.Token)) },
      ...(initOk ? {} : { details: i.data !== null ? i.data : String(i.text || '').slice(0, 500) }),
    });
  } catch (err) {
    console.error('[auth-check] erro:', err && err.name === 'AbortError' ? 'timeout' : err && err.message);
    return res.status(502).json({ ok: false, error: 'braspag_unreachable' });
  }
});

// INIT: AUTH + INIT. Devolve sessionId, referenceId e o token do INIT (pode ir ao front-end).
app.post('/api/init', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!isConfigured()) {
    return res.status(500).json({ error: 'server_not_configured', message: 'Credenciais Braspag não configuradas no servidor.' });
  }
  const body = req.body || {};
  const orderNumber = str(body.orderNumber, 50) || 'PED-' + Date.now();
  const amount = digits(body.amount) || '0';
  try {
    const a = await authToken();
    if (!a.ok || !a.data || !a.data.access_token) return upstreamError(res, 'auth', a);

    const i = await callMpi('/v3/3ds/init', {
      headers: { Authorization: 'Bearer ' + a.data.access_token },
      body: { orderNumber, currency: '986', amount },
    });
    const referenceId = i.data && (i.data.referenceId || i.data.ReferenceId);
    const token = i.data && (i.data.token || i.data.Token);
    if (!i.ok || !referenceId || !token) return upstreamError(res, 'init', i);

    const sessionId = crypto.randomUUID();
    sessions.set(sessionId, {
      createdAt: Date.now(),
      accessToken: a.data.access_token,
      referenceId,
      orderNumber,
      amount,
      enrolled: false,
      validated: false,
      card: null,
    });
    return res.json({ sessionId, referenceId, token, orderNumber, environment: envName() });
  } catch (err) {
    console.error('[init] erro:', err && err.name === 'AbortError' ? 'timeout' : err && err.message);
    return res.status(502).json({ error: 'braspag_unreachable', message: 'Não foi possível conectar à Braspag.' });
  }
});

// ENROLL
app.post('/api/enroll', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const b = req.body || {};
  const s = getSession(b.sessionId);
  if (!s) return res.status(410).json({ error: 'session_expired', message: 'Sessão 3DS expirada ou inexistente. Tente novamente.' });
  if (s.enrolled) return res.status(409).json({ error: 'already_enrolled', message: 'Esta sessão já foi usada no ENROLL. Inicie uma nova autenticação.' });

  const cardNumber = digits(b.cardNumber);
  const expMonth = parseInt(digits(b.expirationMonth), 10);
  let expYear = parseInt(digits(b.expirationYear), 10);
  if (expYear && expYear < 100) expYear += 2000;
  const amount = parseInt(digits(b.amount) || s.amount, 10) || 0;
  const paymentMethod = String(b.paymentMethod || 'debit').toLowerCase() === 'credit' ? 'credit' : 'debit';
  const installments = paymentMethod === 'debit' ? 1 : Math.max(1, parseInt(digits(b.installments), 10) || 1);

  const missing = [];
  if (!cardNumber) missing.push('cardNumber');
  if (!(expMonth >= 1 && expMonth <= 12)) missing.push('expirationMonth');
  if (!expYear) missing.push('expirationYear');
  if (!amount) missing.push('amount');
  for (const f of ['name', 'phone', 'email', 'street1', 'city', 'state', 'zip']) if (!str(b[f])) missing.push(f);
  if (missing.length) return res.status(400).json({ error: 'missing_fields', message: 'Campos obrigatórios ausentes ou inválidos: ' + missing.join(', ') });

  const orderNumber = str(b.orderNumber, 50) || s.orderNumber;
  const bi = b.browserInfo || {};
  const phone = digits(b.phone);

  const payload = {
    ReferenceId: s.referenceId,
    TransactionMode: 'S',
    MerchantUrl: requestOrigin(req).slice(0, 100),
    OrderNumber: orderNumber,
    Currency: 'BRL',
    TotalAmount: amount,
    Installments: installments,
    ShipToSameAsBillTo: true,
    Card: {
      PaymentMethod: paymentMethod,
      CardNumber: cardNumber,
      ExpirationMonth: expMonth,
      ExpirationYear: expYear,
    },
    BillTo: {
      Name: str(b.name, 120),
      PhoneNumber: phone,
      Email: str(b.email, 255),
      Street1: str(b.street1, 60),
      City: str(b.city, 50),
      State: str(b.state, 2).toUpperCase(),
      ZipCode: digits(b.zip).slice(0, 8),
      Country: 'BR',
    },
    CartItems: [{ Name: 'Pedido ' + orderNumber, Description: 'Pedido ' + orderNumber, Sku: orderNumber, Quantity: 1, UnitPrice: amount }],
    DeviceInfo: { IpAddress: clientIp(req), Channel: 'Browser' },
    Order: { ProductCode: 'PHY' },
    AuthNotifyOnly: false,
    ChallengeWindowSize: 'FullScreen',
    BrowserInfo: {
      UserAgent: str(bi.userAgent || req.headers['user-agent'], 2048),
      ScreenWidth: str(bi.screenWidth) || '0',
      ScreenHeight: str(bi.screenHeight) || '0',
      ColorDepth: str(bi.colorDepth) || '24',
      TimeZoneOffset: str(bi.timeZoneOffset) || '180',
      Language: str(bi.language) || 'pt-BR',
      JavaEnabled: bi.javaEnabled === 'Y' ? 'Y' : 'N',
      JavaScriptEnabled: 'Y',
    },
  };
  if (str(b.street2)) payload.BillTo.Street2 = str(b.street2, 60);
  const customerId = digits(b.customerId);
  if (customerId) payload.BillTo.CustomerId = customerId;

  s.enrolled = true;
  s.orderNumber = orderNumber;
  s.amount = String(amount);
  s.card = { cardNumber, expMonth, expYear, customerId };
  s.paymentMethod = paymentMethod;

  try {
    const r = await callMpi('/v3/3ds/enroll', {
      headers: { Authorization: 'Bearer ' + s.accessToken },
      body: payload,
    });
    if (!r.ok || !r.data) return upstreamError(res, 'enroll', r);

    const status = normalizeStatus(r.data);
    const authentication = normalizeAuthentication(r.data.Authentication ?? r.data.authentication);
    const challenge = normalizeChallenge(r.data.Challenge ?? r.data.challenge);
    if (challenge && challenge.TransactionId) s.challengeTransactionId = challenge.TransactionId;

    return res.json({
      status,
      reason: normalizeReason(r.data),
      authentication,
      challenge: status === 2 ? challenge : null,
      referenceId: s.referenceId,
      orderNumber,
      paymentMethod,
    });
  } catch (err) {
    console.error('[enroll] erro:', err && err.name === 'AbortError' ? 'timeout' : err && err.message);
    return res.status(502).json({ error: 'braspag_unreachable', message: 'Não foi possível conectar à Braspag.' });
  }
});

// VALIDATE (após o desafio)
app.post('/api/validate', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const b = req.body || {};
  const s = getSession(b.sessionId);
  if (!s) return res.status(410).json({ error: 'session_expired', message: 'Sessão 3DS expirada ou inexistente. Tente novamente.' });
  if (!s.enrolled || !s.card) return res.status(409).json({ error: 'not_enrolled', message: 'Sessão ainda não passou pelo ENROLL.' });

  const transactionId = str(b.transactionId, 40) || s.challengeTransactionId;
  if (!transactionId) return res.status(400).json({ error: 'missing_fields', message: 'transactionId ausente.' });

  const payload = {
    ordernumber: s.orderNumber,
    currency: 'BRL',
    totalamount: String(s.amount),
    card: {
      cardnumber: s.card.cardNumber,
      expirationmonth: s.card.expMonth,
      expirationyear: s.card.expYear,
    },
    transactionId,
  };
  if (s.card.customerId) payload.billToCustomerId = s.card.customerId;

  try {
    const r = await callMpi('/v3/3ds/validate', {
      headers: { Authorization: 'Bearer ' + s.accessToken },
      body: payload,
    });
    if (!r.ok || !r.data) return upstreamError(res, 'validate', r);
    s.validated = true;
    return res.json({
      status: normalizeStatus(r.data),
      reason: normalizeReason(r.data),
      authentication: normalizeAuthentication(r.data.Authentication ?? r.data.authentication),
      referenceId: s.referenceId,
      orderNumber: s.orderNumber,
      paymentMethod: s.paymentMethod,
    });
  } catch (err) {
    console.error('[validate] erro:', err && err.name === 'AbortError' ? 'timeout' : err && err.message);
    return res.status(502).json({ error: 'braspag_unreachable', message: 'Não foi possível conectar à Braspag.' });
  }
});

app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, '0.0.0.0', () => {
  console.log('braspag-3ds-capture (MPI V3) ouvindo na porta ' + PORT + ' (ambiente ' + envName() + ')');
});
