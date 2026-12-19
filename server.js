// Fils Pay — a Stripe-style payment platform demo (simulated money only).
// Zero dependencies. Run: node server.js   then open http://localhost:4242
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 4242);
const DATA_FILE = path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

// ---- Business model (the platform's pricing) -------------------------------
const PRICING = {
  card:   { percent: 2.5, fixed: 250 },   // 2.5% + 250 IQD per successful card payment
  wallet: { percent: 1.5, fixed: 0 },     // 1.5% for mobile-wallet payments
  payout_fee: 1000,                        // flat IQD per payout to a merchant's bank
  refund_fee_returned: false,              // like Stripe: the processing fee is kept on refund
};
const SETTLEMENT_SECONDS = Number(process.env.SETTLEMENT_SECONDS || 60); // demo stand-in for T+2 days
const MAX_AMOUNT = 50_000_000; // risk rule: single payment cap in IQD
const MIN_AMOUNT = 1000;

// ---- Storage ---------------------------------------------------------------
function emptyDb() {
  return {
    admin_token: 'adm_' + rand(24),
    merchants: {}, api_keys: {}, payment_intents: {}, refunds: {},
    balance_txns: {}, payouts: {}, webhook_endpoints: {}, events: {}, idempotency: {},
  };
}
let db = fs.existsSync(DATA_FILE) ? JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) : emptyDb();
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)), 50);
}

// ---- Helpers ---------------------------------------------------------------
function rand(n) { return crypto.randomBytes(n).toString('base64url').slice(0, n); }
function id(prefix) { return `${prefix}_${rand(20)}`; }
function now() { return Math.floor(Date.now() / 1000); }
function sha256(s) { return crypto.createHash('sha256').update(s).digest('hex'); }

class ApiError extends Error {
  constructor(status, type, code, message) { super(message); Object.assign(this, { status, type, code }); }
}
const bad = (code, msg) => new ApiError(400, 'invalid_request_error', code, msg);
const notFound = (what) => new ApiError(404, 'invalid_request_error', 'resource_missing', `No such ${what}`);

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(body, null, 2));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) { reject(bad('body_too_large', 'Body too large')); req.destroy(); } });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { reject(bad('invalid_json', 'Body must be JSON')); }
    });
  });
}

function intAmount(v, field = 'amount') {
  if (!Number.isInteger(v) || v <= 0) throw bad('parameter_invalid', `${field} must be a positive whole number of IQD`);
  return v;
}

function luhn(num) {
  let sum = 0, alt = false;
  for (let i = num.length - 1; i >= 0; i--) {
    let d = +num[i];
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d; alt = !alt;
  }
  return sum % 10 === 0;
}

function feeFor(type, amount) {
  const p = PRICING[type];
  return Math.round(amount * p.percent / 100) + p.fixed;
}

// ---- Auth ------------------------------------------------------------------
function authMerchant(req) {
  const h = req.headers.authorization || '';
  const key = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  const rec = key && db.api_keys[sha256(key)];
  if (!rec || rec.revoked) throw new ApiError(401, 'authentication_error', 'invalid_api_key', 'Invalid API key. Send: Authorization: Bearer sk_test_...');
  const m = db.merchants[rec.merchant];
  if (!m) throw new ApiError(401, 'authentication_error', 'invalid_api_key', 'Merchant not found');
  return m;
}

// Only trust X-Forwarded-For behind your own proxy (TRUST_PROXY=1); otherwise attackers could spoof it to dodge IP velocity rules.
function clientIp(req) { const xff = process.env.TRUST_PROXY ? req.headers['x-forwarded-for'] : ''; return String(xff || req.socket.remoteAddress || '').split(',')[0].trim(); }

function authAdmin(req) {
  const h = req.headers.authorization || '';
  if (h !== `Bearer ${db.admin_token}`) throw new ApiError(401, 'authentication_error', 'invalid_admin_token', 'Admin token required');
}

// ---- Events & webhooks -----------------------------------------------------
function emit(merchantId, type, object) {
  const ev = { id: id('evt'), object: 'event', type, merchant: merchantId, created: now(), data: { object }, deliveries: [] };
  db.events[ev.id] = ev;
  save();
  for (const ep of Object.values(db.webhook_endpoints)) {
    if (ep.merchant === merchantId && !ep.disabled) deliver(ep, ev, 1);
  }
  return ev;
}

async function deliver(ep, ev, attempt) {
  const payload = JSON.stringify({ id: ev.id, type: ev.type, created: ev.created, data: ev.data });
  const ts = now();
  const sig = crypto.createHmac('sha256', ep.secret).update(`${ts}.${payload}`).digest('hex');
  let status = 0, error = null;
  try {
    const r = await fetch(ep.url, {
      method: 'POST', body: payload, signal: AbortSignal.timeout(5000),
      headers: { 'Content-Type': 'application/json', 'FilsPay-Signature': `t=${ts},v1=${sig}` },
    });
    status = r.status;
  } catch (e) { error = e.message; }
  ev.deliveries.push({ endpoint: ep.id, attempt, status, error, at: now() });
  save();
  const ok = status >= 200 && status < 300;
  if (!ok && attempt < 4) setTimeout(() => deliver(ep, ev, attempt + 1), 2000 * 2 ** attempt); // backoff retries
}

// ---- Ledger ----------------------------------------------------------------
// Every money movement is a balance transaction. Balance = sum of txns.
function ledger(merchant, type, amount, fee, source, availableOn = now()) {
  const t = { id: id('txn'), object: 'balance_transaction', merchant, type, amount, fee, net: amount - fee, source, created: now(), available_on: availableOn };
  db.balance_txns[t.id] = t;
  return t;
}

function balanceOf(merchantId) {
  const t = now();
  let available = 0, pending = 0;
  for (const x of Object.values(db.balance_txns)) {
    if (x.merchant !== merchantId) continue;
    if (x.available_on <= t) available += x.net; else pending += x.net;
  }
  return { object: 'balance', currency: 'iqd', available, pending };
}

// ---- Payment processing (simulated network) --------------------------------
// Test cards:   4242424242424242 succeeds
//               4000000000000002 declined (generic)
//               4000000000009995 declined (insufficient_funds)
//               4000000000003220 requires extra verification (OTP 123456)
// Test wallets: any 07XXXXXXXXX phone succeeds; phone ending in 0000 fails
function authorize(pm) {
  if (!pm || typeof pm !== 'object') throw bad('payment_method_required', 'payment_method is required');
  if (pm.type === 'card') {
    const num = String(pm.card?.number || '').replace(/\s+/g, '');
    if (!/^\d{12,19}$/.test(num) || !luhn(num)) return { ok: false, code: 'incorrect_number', message: 'Card number is invalid' };
    const [mm, yy] = String(pm.card?.exp || '').split('/').map(Number);
    if (!mm || !yy || mm < 1 || mm > 12) return { ok: false, code: 'invalid_expiry', message: 'Expiry must be MM/YY' };
    const exp = new Date(2000 + yy, mm, 1);
    if (exp < new Date()) return { ok: false, code: 'expired_card', message: 'Card has expired' };
    if (!/^\d{3,4}$/.test(String(pm.card?.cvc || ''))) return { ok: false, code: 'invalid_cvc', message: 'CVC is invalid' };
    const summary = { type: 'card', card: { brand: num[0] === '4' ? 'visa' : num[0] === '5' ? 'mastercard' : 'local', last4: num.slice(-4), exp } };
    summary.card.exp = `${String(mm).padStart(2, '0')}/${String(yy).padStart(2, '0')}`;
    if (num === '4000000000000002') return { ok: false, code: 'card_declined', message: 'Card was declined', summary };
    if (num === '4000000000009995') return { ok: false, code: 'insufficient_funds', message: 'Insufficient funds', summary };
    if (num === '4000000000003220' && pm.otp !== '123456') return { ok: false, code: 'authentication_required', message: 'OTP required (test OTP: 123456)', summary, needsOtp: true };
    return { ok: true, summary };
  }
  if (pm.type === 'wallet') {
    const phone = String(pm.phone || '').replace(/\D/g, '');
    if (!/^(964)?0?7\d{9}$/.test(phone)) return { ok: false, code: 'invalid_phone', message: 'Wallet phone must be an Iraqi mobile number (07XXXXXXXXX)' };
    const summary = { type: 'wallet', wallet: { phone_last4: phone.slice(-4) } };
    if (phone.endsWith('0000')) return { ok: false, code: 'wallet_declined', message: 'Wallet payment was declined', summary };
    return { ok: true, summary };
  }
  throw bad('payment_method_unsupported', 'payment_method.type must be "card" or "wallet"');
}

// ---- Fraud & risk engine ---------------------------------------------------
// Every confirmation is scored 0-100 before it reaches the (simulated) network.
//   score >= 75  -> blocked      (status stays requires_payment_method, code fraud_blocked)
//   score >= 40  -> elevated     (allowed, flagged for review in /admin)
// Signals: blocklist, velocity per card/phone, repeated declines, many cards
// from one IP, unusually large amount, unverified merchant limits.
const RISK = {
  window: 10 * 60,               // seconds for velocity counters
  max_attempts_per_instrument: 5,
  max_declines_per_instrument: 3,
  max_instruments_per_ip: 4,     // card testing: many different cards from one IP
  large_amount: 10_000_000,      // IQD
  unverified_merchant_cap: 5_000_000,
};
const velocity = { instrument: new Map(), ip: new Map() }; // in memory, resets on restart

function fingerprint(pm) {
  if (pm?.type === 'card') return 'card:' + sha256(String(pm.card?.number || '').replace(/\s+/g, ''));
  if (pm?.type === 'wallet') return 'wallet:' + sha256(String(pm.phone || '').replace(/\D/g, '').slice(-10));
  return null;
}
function recent(map, key) {
  const cutoff = now() - RISK.window;
  const arr = (map.get(key) || []).filter((x) => x.t > cutoff);
  map.set(key, arr);
  return arr;
}

function assessRisk(pi, pm, ip) {
  const reasons = []; let score = 0;
  const fp = fingerprint(pm);
  const m = db.merchants[pi.merchant];
  db.blocklist = db.blocklist || {};
  if (fp && db.blocklist[fp]) { score += 100; reasons.push('instrument_on_blocklist'); }
  if (fp) {
    const hist = recent(velocity.instrument, fp);
    if (hist.length >= RISK.max_attempts_per_instrument) { score += 80; reasons.push('too_many_attempts_same_instrument'); }
    if (hist.filter((x) => !x.ok).length >= RISK.max_declines_per_instrument) { score += 80; reasons.push('repeated_declines_same_instrument'); }
  }
  if (ip && fp) {
    const seen = new Set(recent(velocity.ip, ip).map((x) => x.fp)); seen.add(fp);
    if (seen.size > RISK.max_instruments_per_ip) { score += 80; reasons.push('card_testing_many_instruments_one_ip'); }
  }
  if (pi.amount >= RISK.large_amount) { score += 40; reasons.push('large_amount'); }
  if (m && m.kyc_status !== 'verified' && pi.amount > RISK.unverified_merchant_cap) { score += 80; reasons.push('unverified_merchant_over_limit'); }
  if (pm?.type === 'card' && !pm.card?.holder_name) { score += 10; reasons.push('no_cardholder_name'); }
  score = Math.min(score, 100);
  return { fp, ip, risk_score: score, risk_level: score >= 75 ? 'blocked' : score >= 40 ? 'elevated' : 'normal', reasons };
}
function recordAttempt(risk, ok) {
  const t = now();
  if (risk.fp) recent(velocity.instrument, risk.fp).push({ t, ok });
  if (risk.ip && risk.fp) recent(velocity.ip, risk.ip).push({ t, fp: risk.fp });
}

function publicPI(pi) {
  const { merchant, ...rest } = pi;
  return rest;
}

function confirmPI(pi, paymentMethod, ip) {
  if (!['requires_payment_method', 'requires_action'].includes(pi.status)) {
    throw bad('payment_intent_unexpected_state', `PaymentIntent is ${pi.status}`);
  }
  if (pi.amount > MAX_AMOUNT) {
    pi.status = 'requires_payment_method';
    pi.last_error = { code: 'risk_blocked', message: `Amount exceeds the ${MAX_AMOUNT.toLocaleString()} IQD risk limit` };
    emit(pi.merchant, 'payment_intent.payment_failed', publicPI(pi));
    return pi;
  }
  const risk = assessRisk(pi, paymentMethod, ip);
  const { fp, ip: _ip, ...outcome } = risk;
  pi.risk = { ...outcome, assessed_at: now() };
  pi.payment_method_fingerprint = fp ? fp.split(':')[0] + '_' + fp.split(':')[1].slice(0, 16) : null;
  if (fp) { db.fingerprints = db.fingerprints || {}; db.fingerprints[pi.payment_method_fingerprint] = fp; }
  if (risk.risk_level === 'blocked') {
    recordAttempt(risk, false);
    pi.status = 'requires_payment_method';
    pi.last_error = { code: 'fraud_blocked', message: 'Payment blocked by fraud protection' };
    pi.fraud_blocks = (pi.fraud_blocks || 0) + 1;
    emit(pi.merchant, 'payment_intent.payment_failed', publicPI(pi));
    emit(pi.merchant, 'risk.payment_blocked', publicPI(pi));
    save();
    return pi;
  }
  const r = authorize(paymentMethod);
  recordAttempt(risk, r.ok);
  pi.payment_method = r.summary || null;
  if (risk.risk_level === 'elevated' && r.ok) emit(pi.merchant, 'risk.review_opened', publicPI(pi));
  if (!r.ok) {
    pi.status = r.needsOtp ? 'requires_action' : 'requires_payment_method';
    pi.last_error = { code: r.code, message: r.message };
    emit(pi.merchant, 'payment_intent.payment_failed', publicPI(pi));
    save();
    return pi;
  }
  pi.last_error = null;
  if (pi.capture_method === 'manual') {
    pi.status = 'requires_capture';
    pi.amount_capturable = pi.amount;
    emit(pi.merchant, 'payment_intent.amount_capturable_updated', publicPI(pi));
  } else {
    capturePI(pi, pi.amount);
  }
  save();
  return pi;
}

function capturePI(pi, amount) {
  const fee = feeFor(pi.payment_method.type, amount);
  pi.status = 'succeeded';
  pi.amount_received = amount;
  pi.amount_capturable = 0;
  pi.fee = fee;
  pi.succeeded_at = now();
  ledger(pi.merchant, 'charge', amount, fee, pi.id, now() + SETTLEMENT_SECONDS);
  emit(pi.merchant, 'payment_intent.succeeded', publicPI(pi));
}

// ---- Routing ---------------------------------------------------------------
const routes = [];
function route(method, pattern, handler) {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ method, re, keys, handler });
}

function listOf(store, merchantId, q) {
  const limit = Math.min(Number(q.get('limit')) || 20, 100);
  const data = Object.values(store).filter((x) => x.merchant === merchantId).sort((a, b) => b.created - a.created).slice(0, limit);
  return { object: 'list', data: data.map(publicPI) };
}

// Merchant onboarding (public). In production this is KYC: commercial registration, ID, bank (IBAN) checks.
route('POST', '/api/merchants', async (req, body) => {
  const name = String(body.business_name || '').trim();
  if (name.length < 2) throw bad('parameter_missing', 'business_name is required');
  const m = {
    id: id('acct'), object: 'account', business_name: name,
    email: String(body.email || ''), city: String(body.city || ''),
    bank_iban: String(body.bank_iban || ''), kyc_status: 'pending_review', created: now(),
  };
  const secret = 'sk_test_' + rand(32);
  db.merchants[m.id] = m;
  db.api_keys[sha256(secret)] = { merchant: m.id, prefix: secret.slice(0, 12), created: now() };
  save();
  return [201, { account: m, secret_key: secret, note: 'Store this key now. It is shown only once.' }];
});

route('GET', '/v1/account', async (req) => {
  const m = authMerchant(req);
  return [200, { ...m, pricing: PRICING, settlement_seconds: SETTLEMENT_SECONDS }];
});

route('POST', '/v1/payment_intents', async (req, body) => {
  const m = authMerchant(req);
  const amount = intAmount(body.amount);
  if (amount < MIN_AMOUNT) throw bad('amount_too_small', `Minimum amount is ${MIN_AMOUNT} IQD`);
  if ((body.currency || 'iqd').toLowerCase() !== 'iqd') throw bad('currency_unsupported', 'Only iqd is supported');
  const capture = body.capture_method === 'manual' ? 'manual' : 'automatic';
  const pi = {
    id: id('pi'), object: 'payment_intent', merchant: m.id, amount, currency: 'iqd',
    status: 'requires_payment_method', capture_method: capture,
    description: String(body.description || ''), metadata: body.metadata && typeof body.metadata === 'object' ? body.metadata : {},
    client_secret: null, amount_received: 0, amount_refunded: 0, fee: 0, payment_method: null, last_error: null, created: now(),
  };
  pi.client_secret = `${pi.id}_secret_${rand(24)}`;
  pi.checkout_url = `http://localhost:${PORT}/checkout/${pi.id}?secret=${encodeURIComponent(pi.client_secret)}`;
  db.payment_intents[pi.id] = pi;
  emit(m.id, 'payment_intent.created', publicPI(pi));
  return [201, publicPI(pi)];
});

route('GET', '/v1/payment_intents', async (req, body, p, q) => listOf(db.payment_intents, authMerchant(req).id, q));

function ownPI(req, piId) {
  const m = authMerchant(req);
  const pi = db.payment_intents[piId];
  if (!pi || pi.merchant !== m.id) throw notFound('payment_intent');
  return pi;
}

route('GET', '/v1/payment_intents/:id', async (req, body, p) => publicPI(ownPI(req, p.id)));
route('POST', '/v1/payment_intents/:id/confirm', async (req, body, p) => publicPI(confirmPI(ownPI(req, p.id), body.payment_method, body.customer_ip ? String(body.customer_ip) : null)))
// ^ server-side confirms come from the merchant's server, so its IP says nothing about the customer.
//   Merchants pass the shopper's IP as customer_ip to enable the IP rules; hosted checkout uses the real client IP.;

route('POST', '/v1/payment_intents/:id/capture', async (req, body, p) => {
  const pi = ownPI(req, p.id);
  if (pi.status !== 'requires_capture') throw bad('payment_intent_unexpected_state', `PaymentIntent is ${pi.status}`);
  const amt = body.amount_to_capture === undefined ? pi.amount : intAmount(body.amount_to_capture, 'amount_to_capture');
  if (amt > pi.amount_capturable) throw bad('amount_too_large', 'Cannot capture more than was authorized');
  capturePI(pi, amt);
  save();
  return publicPI(pi);
});

route('POST', '/v1/payment_intents/:id/cancel', async (req, body, p) => {
  const pi = ownPI(req, p.id);
  if (['succeeded', 'canceled'].includes(pi.status)) throw bad('payment_intent_unexpected_state', `PaymentIntent is ${pi.status}`);
  pi.status = 'canceled'; pi.canceled_at = now();
  emit(pi.merchant, 'payment_intent.canceled', publicPI(pi));
  return publicPI(pi);
});

route('POST', '/v1/refunds', async (req, body) => {
  const pi = ownPI(req, String(body.payment_intent || ''));
  if (pi.status !== 'succeeded') throw bad('charge_not_refundable', 'Only succeeded payments can be refunded');
  const remaining = pi.amount_received - pi.amount_refunded;
  const amount = body.amount === undefined ? remaining : intAmount(body.amount);
  if (amount > remaining) throw bad('amount_too_large', `At most ${remaining} IQD can still be refunded`);
  const bal = balanceOf(pi.merchant);
  if (bal.available + bal.pending < amount) throw bad('insufficient_balance', 'Merchant balance too low to fund this refund');
  const rf = { id: id('re'), object: 'refund', merchant: pi.merchant, payment_intent: pi.id, amount, status: 'succeeded', reason: String(body.reason || ''), created: now() };
  db.refunds[rf.id] = rf;
  pi.amount_refunded += amount;
  ledger(pi.merchant, 'refund', -amount, 0, rf.id);
  emit(pi.merchant, 'charge.refunded', publicPI(pi));
  save();
  return [201, publicPI(rf)];
});
route('GET', '/v1/refunds', async (req, body, p, q) => listOf(db.refunds, authMerchant(req).id, q));

route('GET', '/v1/balance', async (req) => balanceOf(authMerchant(req).id));
route('GET', '/v1/balance_transactions', async (req, body, p, q) => listOf(db.balance_txns, authMerchant(req).id, q));

route('POST', '/v1/payouts', async (req, body) => {
  const m = authMerchant(req);
  if (!m.bank_iban) throw bad('no_bank_account', 'Add a bank IBAN to the account before requesting payouts');
  const bal = balanceOf(m.id);
  const amount = body.amount === undefined ? bal.available : intAmount(body.amount);
  if (amount <= PRICING.payout_fee) throw bad('amount_too_small', `Payout must exceed the ${PRICING.payout_fee} IQD payout fee`);
  if (amount > bal.available) throw bad('insufficient_funds', `Only ${bal.available} IQD is available for payout`);
  const po = { id: id('po'), object: 'payout', merchant: m.id, amount, fee: PRICING.payout_fee, net_to_bank: amount - PRICING.payout_fee, destination: m.bank_iban.slice(-4).padStart(m.bank_iban.length, '•'), status: 'paid', created: now() };
  db.payouts[po.id] = po;
  ledger(m.id, 'payout', -amount, 0, po.id);
  emit(m.id, 'payout.paid', publicPI(po));
  save();
  return [201, publicPI(po)];
});
route('GET', '/v1/payouts', async (req, body, p, q) => listOf(db.payouts, authMerchant(req).id, q));

route('POST', '/v1/webhook_endpoints', async (req, body) => {
  const m = authMerchant(req);
  let u; try { u = new URL(String(body.url)); } catch { throw bad('url_invalid', 'url must be a valid http(s) URL'); }
  if (!/^https?:$/.test(u.protocol)) throw bad('url_invalid', 'url must be http(s)');
  const ep = { id: id('we'), object: 'webhook_endpoint', merchant: m.id, url: u.href, secret: 'whsec_' + rand(32), created: now() };
  db.webhook_endpoints[ep.id] = ep;
  save();
  return [201, publicPI(ep)];
});
route('GET', '/v1/webhook_endpoints', async (req, body, p, q) => {
  const l = listOf(db.webhook_endpoints, authMerchant(req).id, q);
  l.data = l.data.map(({ secret, ...e }) => ({ ...e, secret: secret.slice(0, 10) + '…' }));
  return l;
});
route('GET', '/v1/events', async (req, body, p, q) => listOf(db.events, authMerchant(req).id, q));

// Hosted checkout (public, authorized by client_secret, never the secret key)
function piBySecret(piId, secret) {
  const pi = db.payment_intents[piId];
  if (!pi || !secret || pi.client_secret !== secret) throw notFound('payment_intent');
  return pi;
}
route('GET', '/api/checkout/:id', async (req, body, p, q) => {
  const pi = piBySecret(p.id, q.get('secret'));
  const m = db.merchants[pi.merchant];
  return { id: pi.id, amount: pi.amount, currency: pi.currency, description: pi.description, status: pi.status, last_error: pi.last_error, business_name: m.business_name, payment_method: pi.payment_method };
});
route('POST', '/api/checkout/:id/pay', async (req, body, p) => {
  const pi = piBySecret(p.id, body.secret);
  confirmPI(pi, body.payment_method, clientIp(req));
  return { id: pi.id, status: pi.status, last_error: pi.last_error, return_url: pi.metadata?.return_url || null };
});

// Platform operator view: this is where the business model shows up.
route('GET', '/api/admin/summary', async (req) => {
  authAdmin(req);
  const per = {};
  let volume = 0, feeRevenue = 0, payoutFees = 0, refunded = 0;
  for (const m of Object.values(db.merchants)) per[m.id] = { id: m.id, business_name: m.business_name, kyc_status: m.kyc_status, volume: 0, fees: 0, payments: 0 };
  for (const pi of Object.values(db.payment_intents)) {
    if (pi.status !== 'succeeded') continue;
    volume += pi.amount_received; feeRevenue += pi.fee; refunded += pi.amount_refunded;
    const r = per[pi.merchant]; if (r) { r.volume += pi.amount_received; r.fees += pi.fee; r.payments++; }
  }
  for (const po of Object.values(db.payouts)) payoutFees += po.fee;
  return { currency: 'iqd', gross_volume: volume, refunded, processing_fee_revenue: feeRevenue, payout_fee_revenue: payoutFees, total_revenue: feeRevenue + payoutFees, merchants: Object.values(per), pricing: PRICING };
});
route('POST', '/api/admin/merchants/:id/kyc', async (req, body, p) => {
  authAdmin(req);
  const m = db.merchants[p.id]; if (!m) throw notFound('account');
  if (!['verified', 'rejected', 'pending_review'].includes(body.status)) throw bad('parameter_invalid', 'status must be verified, rejected or pending_review');
  m.kyc_status = body.status; save();
  return m;
});

route('GET', '/api/admin/risk', async (req) => {
  authAdmin(req);
  const flagged = Object.values(db.payment_intents)
    .filter((pi) => pi.risk && pi.risk.risk_level !== 'normal')
    .sort((a, b) => b.risk.assessed_at - a.risk.assessed_at)
    .map((pi) => ({ id: pi.id, merchant: db.merchants[pi.merchant]?.business_name, amount: pi.amount, status: pi.status, fingerprint: pi.payment_method_fingerprint, blocklisted: !!(db.blocklist || {})[(db.fingerprints || {})[pi.payment_method_fingerprint]], ...pi.risk }));
  return { rules: RISK, blocklist_size: Object.keys(db.blocklist || {}).length, flagged };
});
// Block a card or wallet: by a fingerprint seen on a payment, or by raw value {type:'card'|'wallet', value}
route('POST', '/api/admin/blocklist', async (req, body) => {
  authAdmin(req);
  db.blocklist = db.blocklist || {};
  let fp = body.fingerprint ? (db.fingerprints || {})[body.fingerprint] : null;
  if (!fp && body.type === 'card') fp = fingerprint({ type: 'card', card: { number: body.value } });
  if (!fp && body.type === 'wallet') fp = fingerprint({ type: 'wallet', phone: body.value });
  if (!fp) throw bad('parameter_invalid', 'Give a known fingerprint, or type + value');
  if (body.remove) delete db.blocklist[fp]; else db.blocklist[fp] = { reason: String(body.reason || ''), created: now() };
  save();
  return { blocked: !body.remove, blocklist_size: Object.keys(db.blocklist).length };
});

// ---- Server ----------------------------------------------------------------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };
function serveStatic(res, file) {
  const fp = path.join(PUBLIC_DIR, file);
  if (!fp.startsWith(PUBLIC_DIR) || !fs.existsSync(fp)) { res.writeHead(404); return res.end('Not found'); }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream' });
  fs.createReadStream(fp).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  if (req.method === 'GET') {
    if (pathname === '/') return serveStatic(res, 'dashboard.html');
    if (pathname === '/admin') return serveStatic(res, 'admin.html');
    if (pathname.startsWith('/checkout/')) return serveStatic(res, 'checkout.html');
    if (/^\/[\w-]+\.(css|js)$/.test(pathname)) return serveStatic(res, pathname.slice(1));
  }
  const r = routes.find((x) => x.method === req.method && x.re.test(pathname));
  if (!r) return send(res, 404, { error: { type: 'invalid_request_error', code: 'route_not_found', message: `Unknown route ${req.method} ${pathname}` } });
  const params = {}; const mm = pathname.match(r.re); r.keys.forEach((k, i) => (params[k] = decodeURIComponent(mm[i + 1])));
  try {
    const body = req.method === 'POST' ? await readBody(req) : {};
    // Idempotency: replay the stored response for a repeated key (per merchant key + route)
    const idem = req.method === 'POST' && req.headers['idempotency-key'];
    const idemKey = idem && sha256(`${req.headers.authorization || ''}|${pathname}|${idem}`);
    if (idemKey && db.idempotency[idemKey]) {
      const s = db.idempotency[idemKey];
      return send(res, s.status, s.body, { 'Idempotent-Replayed': 'true' });
    }
    let out = await r.handler(req, body, params, url.searchParams);
    const [status, payload] = Array.isArray(out) ? out : [200, out];
    if (idemKey) { db.idempotency[idemKey] = { status, body: payload, created: now() }; save(); }
    send(res, status, payload);
  } catch (e) {
    if (e instanceof ApiError) return send(res, e.status, { error: { type: e.type, code: e.code, message: e.message } });
    console.error(e);
    send(res, 500, { error: { type: 'api_error', code: 'internal', message: 'Internal error' } });
  }
});

if (require.main === module) {
  save();
  server.listen(PORT, () => {
    console.log(`Fils Pay demo running at http://localhost:${PORT}`);
    console.log(`  Merchant dashboard: http://localhost:${PORT}/`);
    console.log(`  Platform admin:     http://localhost:${PORT}/admin  (admin token is in data.json -> admin_token)`);
  });
}
module.exports = { server, PRICING };
