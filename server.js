import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import zlib from 'zlib';
import { AsyncLocalStorage } from 'async_hooks';

dotenv.config();

import { buildXlsx } from './lib/xlsx.js';

const app = express();
// Express 4 does not catch errors thrown by async routes — one bad request
// (e.g. a malformed id) would stop the whole server. Pass them to the error
// handler instead, so the caller gets an error reply and the server keeps running.
for (const m of ['get', 'post', 'put', 'patch', 'delete', 'use']) {
  const orig = app[m].bind(app);
  app[m] = (...args) => orig(...args.map(h => (typeof h === 'function' && h.length < 4)
    ? function (req, res, next) { try { const r = h.call(this, req, res, next); if (r && typeof r.catch === 'function') r.catch(next); return r; } catch (e) { next(e); } }
    : h));
}
// Behind Render/Railway/Nginx the real protocol comes from the proxy, so links
// the server builds (e.g. the POS webhook URL) use https.
app.set('trust proxy', 1);

// CORS_ORIGIN can list several sites, comma-separated — e.g. the admin panel
// and the user app: https://admin.siroo.in,https://app.siroo.in
const CORS_ORIGINS = (process.env.CORS_ORIGIN || '*').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: CORS_ORIGINS.includes('*') ? '*' : CORS_ORIGINS,
  credentials: !CORS_ORIGINS.includes('*'),
}));
// Compress JSON answers (product lists, stock, reports) — often 5-10x smaller,
// which matters on mobile data. Uses Node's built-in zlib; no extra package.
app.use((req, res, next) => {
  if (!/\bgzip\b/.test(String(req.headers['accept-encoding'] || ''))) return next();
  const sendJson = res.json.bind(res);
  res.json = body => {
    const text = JSON.stringify(body);
    if (text === undefined || text.length < 1500 || res.headersSent) return sendJson(body);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Encoding', 'gzip');
    res.setHeader('Vary', 'Accept-Encoding');
    return res.end(zlib.gzipSync(text, { level: 6 }));
  };
  next();
});

// Excel imports carry the file itself (base64), so they get a larger limit
const jsonSmall = express.json({ limit: '2mb' });
// A malformed id (e.g. "abc") is the caller's mistake: answer 400, not 500
app.use((req, res, next) => {
  const json = res.json.bind(res);
  res.json = body => {
    if (res.statusCode === 500 && typeof body?.error === 'string' && /^Cast to \w+ failed/.test(body.error)) {
      res.statusCode = 400;
      const field = (body.error.match(/at path "([^"]+)"/) || [])[1];
      body = { error: `Invalid ${!field || field === '_id' ? 'id' : field}` };
    }
    return json(body);
  };
  next();
});
const jsonImport = express.json({ limit: '12mb' });
const UPLOAD_PATH = /\/(stock-import|stock\/import|product-import|sales-upload|pos-import)$/;
app.use((req, res, next) => (UPLOAD_PATH.test(req.path) ? jsonImport : jsonSmall)(req, res, next));
app.disable('x-powered-by');   // don't advertise Express

// ═════════════════════════════════════════════════════════════════════════════
// SECURITY LAYER
// ═════════════════════════════════════════════════════════════════════════════

// Browser security headers. The API only returns JSON, so it can be strict.
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (process.env.NODE_ENV === 'production')
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});

// Strip MongoDB operators ($gt, $ne, $where…) and prototype keys from anything
// a client sends, so `{"email":{"$ne":null}}` can't turn into a database query.
const BAD_KEY = k => k.startsWith('$') || k === '__proto__' || k === 'constructor' || k === 'prototype';
function scrub(v, depth = 0) {
  if (depth > 20 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map(x => scrub(x, depth + 1));
  const out = {};
  for (const [k, val] of Object.entries(v)) if (!BAD_KEY(k)) out[k] = scrub(val, depth + 1);
  return out;
}
app.use((req, res, next) => {
  // The raw POS payload is logged as sent, but still scrubbed before use
  if (req.body && typeof req.body === 'object') req.body = scrub(req.body);
  const q = scrub(req.query || {});
  Object.defineProperty(req, 'query', { value: q, writable: true, configurable: true, enumerable: true });
  next();
});

// Small in-memory rate limiter (one server instance is enough for SIROO).
// failuresOnly: count only attempts that failed (for logins), so a whole bar
// signing in at shift start on one Wi-Fi is never blocked by its own staff.
function rateLimit({ windowMs, max, key, message, failuresOnly = false }) {
  const hits = new Map();
  setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (v.reset <= now) hits.delete(k); }, 60_000).unref();
  const bump = k => {
    const now = Date.now();
    let h = hits.get(k);
    if (!h || h.reset <= now) { h = { count: 0, reset: now + windowMs }; hits.set(k, h); }
    h.count += 1;
  };
  return (req, res, next) => {
    const k = key(req); const now = Date.now();
    const h = hits.get(k);
    if (h && h.reset > now && h.count >= max) {
      res.setHeader('Retry-After', Math.ceil((h.reset - now) / 1000));
      return res.status(429).json({ error: message || 'Too many requests. Please wait a moment and try again.' });
    }
    if (failuresOnly) res.on('finish', () => { if (res.statusCode === 401 || res.statusCode === 403 || res.statusCode === 400) bump(k); });
    else bump(k);
    next();
  };
}
const loginId = req => String(req.body?.email || req.body?.username || '').trim().toLowerCase().slice(0, 120);
// Password guessing: per IP, and per account from any IP
const loginLimitIp      = rateLimit({ windowMs: 15 * 60_000, max: 30, key: req => 'ip:' + req.ip,
  message: 'Too many login attempts from this network. Try again in 15 minutes.', failuresOnly: true });
const loginLimitAccount = rateLimit({ windowMs: 15 * 60_000, max: 8,  key: req => 'acct:' + loginId(req),
  message: 'Too many failed attempts for this account. Try again in 15 minutes.', failuresOnly: true });
const adminLoginLimit   = rateLimit({ windowMs: 15 * 60_000, max: 5,  key: req => 'admin:' + req.ip,
  message: 'Too many admin login attempts. Try again in 15 minutes.', failuresOnly: true });
// General ceiling per IP for the API (POS webhooks are excluded — bills can burst)
const apiLimit = rateLimit({ windowMs: 60_000, max: 600, key: req => 'api:' + req.ip });
app.use('/api', (req, res, next) => req.path.startsWith('/pos/webhook') ? next() : apiLimit(req, res, next));

// ── Double-click / slow-network guard ────────────────────────────────────────
// The same write (same login, same address, same data) sent again while the
// first is still running — or within a few seconds after it — gets the first
// request's answer instead of being carried out again. Stops "Add" pressed
// 3-4 times on a slow connection from creating 3-4 copies.
const DUP_WINDOW_MS = 5000;
const NO_DEDUPE = [/^\/api\/pos\/webhook/, /^\/api\/scale\//, /^\/api\/admin\/login/, /^\/api\/auth\/login/];
const recentWrites = new Map();   // key → { done, status, body, at, waiters[] }
setInterval(() => { const now = Date.now(); for (const [k, v] of recentWrites) if (v.done && now - v.at > DUP_WINDOW_MS) recentWrites.delete(k); }, 30_000).unref();
app.use((req, res, next) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  if (NO_DEDUPE.some(rx => rx.test(req.path))) return next();
  // an upload preview changes nothing: after "Link bottle" the same file is checked again at once
  if (UPLOAD_PATH.test(req.path) && !req.body?.commit) return next();
  const key = crypto.createHash('sha256')
    .update([req.headers.authorization || req.ip, req.method, req.originalUrl, JSON.stringify(req.body ?? {})].join('\u0000'))
    .digest('hex');
  const hit = recentWrites.get(key);
  if (hit) {
    if (hit.done && Date.now() - hit.at < DUP_WINDOW_MS) {
      res.setHeader('X-Duplicate-Request', 'replayed');
      return res.status(hit.status).json(hit.body);
    }
    if (!hit.done) { hit.waiters.push(res); return; }   // answered when the first one finishes
  }
  const entry = { done: false, waiters: [], at: Date.now() };
  recentWrites.set(key, entry);
  const sendJson = res.json.bind(res);
  res.json = body => {
    entry.done = true; entry.status = res.statusCode; entry.body = body; entry.at = Date.now();
    for (const w of entry.waiters) { try { w.setHeader('X-Duplicate-Request', 'joined'); w.status(entry.status).json(body); } catch {} }
    entry.waiters = [];
    if (res.statusCode >= 500) recentWrites.delete(key);   // a failure may be retried
    return sendJson(body);
  };
  res.on('close', () => {
    if (entry.done) return;
    recentWrites.delete(key);
    for (const w of entry.waiters) { try { w.status(409).json({ error: 'Please try again' }); } catch {} }
  });
  next();
});

// Constant-time string compare (no timing hints about how much matched)
function safeEqual(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}
// Regex from user text — escaped, so input like ".*" is matched literally
const rxEscape  = t => String(t ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const exactCi   = t => new RegExp('^' + rxEscape(String(t ?? '').trim()) + '$', 'i');
const containsCi= t => new RegExp(rxEscape(String(t ?? '').trim().slice(0, 100)), 'i');
// Barcodes compared without spaces, dashes or leading zeros: a 12-digit UPC read
// as a 13-digit EAN ("0" in front) is the same bottle.
const barcodeKey = b => String(b ?? '').replace(/[^0-9a-z]/gi, '').replace(/^0+(?=.)/, '').toUpperCase();
// The ways one barcode may have been saved (for an indexed lookup)
function barcodeVariants(b) {
  const raw = String(b ?? '').trim(), clean = raw.replace(/[^0-9a-z]/gi, ''), core = clean.replace(/^0+(?=.)/, '');
  const v = new Set([raw, clean, core, clean.toUpperCase(), core.toUpperCase()]);
  for (let z = 1; z <= 3 && /^\d+$/.test(core); z++) v.add('0'.repeat(z) + core);
  v.delete('');
  return [...v];
}
// "Other barcodes" typed as a list or one per line / comma → clean unique list
function cleanBarcodeList(v, main) {
  const list = (Array.isArray(v) ? v : String(v ?? '').split(/[\s,;]+/)).map(x => String(x).trim()).filter(Boolean);
  const seen = new Set([barcodeKey(main)]), out = [];
  for (const b of list) { const k = barcodeKey(b); if (k && !seen.has(k)) { seen.add(k); out.push(b); } }
  return out.slice(0, 20);
}

const IS_PROD = process.env.NODE_ENV === 'production';
const MONGO_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/siroo';
const JWT_SECRET = process.env.JWT_SECRET || 'siroo_dev_secret';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'admin@siroo.in';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'siroo_admin_2024';
const PORT = process.env.PORT || 5000;

// On a live server, never run with the development defaults — anyone reading
// this code would know the admin password and could forge login tokens.
if (IS_PROD) {
  const missing = [];
  if (!process.env.MONGODB_URI) missing.push('MONGODB_URI');
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) missing.push('JWT_SECRET (32+ characters)');
  if (!process.env.ADMIN_EMAIL) missing.push('ADMIN_EMAIL');
  if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD === 'siroo_admin_2024' || process.env.ADMIN_PASSWORD.length < 12)
    missing.push('ADMIN_PASSWORD (12+ characters, not the default)');
  if (!process.env.CORS_ORIGIN || CORS_ORIGINS.includes('*')) missing.push('CORS_ORIGIN (the admin panel and app addresses, not *)');
  if (missing.length) {
    console.error('Refusing to start in production. Set these environment variables:\n  - ' + missing.join('\n  - '));
    process.exit(1);
  }
}
// Connection string with the password hidden, for logs
const MONGO_URI_SAFE = MONGO_URI.replace(/\/\/([^:@/]+):([^@/]+)@/, '//$1:****@');

// ─── Mongoose Schemas ────────────────────────────────────────────────────────

const userSchema = new mongoose.Schema({
  brandName: { type: String, required: true },
  ownerName: { type: String, required: true },
  mobile: String,
  email: { type: String, required: true, unique: true, lowercase: true },
  passwordHash: { type: String, required: true },
  subscriptionEnds: { type: Date, required: true },
  status: { type: String, enum: ['Active', 'Blocked'], default: 'Active' },
  tokensValidAfter: Date,   // logins issued before this (e.g. a password change) stop working
  // SIROO admin ID (Update 24): a login for SIROO's own team that works as the
  // owner in this account. The customer never sees it, and what it does leaves
  // no visible trace. Its password is set only from the SIROO admin panel.
  support: { loginId: { type: String, lowercase: true }, passwordHash: String, tokensValidAfter: Date, lastLoginAt: Date },
}, { timestamps: true });
userSchema.index({ 'support.loginId': 1 }, { unique: true, sparse: true });

// What the SIROO admin ID changed — read only in the SIROO admin panel
const supportLogSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  at: { type: Date, default: Date.now }, method: String, path: String, status: Number, body: String,
});
supportLogSchema.index({ userId: 1, at: -1 });
const SupportLog = mongoose.model('SupportLog', supportLogSchema);

const spiritCategorySchema = new mongoose.Schema({
  name:         { type: String, required: true, unique: true },
  gramToMlRatio:{ type: Number, required: true, min: 0.1, max: 2.0 },
  description:  String,
  // Brands in this category differ too much for one ratio (e.g. Liqueurs):
  // each brand should have its own density, and the app warns when one is missing.
  perBrandDensity: { type: Boolean, default: false },
}, { timestamps: true });

const masterBottleSchema = new mongoose.Schema({
  name: { type: String, required: true },
  category: { type: String, required: true },
  bottleSizeMl: { type: Number, required: true },
  barcode: { type: String, required: true, unique: true },
  // Other barcodes printed on the same bottle (other states, new labels…)
  altBarcodes: { type: [String], default: undefined },
  aliases:     { type: [String], default: undefined },   // other names a sheet used for it (linked in an upload preview)
  emptyBottleWeightG: { type: Number, required: true },
  image: String,          // old place of the photo — moved to BottlePhoto at startup
  hasImage: Boolean,      // the photo lives in BottlePhoto (kept apart so lists stay light)
  // Brand density in g per ML, for every customer using this bottle. Optional —
  // the category ratio is used when it is not set.
  densityGPerMl: { type: Number, min: 0.6, max: 1.6 },
  // Average weight of a full sealed bottle (g), set by admin. Every customer's
  // bottle uses it until they type their own weight under Edit Bottle.
  avgFullWeightG: { type: Number, min: 0 },
}, { timestamps: true });

const barSchema = new mongoose.Schema({
  name: { type: String, required: true },
  type: { type: String, enum: ['stockroom', 'bar'], required: true },
  // Inactive (set by admin): hidden from the customer's app, data kept
  active: { type: Boolean, default: true },
});

const outletSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  name: { type: String, required: true },
  bars: [barSchema],
  active: { type: Boolean, default: true },
}, { timestamps: true });

const userProductSchema = new mongoose.Schema({
  userId:           { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  masterBottleId:   { type: mongoose.Schema.Types.ObjectId, ref: 'MasterBottle', required: true },
  outletIds:        [{ type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' }],
  name:             String,
  category:         String,
  bottleSizeMl:     Number,
  fullBottleWeightG:Number,
  // Where the full weight came from: 'admin' = the master bottle's average
  // (follows admin changes), 'user' = typed in by this customer.
  // Older products have no value and are treated as 'user'.
  fullWeightSource: { type: String, enum: ['admin','user'] },
  emptyBottleWeightG:Number,
  // This bar's own measured density for the brand (overrides master/category)
  densityGPerMl:    { type: Number, min: 0.6, max: 1.6 },
  densityCalibratedAt: Date,
  emptyWeightManual: { type: Boolean, default: false },   // empty weight typed in, not derived
  // How this item's stock is believed: weighed on a scale, or driven by the POS.
  // Anything that is physically counted must stay 'physical', otherwise the POS
  // would overwrite the very measurement we compare against.
  trackingMode: { type: String, enum: ['physical','pos'], default: 'physical' },

  // Excise (Maharashtra SCM portal) linkage
  scmItemCode:   String,
  scmBrandName:  String,
  scmSize:       String,
  bottlesPerCase:Number,
  barcode:          String,
  altBarcodes:      { type: [String], default: undefined },   // copied from the master bottle
  aliases:          { type: [String], default: undefined },   // the customer's own names for it, linked in an upload preview
  // `cost` is the SELLING price of a bottle (shown as "Selling Price").
  cost:             { type: Number, required: true },
  // Landing (purchase) cost per bottle, one weighted average per outlet.
  // Entered with every purchase in the Stock Room. Stock value uses this.
  landingCosts: [{
    _id:       false,
    outletId:  { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
    avgCost:   Number,     // weighted average landing cost per bottle
    lastCost:  Number,     // landing price of the most recent purchase
    updatedAt: Date,
  }],
  // Selling price and full bottle weight for each outlet the bottle is active
  // in (ticked in Add / Edit Bottle). An outlet not listed uses `cost` and the
  // product's own weight (older products).
  outletPrices: [{
    _id:      false,
    outletId: { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
    price:    Number,
  }],
  outletWeights: [{
    _id:      false,
    outletId: { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
    fullBottleWeightG: Number,
    source:   { type: String, enum: ['admin','user'] },   // admin = follows the master bottle average
  }],
  // Different price at particular bars (e.g. a rooftop bar charging more).
  // A bar not listed here uses its outlet's price, then `cost`.
  barPrices: [{
    _id:        false,
    outletId:   { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
    locationId: String,
    price:      Number,
  }],
  active:           { type: Boolean, default: true },
}, { timestamps: true });

const stockSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId: { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  locationId: { type: String, required: true },
  productId: { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct', required: true },
  fullBottles: { type: Number, default: 0 },
  openMl: { type: Number, default: 0 },
}, { timestamps: true });
stockSchema.index({ userId: 1, outletId: 1, locationId: 1, productId: 1 }, { unique: true });
stockSchema.index({ userId: 1, productId: 1, outletId: 1 });
stockSchema.index({ outletId: 1, locationId: 1 });

const inventoryLogSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId: { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  outletName: String,
  locationId: String,
  locationName: String,
  productId: { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' },
  productName: String,
  category: String,
  bottleSizeMl: Number,
  type: { type: String, default: 'closing' },
  openingFullBottles: Number,
  openingOpenMl: Number,
  emptyBottles: Number,
  remainingMl: Number,
  closingFullBottles: Number,
  closingOpenMl: Number,
  consumedMl: Number,
  consumedBottles: Number,
  // Corrections and opening stock change the level without anything being
  // consumed: + = stock went up, − = stock went down
  adjustmentMl: Number,
  wastageMl: Number,       // Petpooja wastage taken off (type "wastage")
  adjustmentBottles: Number,
  countMethod: { type: String, enum: ['empty','full'], default: 'empty' },
  totalSell: Number,
  note: String,
  // POS comparison for the window since the previous count (copied from the
  // PosSettlement banked by this count, so the count screen can show it)
  settlementId:  { type: mongoose.Schema.Types.ObjectId, ref: 'PosSettlement' },
  posComparedAt: Date,
  posWindowFrom: Date,
  posBills:      Number,   // bill lines in the window
  posSoldQty:    Number,   // chargeable serves
  posSoldMl:     Number,   // chargeable ML billed
  posSalesValue: Number,
  ncQty:         Number,   // NC serves
  ncMl:          Number,   // NC ML — poured, not charged
  varianceMl:    Number,   // consumedMl − posSoldMl − ncMl
  editedAt:      Date,     // the count was changed afterwards (Recent Inventory ⋯ Edit)
  editedBy:      String,
  at: { type: Date, default: Date.now },
}, { timestamps: true });

// Speed: lists and reports always filter by customer and sort by time
inventoryLogSchema.index({ userId: 1, at: -1 });
inventoryLogSchema.index({ userId: 1, type: 1, at: -1 });
inventoryLogSchema.index({ userId: 1, outletId: 1, locationId: 1, productId: 1, at: -1 });

const historySchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  hidden: Boolean,          // made by the SIROO admin ID: counts in reports, never listed
  action: String,
  userName: String,
  productName: String,
  outletName: String,
  locationName: String,
  fromLocationName: String,
  toLocationName: String,
  outletId: mongoose.Schema.Types.ObjectId,
  locationId: String,
  fromLocationId: String,
  toLocationId: String,
  productId: mongoose.Schema.Types.ObjectId,   // was silently dropped before — needed to aggregate per product
  reason: String,
  quantity: Number,
  qty: Number,
  consumedMl: Number,
  totalSell: Number,
  cost: Number,
  landingPrice: Number,   // per bottle, on purchases (Add Stock / import)
  landingValue: Number,   // landingPrice × quantity
  fileHash: String,       // Excel imports — to warn when the same file is uploaded twice
  correction: Boolean,    // takes back an earlier move (a Petpooja edit / cancel): nets that move in reports, never a transfer
  addedAt: Date,          // when the stock really changed, if 'at' is the purchase (invoice) date
  at: { type: Date, default: Date.now },
}, { timestamps: true });

historySchema.index({ userId: 1, at: -1 });
historySchema.index({ userId: 1, action: 1, at: -1 });
userProductSchema.index({ userId: 1 });
userProductSchema.index({ masterBottleId: 1 });
outletSchema.index({ userId: 1 });

const subUserSchema = new mongoose.Schema({
  userId:   { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },

  // Step 1 — credentials
  username: { type: String, required: true },      // login id, unique per parent account
  passwordHash: String,
  tokensValidAfter: Date,                           // logins issued before this stop working

  // Step 2 — who they are
  name:  { type: String, required: true },
  phone: String,
  email: String,

  // Step 3 — role
  designation: String,                              // Manager, Bar Staff, Controller, ...

  // Step 4 — access
  outletAccess: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' }],
  barAccess:    [String],                           // optional narrowing within an outlet
  sections:     [String],                           // keys from SECTIONS below
  financialAccess: { type: Boolean, default: false },// false hides every money value
  varianceAccess:  { type: Boolean, default: false },// false hides every variance figure
  editAccess:      { type: Boolean, default: false },// false = can add & count, but not change or delete existing records

  status:     { type: String, default: 'Active' },
  lastLoginAt: Date,
  lastActive: String,
}, { timestamps: true });
subUserSchema.index({ userId: 1, username: 1 }, { unique: true });

// Par level for one product at one bar / stock room.
// Maharashtra excise SCM portal catalogue. Every bottle the licensee sells must
// be reported under the portal's own Local Item Code, so this is the bridge
// between a SIROO product and what the portal will accept.
// ── POS MIRROR LEDGER ────────────────────────────────────────────────────────
// A second, independent stock ledger held per bar. It only ever moves because
// the POS moved, so the physical count stays untouched evidence to compare with.
// Nothing here is user-editable.
const posStockSchema = new mongoose.Schema({
  userId:     { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:   { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  locationId: { type: String, required: true },          // always a bar
  productId:  { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct', required: true },

  // Mirror level. Allowed to go negative — that is a signal, not an error.
  fullBottles:{ type: Number, default: 0 },
  openMl:     { type: Number, default: 0 },

  // Running figures since the last settle, which is what variance is measured over
  anchoredAt:     { type: Date, default: Date.now },
  posConsumedMl:  { type: Number, default: 0 },          // chargeable ML only
  posSalesValue:  { type: Number, default: 0 },          // real revenue off the bill
  posLines:       { type: Number, default: 0 },
  posQty:         { type: Number, default: 0 },          // chargeable serves
  ncMl:           { type: Number, default: 0 },          // NC (non-chargeable) ML
  ncQty:          { type: Number, default: 0 },
  lastSaleAt:     Date,
}, { timestamps: true });
posStockSchema.index({ userId: 1, outletId: 1, locationId: 1, productId: 1 }, { unique: true });

// One row each time the mirror is re-anchored to a physical count.
const posSettlementSchema = new mongoose.Schema({
  userId:     { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:   { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  outletName: String,
  locationId: String,
  locationName: String,
  productId:  { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' },
  productName:String,
  bottleSizeMl:Number,
  periodFrom: Date,
  periodTo:   { type: Date, default: Date.now },

  posConsumedMl:      Number,   // chargeable ML the POS says was poured
  posQty:             Number,
  ncMl:               Number,   // NC ML punched on the POS (poured, not charged)
  ncQty:              Number,
  physicalConsumedMl: Number,   // what the scale says was poured
  varianceMl:         Number,   // physical - pos - nc. positive = more gone than billed
  inventoryLogId:     { type: mongoose.Schema.Types.ObjectId, ref: 'InventoryLog' },
  varianceValue:      Number,   // variance costed at purchase price
  posSalesValue:      Number,   // revenue booked on those orders
  posLines:           Number,

  mirrorBeforeMl: Number,
  actualAfterMl:  Number,
  reason: { type: String, enum: ['count','manual'], default: 'count' },
}, { timestamps: true });
posSettlementSchema.index({ userId: 1, periodTo: -1 });

const scmItemSchema = new mongoose.Schema({
  itemType:      String,   // Spirits | Fermented Beer | Mild Beer | Wines
  itemName:      String,
  uom:           String,   // the portal's exact Size string, e.g. "180 ML(50)"
  localItemCode: { type: String, required: true, unique: true },
  bottleSizeMl:  Number,
  bottlesPerCase:Number,
}, { timestamps: true });
scmItemSchema.index({ itemName: 'text' });

const parStockSchema = new mongoose.Schema({
  userId:     { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:   { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  locationId: { type: String, required: true },
  productId:  { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct', required: true },
  minBottles: { type: Number, required: true, min: 0 },
  active:     { type: Boolean, default: true },
  // Dismissing hides the alert until stock climbs back to par and falls again,
  // so ignoring it once does not silence it forever.
  dismissedAt:{ type: Date, default: null },
}, { timestamps: true });
parStockSchema.index({ userId: 1, outletId: 1, locationId: 1, productId: 1 }, { unique: true });

// ── POS Integration Engine Schemas ───────────────────────────────────────────

const posConfigSchema = new mongoose.Schema({
  recipeRepairAt: Date,                 // Update 24.9: recipes learned from re-printed / offer bills put back (once)
  userId:       { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  siRooOutletId:{ type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  posName:      { type: String, required: true, default: 'petpooja' },
  label:        String,
  // Scope: empty = whole outlet (each mapping picks its bar). Set = this
  // connection's webhook is for ONE bar only — every bill it receives is that bar's.
  locationId:   { type: String, default: null },
  locationName: String,
  active:       { type: Boolean, default: true },

  // Petpooja's Global API is push-only: they POST to us on "SAVE AND PRINT".
  // There is no order or menu endpoint to poll, so webhook is the only real mode.
  syncMode:     { type: String, enum: ['webhook'], default: 'webhook' },

  // Identity + optional auth, exactly as the Global API defines them
  restID:       { type: String, index: true },  // properties.Restaurant.restID
  staticToken:  String,                         // matched against payload "token" / "Token"
  webhookKey:   String,                         // secret in the webhook URL — only Petpooja knows it
  autoDeduct:   { type: Boolean, default: true },// deduct stock as bills arrive

  lastEventAt:  Date,
  lastOrderId:  String,
  ordersReceived:{ type: Number, default: 0 },

  // ── Update 13 ──
  // Petpooja's code for this outlet, needed to pull purchases, transfers and
  // recipes (consumption). The app key / secret / access token are SIROO-wide
  // (environment variables), this is the per-outlet part.
  menuSharingCode: String,
  // Petpooja area of a bill (Order.sub_order_type, e.g. "Garden", "AC") → bar.
  // Used by whole-outlet connections to put each bill on the right bar.
  areaMap:   [{ _id: false, area: String, locationId: String, locationName: String }],
  areasSeen: [String],
  // Where Petpooja transfers / issues go (department, or receiver) → SIROO place.
  // locationId 'ignore' = not stock SIROO tracks (e.g. Kitchen).
  destMap:   [{ _id: false, dest: String, locationId: String, locationName: String }],
  destsSeen: [String],
  // Bar used when a bill's area is not mapped yet (whole-outlet connections)
  defaultLocationId: String,
  // Where Petpooja wastage is taken from (Petpooja doesn't say). Blank = this
  // connection's bar, or the Stock Room for a whole-outlet connection.
  // 'ignore' = don't take wastage off SIROO stock.
  wastageLocationId: String,

  // ── Update 24 ──
  // Every ID Petpooja uses for this outlet (the number, e.g. 451240, and the menu
  // sharing code) — learned from accepted bills, so a bill is matched on any of them.
  restIds:      [String],
  petpoojaName: String,                          // the outlet's name in Petpooja (bills, transfer sender / receiver)
  wrongRoute:   { at: Date, via: String },       // its bills last arrived with another connection's token / address
  // Stock Room connection: a Petpooja store outlet (no bills). Its purchases go
  // into the SIROO Stock Room; its transfers wait until the bar accepts them.
  storeOnly:    { type: Boolean, default: false },
  acceptDays:   { type: Number, default: 3 },    // a transfer not accepted after this many days is flagged
  // Setup → live: bills are kept but nothing is poured until Go live; then only
  // bills from liveFrom on are poured.
  setup:        { type: Boolean, default: false },
  liveFrom:     Date,
  // Serve sizes used to pre-fill links: a spirit with no size is one peg
  pegMl:        { type: Number, default: 30 },
  glassMl:      Number,                          // wine "Glass" / "Gls"
  tasterMl:     Number,                          // draught "Taster"
  sync: {
    enabled:       { type: Boolean, default: true },
    lastRunAt:     Date,
    lastOkAt:      Date,
    lastError:     String,
    purchasesFrom: Date,    // purchases / transfers are pulled from this day on
    counts:        { purchases: Number, transfers: Number, wastage: Number, recipes: Number, orders: Number, corrected: Number },
  },
}, { timestamps: true });
posConfigSchema.index({ userId: 1, restID: 1 });
posConfigSchema.index({ staticToken: 1 });

// One row per POS item (or addon) the operator has pointed at real stock.
// The bar is set per mapping — that is what decides which stock gets deducted.
const menuMappingSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig', required: true },
  kind:        { type: String, enum: ['item','addon'], default: 'item' },
  posItemId:   { type: String, required: true },   // itemid, or addon_id for addons
  posItemName: String,
  posCategory: String,
  posGroup:    String,   // Petpooja GroupName (Liquor / Beverages / Food)

  // Where the stock comes off
  locationId:  { type: String, required: true },
  locationName:String,

  // What it comes off
  targetType:  { type: String, enum: ['bottle','prebatch','keg'], default: 'bottle' },
  bottleId:    { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' }, // targetType 'bottle'
  pbRecipeId:  { type: mongoose.Schema.Types.ObjectId, ref: 'PbRecipe' },    // targetType 'prebatch'
  kegBeerId:   { type: mongoose.Schema.Types.ObjectId, ref: 'DraftBeer' },   // targetType 'keg'

  mlPerServe:  { type: Number, default: 0 },
  active:      { type: Boolean, default: true },
  notes:       String,
  auto:        Boolean,   // made by auto-mapping (close name)
}, { timestamps: true });
menuMappingSchema.index({ posConfigId: 1, kind: 1, posItemId: 1 }, { unique: true });

// Items seen on live bills that nobody has mapped yet — the mapping inbox.
// With no menu API, this is the only way to discover what Petpooja is selling.
const posUnmappedItemSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig', required: true },
  kind:        { type: String, enum: ['item','addon'], default: 'item' },
  posItemId:   { type: String, required: true },
  posItemName: String,
  posCategory: String,
  posGroup:    String,
  lastPrice:   Number,
  timesSeen:   { type: Number, default: 0 },
  qtySeen:     { type: Number, default: 0 },
  firstSeenAt: Date,
  lastSeenAt:  Date,
  ignored:     { type: Boolean, default: false },  // e.g. food — never stock-backed
  // Auto-mapping: the closest SIROO bottle when it wasn't sure enough to map it
  suggest: { _id: false, bottleId: mongoose.Schema.Types.ObjectId, name: String, sizeMl: Number,
             ml: Number, mlFrom: String, score: Number, why: String, at: Date },
}, { timestamps: true });
posUnmappedItemSchema.index({ posConfigId: 1, kind: 1, posItemId: 1 }, { unique: true });

// One row per billed line. lineIndex keeps repeated items in one bill distinct,
// and makes a re-printed bill idempotent rather than double-deducting.
const posSaleSchema = new mongoose.Schema({
  userId:         { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId:    { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig' },
  siRooOutletId:  { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },

  posOrderId:     String,
  invoiceId:      String,
  lineIndex:      { type: Number, default: 0 },
  kind:           { type: String, enum: ['item','addon'], default: 'item' },
  posItemId:      String,
  posItemName:    String,
  posCategory:    String,
  posGroup:       String,

  quantity:       Number,
  unitPrice:      Number,
  lineTotal:      Number,
  lineDiscount:   Number,

  // Order-level context straight off the payload
  orderStatus:    { type: String, enum: ['Success','Cancelled'], default: 'Success' },
  cancelReason:   String,                 // Petpooja Order.reason on a cancelled bill
  area:           String,                 // Petpooja Order.sub_order_type
  orderDiscounts: [{ _id: false, title: String, type: { type: String }, rate: Number, amount: Number }],
  // A drink poured from a Petpooja recipe: one part per SIROO bottle it uses
  recipeParts:    [{ _id: false, bottleId: mongoose.Schema.Types.ObjectId, pbRecipeId: mongoose.Schema.Types.ObjectId,
                     kegBeerId: mongoose.Schema.Types.ObjectId,
                     rawName: String, locationId: String, ml: Number, deductedMl: Number, pouredAt: Date }],
  variation:      String,                           // Petpooja variation of the item ("250 Ml", "Bottle")
  itemCode:       String,                           // Petpooja short code of the item
  preLive:        Boolean,                          // billed before the connection went live — never poured
  srcSig:         String,                           // what the line was poured as (before a pre-batch took the spirits' place)
  ppChecked:      Boolean,                          // compared with what Petpooja deducted for this order
  kegCounted:     [mongoose.Schema.Types.ObjectId], // draught beers whose keg count has used this sale
  drinkRecipeId:  mongoose.Schema.Types.ObjectId,   // poured from a SIROO cocktail / mocktail recipe
  pbCounted:      [mongoose.Schema.Types.ObjectId], // pre-batch recipes whose count has used this sale
  recipeVersion:  Number,
  orderType:      String,   // Dine In / Pick Up / Delivery
  paymentType:    String,   // Cash / Card / Online / Other / Part Payment
  orderFrom:      String,   // POS / Zomato / Swiggy ...
  subOrderType:   String,
  tableNo:        String,
  biller:         String,

  // Resolution
  mapped:         { type: Boolean, default: false },
  targetType:     String,
  bottleId:       { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' },
  targetRefId:    mongoose.Schema.Types.ObjectId,  // PbBottle / Keg actually hit
  locationId:     String,
  locationName:   String,
  mlPerServe:     Number,
  totalMlDeducted:Number,

  deducted:       { type: Boolean, default: false },
  reversed:       { type: Boolean, default: false },
  shortfallMl:    { type: Number, default: 0 },   // wanted more than the bar had
  note:           String,

  servedMl:       Number,   // qty × ML per serve, whether or not real stock moved
  isNc:           { type: Boolean, default: false },  // NC / complimentary line
  ncReason:       String,
  mirroredAt:     Date,     // when this line was applied to the POS mirror
  kegLogId:       { type: mongoose.Schema.Types.ObjectId, ref: 'KegLog', default: null },     // keg count that used it
  pbCountId:      { type: mongoose.Schema.Types.ObjectId, ref: 'PbCountLog', default: null }, // pre-batch count that used it

  soldAt:         Date,
}, { timestamps: true });
posSaleSchema.index({ posConfigId: 1, posOrderId: 1, kind: 1, posItemId: 1, lineIndex: 1 }, { unique: true });
posSaleSchema.index({ userId: 1, soldAt: -1 });
posSaleSchema.index({ posConfigId: 1, mapped: 1, soldAt: -1 });

// Raw payload audit — every push is kept so a bad bill can always be traced back.
const posWebhookLogSchema = new mongoose.Schema({
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig' },
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  restID:      String,
  event:       String,
  orderId:     String,
  orderStatus: String,
  ok:          Boolean,
  message:     String,
  linesTotal:  Number,
  linesMapped: Number,
  mlDeducted:  Number,
  payload:     mongoose.Schema.Types.Mixed,
  contentType: String, ip: String, tokenSeen: String,     // to see why a call wasn't matched
  held:        Boolean,                                    // kept for a connection that doesn't exist yet (Petpooja was told OK)
  restaurant:  String,                                     // outlet name on the bill
  at:          { type: Date, default: Date.now },
}, { timestamps: true });
posWebhookLogSchema.index({ posConfigId: 1, at: -1 });
posWebhookLogSchema.index({ userId: 1, held: 1, at: -1 });

const reconciliationSchema = new mongoose.Schema({
  userId:           { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  siRooOutletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  posConfigId:      { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig' },
  bottleId:         { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' },
  bottleName:       String,
  date:             Date,
  openingMl:        Number,
  closingMl:        Number,
  physicalConsumedMl: Number,
  posSalesML:       Number,
  ncMl:             Number,
  counts:           Number,
  variance:         Number,
  variancePct:      String,
  status:           { type: String, enum: ['OK','SHRINKAGE','SURPLUS','UNRECONCILED'], default: 'UNRECONCILED' },
}, { timestamps: true });

// ── Model Registrations ───────────────────────────────────────────────────────


// ── Pre-Batch Schemas ─────────────────────────────────────────────────────────

const pbIngredientSchema = new mongoose.Schema({
  // no userId = SIROO's standard list, shared by every customer (read-only for
  // them); userId = an ingredient that customer added for themselves
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  name:        { type: String, required: true },
  density:     { type: Number, required: true, default: 1.00 }, // g/ml
  unit:        { type: String, default: 'ml' },
  description: String,
  isCustom:    { type: Boolean, default: false },
}, { timestamps: true });

const pbRecipeSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  name:        { type: String, required: true },
  description: String,
  yieldMl:     { type: Number, required: true },  // total batch output in ml
  shelfLifeDays:{ type: Number, default: 7 },
  ingredients: [{
    type:        { type: String, enum: ['spirit','nonalcohol'], required: true },
    productId:   { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' },   // for spirits
    ingredientId:{ type: mongoose.Schema.Types.ObjectId, ref: 'PbIngredient' }, // for non-alcohol
    name:        String,
    quantityMl:  { type: Number, required: true },
    density:     { type: Number, default: 1.00 },
  }],
  avgDensity:  Number, // auto-calculated
  active:      { type: Boolean, default: true },
}, { timestamps: true });

const pbBatchSchema = new mongoose.Schema({
  userId:        { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:      { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  locationId:    String,
  recipeId:      { type: mongoose.Schema.Types.ObjectId, ref: 'PbRecipe', required: true },
  recipeName:    String,
  batchNo:       { type: String, required: true, unique: true },
  producedAt:    { type: Date, default: Date.now },
  expiresAt:     Date,
  yieldMl:       Number,
  avgDensity:    Number,
  // Tare weight captured after bartender weighs filled bottle
  tareWeightG:   { type: Number, default: null },
  filledWeightG: { type: Number, default: null },
  remainingMl:   Number,
  status:        { type: String, enum: ['active','depleted','expired','wasted'], default: 'active' },
  notes:         String,
}, { timestamps: true });

const pbWastageSchema = new mongoose.Schema({
  userId:    { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:  { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  batchId:   { type: mongoose.Schema.Types.ObjectId, ref: 'PbBatch', required: true },
  batchNo:   String,
  recipeName:String,
  wasteMl:   Number,
  reason:    String,
  at:        { type: Date, default: Date.now },
}, { timestamps: true });


const pbBottleSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  batchId:     { type: mongoose.Schema.Types.ObjectId, ref: 'PbBatch', required: true },
  batchNo:     String,
  recipeName:  String,
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  locationId:  String,  // current location (stockroom or bar)
  locationName:String,
  tag:         String,  // auto-generated e.g. "MOJI-001"
  capacityMl:  Number,  // bottle capacity
  filledMl:    Number,  // ml poured in
  grossWeightG:Number,  // total weight of filled bottle from scale
  tareWeightG: Number,  // auto-calculated silently
  avgDensity:  Number,  // inherited from batch
  remainingMl: Number,
  status:      { type: String, enum: ['stockroom','assigned','depleted','wasted'], default: 'stockroom' },
  assignedTo:  String,  // bar name
  assignedAt:  Date,
}, { timestamps: true });


// One row per pre-batch bottle count, with the POS bills for that recipe at
// that bar since the previous count of the recipe there.
const pbCountLogSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  locationId:  String,
  locationName:String,
  bottleId:    { type: mongoose.Schema.Types.ObjectId, ref: 'PbBottle' },
  tag:         String,
  batchId:     { type: mongoose.Schema.Types.ObjectId, ref: 'PbBatch' },
  batchNo:     String,
  recipeId:    { type: mongoose.Schema.Types.ObjectId, ref: 'PbRecipe' },
  recipeName:  String,
  openingMl:   Number,
  remainingMl: Number,
  consumedMl:  Number,
  posWindowFrom: Date,
  posLines:    Number,
  posSoldQty:  Number,
  posSoldMl:   Number,
  posSalesValue: Number,
  ncQty:       Number,
  ncMl:        Number,
  varianceMl:  Number,   // consumed − POS sold − NC
  posConnected:Boolean,
  at:          { type: Date, default: Date.now },
}, { timestamps: true });
pbCountLogSchema.index({ userId: 1, recipeId: 1, locationId: 1, at: -1 });

// ── Draft Beer Brand ("Beers") Schema ─────────────────────────────────────────
// Draft beer is always treated as 1.01 g/ml — never asked for, never shown.
const BEER_DENSITY = 1.01;

const draftBeerSchema = new mongoose.Schema({
  userId:        { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletIds:     [{ type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' }],
  masterBottleId:{ type: mongoose.Schema.Types.ObjectId, ref: 'MasterBottle', default: null },
  name:          { type: String, required: true },
  category:      { type: String, default: 'Draught Beer' },
  source:        { type: String, enum: ['master','craft'], default: 'master' },
  densityGPerMl: { type: Number, default: BEER_DENSITY },
  // Serving sizes in ml — defaults per spec, editable per brand
  servings: {
    glassMl:   { type: Number, default: 330 },
    pitcherMl: { type: Number, default: 1500 },
    towerMl:   { type: Number, default: 3000 },
  },
  // Selling price per serve
  pricing: {
    glass:   { type: Number, default: 0 },
    pitcher: { type: Number, default: 0 },
    tower:   { type: Number, default: 0 },
  },
  // one beer can be on draft at several outlets of the user, each with its own prices
  outletPrices:  [{ _id: false, outletId: mongoose.Schema.Types.ObjectId, glass: Number, pitcher: Number, tower: Number }],
  active:        { type: Boolean, default: true },
  notes:         String,
}, { timestamps: true });
draftBeerSchema.index({ userId: 1, name: 1 }, { unique: true });

// ── Draft Beer Keg Schemas ────────────────────────────────────────────────────

const kegAssignmentSchema = new mongoose.Schema({
  barId:      String,
  barName:    String,
  assignedAt: { type: Date, default: Date.now },
}, { _id: false });

const kegSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  outletName:  String,

  // Beer identity — linked to a Beers-list brand, or a manually typed draft name
  draftBeerId: { type: mongoose.Schema.Types.ObjectId, ref: 'DraftBeer', default: null },
  productId:   { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct', default: null },
  beerName:    { type: String, required: true },
  category:    { type: String, default: 'Draught Beer' },

  kegTag:      { type: String, required: true },   // e.g. "Keg 1"
  capacityMl:  { type: Number, required: true },   // beer quantity when full
  fullWeightG: { type: Number, required: true },   // total weight of the full keg
  // Auto-derived: tare = fullWeight − (capacity × density). Never entered by the user.
  tareWeightG: { type: Number, required: true },
  densityGPerMl:{ type: Number, default: BEER_DENSITY },  // always 1.01 for draft beer

  costPerKeg:  { type: Number, default: 0 },       // optional, for stock valuation

  // Current location — stock room until assigned
  locationId:  String,
  locationName:String,
  assignments: [kegAssignmentSchema],              // a keg line may feed one or more bars

  // Live figures
  currentWeightG:  { type: Number, default: null },
  remainingMl:     { type: Number, default: 0 },
  totalConsumedMl: { type: Number, default: 0 },
  totalWastageMl:  { type: Number, default: 0 },

  // Sales recorded during inventory, by serve type
  totalGlasses:    { type: Number, default: 0 },
  totalPitchers:   { type: Number, default: 0 },
  totalTowers:     { type: Number, default: 0 },
  totalSoldMl:     { type: Number, default: 0 },
  totalSalesValue: { type: Number, default: 0 },

  // active = connected at its bar (one keg of a beer per bar at a time);
  // standby = at the bar, waiting — it is connected when the one before is empty
  status:      { type: String, enum: ['stockroom','active','standby','closed'], default: 'stockroom' },
  connectedAt: { type: Date, default: Date.now },
  tappedAt:    Date,                               // when it was connected at the bar
  lastInventoryAt: Date,
  closedAt:    Date,
  notes:       String,
}, { timestamps: true });
kegSchema.index({ userId: 1, outletId: 1, kegTag: 1 }, { unique: true });

// One row per inventory cycle / lifecycle event — the audit trail
const kegLogSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  kegId:       { type: mongoose.Schema.Types.ObjectId, ref: 'Keg', required: true },
  kegTag:      String,
  beerName:    String,
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  outletName:  String,
  locationId:  String,
  locationName:String,
  type:        { type: String, enum: ['register','assign','transfer','inventory','wastage','closing','connect'], default: 'inventory' },
  weightG:     Number,   // current weight entered by the user
  openingMl:   Number,   // remaining before this cycle
  remainingMl: Number,   // remaining after this cycle
  consumedMl:  Number,   // gross drop over the cycle (includes wastage)
  wastageMl:   Number,
  netConsumedMl: Number, // consumed − wastage = what actually went out as sales
  wastageReason: String,
  // Sales entered for this cycle
  glassesSold:  Number,
  pitchersSold: Number,
  towersSold:   Number,
  soldMl:       Number,   // glasses×330 + pitchers×1500 + towers×3000
  salesValue:   Number,   // priced from the brand's per-serve rates
  varianceMl:   Number,   // net consumed − sold (unaccounted pour)
  posMode:     Boolean,  // sold figures came from the POS, wastage was derived
  ncMl:        Number,   // NC poured (from the POS)
  posLines:    Number,
  posWindowFrom: Date,
  totalSell:   Number,
  note:        String,
  at:          { type: Date, default: Date.now },
}, { timestamps: true });

const kegWastageSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  kegId:       { type: mongoose.Schema.Types.ObjectId, ref: 'Keg', required: true },
  kegTag:      String,
  beerName:    String,
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet' },
  locationId:  String,
  locationName:String,
  wasteMl:     Number,
  reason:      String,   // Spillage | Foam | Cleaning | Other
  isFinal:     { type: Boolean, default: false },  // recorded at Declare Keg Empty
  at:          { type: Date, default: Date.now },
}, { timestamps: true });

// ── Petpooja raw materials → SIROO bottles (per customer) ───────────────────
// Raw materials have no id in Petpooja's consumption data, so they are matched
// on SAP code when there is one, else on the name.
const posRawMaterialSchema = new mongoose.Schema({
  userId:   { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  key:      { type: String, required: true },          // 'sap:<code>' or 'name:<normalised name>'
  name:     String,
  sapCode:  String,
  units:    [String],                                  // units seen (ml, gm, Btl …)
  bottleId: { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct', default: null },
  kegBeerId:  { type: mongoose.Schema.Types.ObjectId, ref: 'DraftBeer', default: null },   // a keg (draught beer)
  pbRecipeId: { type: mongoose.Schema.Types.ObjectId, ref: 'PbRecipe', default: null },    // a pre-batch made in SIROO
  purchaseUnit: String, convQty: Number, consUnit: String,   // from Petpooja's Raw Material Report (ML in one purchase unit)
  uploaded: Boolean,
  ignored:  { type: Boolean, default: false },         // not liquor (sugar syrup, lemons …)
  autoLinked: Boolean,                                 // linked by close name (auto-mapping)
  suggest:  { _id: false, bottleId: mongoose.Schema.Types.ObjectId, name: String, sizeMl: Number, score: Number, at: Date },
  timesSeen:{ type: Number, default: 0 },
  lastSeenAt: Date,
}, { timestamps: true });
posRawMaterialSchema.index({ userId: 1, key: 1 }, { unique: true });

// ── Recipes learned from Petpooja's consumption data ────────────────────────
const posRecipeSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig', required: true },
  posItemId:   { type: String, required: true },
  posItemName: String,                                 // shown name ("Toit Wit · 250 Ml")
  itemName: String, variation: String,
  posCategory: String,
  posGroup:    String,
  ingredients: [{ _id: false, name: String, sapCode: String, key: String, qtyPerUnit: Number, unit: String }],
  version:     { type: Number, default: 1 },
  learnedFromOrder: String,
  learnedAt:   Date,
  changes:     [{ _id: false, at: Date, orderId: String, version: Number, before: String, after: String }],
}, { timestamps: true });
posRecipeSchema.index({ posConfigId: 1, posItemId: 1 }, { unique: true });

// ── Purchases and transfers pulled from Petpooja ────────────────────────────
const posInvDocSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig', required: true },
  kind:        { type: String, enum: ['purchase', 'transfer', 'wastage'], required: true },
  docId:       { type: String, required: true },       // purchase_id / sale_id
  invoiceNo:   String,
  docDate:     Date,                                   // when Petpooja recorded it (created_on)
  invoiceDay:  String,                                 // the invoice date as typed in Petpooja (YYYY-MM-DD)
  party:       String,                                 // supplier / receiver
  from:        String,                                 // transfers: from department
  dest:        String,                                 // transfers: to department / receiver
  actionStatus:String,
  modifiedOn:  String,
  // 'sent' = a Stock Room transfer waiting for the bar to accept it in Petpooja
  // 'error' = the record can't be read (message says what is missing)
  state:       { type: String, enum: ['applied', 'partial', 'pending', 'ignored', 'reversed', 'sent', 'error'], default: 'pending' },
  message:     String,
  // A transfer between two Petpooja outlets of one SIROO outlet (Stock Room → bar):
  // the sender's document is 'sent' and moves nothing; the receiver's purchase
  // (received: true) moves the stock when it is accepted in Petpooja.
  fromLocationId: String, toLocationId: String, peerConfigId: mongoose.Schema.Types.ObjectId,
  received:    Boolean,
  // Update 24.6 — the other side as Petpooja names it (purchase: receiver_id / type,
  // transfer: sender_id / type), the transfer a purchase accepts (po_id = sale_id),
  // and the SIROO outlets on each side (empty = outside SIROO: a supplier, an unknown outlet)
  otherId: String, otherType: String, poId: String, pairId: mongoose.Schema.Types.ObjectId, byHand: Boolean,
  fromOutletId: mongoose.Schema.Types.ObjectId, toOutletId: mongoose.Schema.Types.ObjectId,
  accepted:    { _id: false, at: Date, by: String, differs: Boolean, invoiceNo: String },
  raw:         mongoose.Schema.Types.Mixed,            // the document as Petpooja sent it
  lines: [{
    _id: false, name: String, sapCode: String, itemId: String, qty: Number, unit: String,
    price: Number, landingPerBottle: Number,
    bottleId: mongoose.Schema.Types.ObjectId, bottles: Number,     // what was applied
    ml: Number, locationId: String,                                // ML added at the receiving place (wastage: taken off), and where
    fromMl: Number, short: Number, size: Number,                   // ML taken from the sending place; ML it did not have; bottle ML
    applied: { type: Boolean, default: false }, note: String,
  }],
  appliedAt:   Date,
}, { timestamps: true });
posInvDocSchema.index({ posConfigId: 1, kind: 1, docId: 1 }, { unique: true });

// ── Short-lived lookup cache (speed) ─────────────────────────────────────────
// The user / staff member is checked on every request and an outlet on every
// POS sale and count. Those rarely change, so they are kept for a few seconds.
// Any change to a user, staff member or outlet clears the cache at once.
const lookupCache = new Map();               // key → { at, value }
const LOOKUP_TTL_MS = 15000;
async function cached(key, load) {
  const hit = lookupCache.get(key);
  if (hit && Date.now() - hit.at < LOOKUP_TTL_MS) return hit.value;
  const value = await load();
  if (lookupCache.size > 5000) lookupCache.clear();
  lookupCache.set(key, { at: Date.now(), value });
  return value;
}
const clearLookups = () => lookupCache.clear();
// name + bars of an outlet (read-only)
const cachedOutlet = id => cached(`o:${id}`, () => Outlet.findById(id).select('name bars userId').lean().catch(() => null));
for (const sc of [userSchema, subUserSchema, outletSchema])
  for (const op of ['save', 'findOneAndUpdate', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'findOneAndDelete', 'replaceOne'])
    sc.post(op, clearLookups);

// Bottle photos, one per master bottle. Kept out of the master bottle record:
// a list read would otherwise drag every photo through the database.
const bottlePhotoSchema = new mongoose.Schema({
  masterBottleId: { type: mongoose.Schema.Types.ObjectId, ref: 'MasterBottle', required: true, unique: true },
  image: String,
}, { timestamps: true });
const BottlePhoto = mongoose.model('BottlePhoto', bottlePhotoSchema);

// Saves (or removes) a bottle's photo; returns the fields for the master record
async function storeBottlePhoto(masterId, image) {
  if (image === undefined) return {};
  if (!image) { await BottlePhoto.deleteOne({ masterBottleId: masterId }); return { hasImage: false }; }
  await BottlePhoto.findOneAndUpdate({ masterBottleId: masterId }, { image }, { upsert: true });
  return { hasImage: true };
}

// One-time move of photos out of the master bottle records
async function movePhotosOut() {
  const ids = await MasterBottle.find({ image: { $exists: true, $nin: [null, ''] } }).select('_id').lean();
  for (const { _id } of ids) {
    const b = await MasterBottle.findById(_id).select('image').lean();
    if (!b?.image) continue;
    await BottlePhoto.findOneAndUpdate({ masterBottleId: _id }, { image: b.image }, { upsert: true });
    await MasterBottle.collection.updateOne({ _id }, { $set: { hasImage: true }, $unset: { image: '' } });
  }
  if (ids.length) console.log(`[photos] moved ${ids.length} bottle photo(s) to their own collection`);
}

const User          = mongoose.model('User',          userSchema);
const MasterBottle  = mongoose.model('MasterBottle',  masterBottleSchema);
const Outlet        = mongoose.model('Outlet',        outletSchema);
const UserProduct   = mongoose.model('UserProduct',   userProductSchema);
// ── Re-check of Petpooja documents: every change it makes to stock levels,
// documents and logs is recorded — a preview is taken back exactly, an applied
// re-check can be undone later (by the inverse of its own changes only).
const recheckALS = new AsyncLocalStorage();
// a stock row remembers the level it was read with, so a save knows its own change without another read
function levelRead() { this.$locals.lv = { full: this.fullBottles || 0, ml: this.openMl || 0 }; }
function levelBefore() {
  if (!recheckALS.getStore()) return;
  const o = this.isNew ? { full: 0, ml: 0 } : this.$locals.lv || { full: 0, ml: 0 };
  this.$locals.delta = { full: (this.fullBottles || 0) - o.full, ml: (this.openMl || 0) - o.ml };
}
async function levelAfter() {
  const d = this.$locals.delta; levelRead.call(this); this.$locals.delta = null;
  const run = recheckALS.getStore();
  if (run && d && (d.full || d.ml)) await run.noteLevel(this.constructor.modelName, String(this._id), d);
}
async function trackDoc() {
  const run = recheckALS.getStore(); if (!run || run.docs.has(String(this._id))) return;
  run.docs.set(String(this._id), true);
  await run.noteDoc(String(this._id), this.isNew ? null : await this.constructor.findById(this._id).lean());
}
async function trackLog() { const run = recheckALS.getStore(); if (run) await run.noteLog(this.constructor.modelName, String(this._id)); }
for (const sch of [stockSchema, posStockSchema]) { sch.post('init', levelRead); sch.pre('save', levelBefore); sch.post('save', levelAfter); }
posInvDocSchema.pre('save', trackDoc); historySchema.post('save', trackLog); inventoryLogSchema.post('save', trackLog);

const Stock         = mongoose.model('Stock',         stockSchema);
const InventoryLog  = mongoose.model('InventoryLog',  inventoryLogSchema);
const History       = mongoose.model('History',       historySchema);
const SubUser       = mongoose.model('SubUser',       subUserSchema);
const ParStock      = mongoose.model('ParStock',      parStockSchema);
const ScmItem       = mongoose.model('ScmItem',       scmItemSchema);
const PosStock      = mongoose.model('PosStock',      posStockSchema);
const PbCountLog    = mongoose.model('PbCountLog',    pbCountLogSchema);
const PosSettlement = mongoose.model('PosSettlement', posSettlementSchema);
const SpiritCategory = mongoose.model('SpiritCategory', spiritCategorySchema);
const PbIngredient   = mongoose.model('PbIngredient',   pbIngredientSchema);
const PbBottle       = mongoose.model('PbBottle',       pbBottleSchema);
const PbRecipe       = mongoose.model('PbRecipe',       pbRecipeSchema);
const PbBatch        = mongoose.model('PbBatch',        pbBatchSchema);
const PbWastage      = mongoose.model('PbWastage',      pbWastageSchema);
const PosConfig     = mongoose.model('PosConfig',     posConfigSchema);
const MenuMapping   = mongoose.model('MenuMapping',   menuMappingSchema);
const PosSale       = mongoose.model('PosSale',       posSaleSchema);
const PosUnmapped   = mongoose.model('PosUnmapped',   posUnmappedItemSchema);
const PosWebhookLog = mongoose.model('PosWebhookLog', posWebhookLogSchema);
const Reconciliation = mongoose.model('Reconciliation', reconciliationSchema);
const DraftBeer      = mongoose.model('DraftBeer',      draftBeerSchema);
const Keg            = mongoose.model('Keg',            kegSchema);
const KegLog         = mongoose.model('KegLog',         kegLogSchema);
const KegWastage     = mongoose.model('KegWastage',     kegWastageSchema);
const PosRawMaterial = mongoose.model('PosRawMaterial', posRawMaterialSchema);
const PosRecipe      = mongoose.model('PosRecipe',      posRecipeSchema);
const PosInvDoc      = mongoose.model('PosInvDoc',      posInvDocSchema);
// status: running → ready (held) → applied | discarded; failed; undone
const PosRecheck     = mongoose.model('PosRecheck', new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', index: true }, outletId: mongoose.Schema.Types.ObjectId, outletName: String,
  from: Date, at: { type: Date, default: Date.now }, status: String, progress: mongoose.Schema.Types.Mixed, error: String,
  heldUntil: Date, appliedAt: Date, undoneAt: Date,
  lv: { type: mongoose.Schema.Types.Mixed, default: {} },                       // journal: stock-row changes
  levels: [{ _id: false, model: String, id: String, full: Number, ml: Number }],  // (24.4)
  logs: [{ _id: false, model: String, id: String }], report: mongoose.Schema.Types.Mixed,
}, { minimize: false }));
const PosRecheckDoc  = mongoose.model('PosRecheckDoc', new mongoose.Schema({ runId: { type: mongoose.Schema.Types.ObjectId, index: true }, docId: String, before: mongoose.Schema.Types.Mixed }));

// ── The menu of a connection (Update 24): every item + variation Petpooja bills.
// Rows come from Petpooja's menu export (before go-live) and from the bills.
// What an item is linked to lives where it always did (MenuMapping, PosRecipe,
// DrinkRecipe.posItems); this is the list they are shown and linked from.
const posMenuItemSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig', required: true },
  kind:        { type: String, enum: ['item', 'addon'], default: 'item' },
  posItemId:   { type: String, required: true },       // the id bills carry; "n:<name>" until the first bill
  nameKey:     String,                                 // normalised "name|variation"
  name: String, variation: String, shortCode: String, category: String, group: String, area: String, price: Number,
  ignored:     { type: Boolean, default: false },      // "Not tracked"
  uploaded:    Boolean,
  suggest:     { _id: false, kind: String, refId: mongoose.Schema.Types.ObjectId, name: String, sizeMl: Number, ml: Number, mlFrom: String, sure: Boolean, why: String },
  timesSold:   { type: Number, default: 0 },
  lastSoldAt:  Date,
}, { timestamps: true });
posMenuItemSchema.index({ posConfigId: 1, kind: 1, posItemId: 1 }, { unique: true });
posMenuItemSchema.index({ posConfigId: 1, nameKey: 1 });
const PosMenuItem = mongoose.model('PosMenuItem', posMenuItemSchema);

// ─── Helpers ────────────────────────────────────────────────────────────────

const now = () => new Date().toISOString();

function signToken(payload, expiresIn = '7d') {
  return jwt.sign(payload, JWT_SECRET, { expiresIn, algorithm: 'HS256' });
}
const verifyToken = token => jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });

// The SIROO admin ID works as the owner, but nothing it does is shown as an
// activity: its history rows are hidden and its edits are not marked.
const actor = new AsyncLocalStorage();
const stealth = () => Boolean(actor.getStore()?.sa);
function supportTrail(req, res) {
  if (req.method === 'GET') return;
  const body = JSON.stringify(req.body || {}, (k, v) => /password|file|image/i.test(k) ? undefined : v).slice(0, 600);
  res.on('finish', () => SupportLog.create({ userId: req.auth.userId, method: req.method, path: (req.originalUrl || '').split('?')[0], status: res.statusCode, body }).catch(() => {}));
}

async function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    req.auth = verifyToken(token);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
  // User routes need a user — an admin token is not accepted here
  if (!req.auth.userId) return res.status(401).json({ error: 'Invalid or expired token' });

  // Sub-users are checked live on every request, so disabling one, changing
  // their password or removing access takes effect at once — not in 7 days.
  if (req.auth.role === 'subuser') {
    try {
      const sub = await cached(`s:${req.auth.subUserId}`, () => SubUser.findById(req.auth.subUserId)
        .select('status sections outletAccess financialAccess varianceAccess editAccess tokensValidAfter userId').lean());
      if (!sub || String(sub.userId) !== String(req.auth.userId))
        return res.status(401).json({ error: 'Session expired. Please log in again.' });
      if (sub.status !== 'Active')
        return res.status(403).json({ error: 'This account has been disabled by your manager.' });
      if (sub.tokensValidAfter && req.auth.iat * 1000 < sub.tokensValidAfter.getTime() - 1000)
        return res.status(401).json({ error: 'Session expired. Please log in again.' });
      req.auth.sections        = sub.sections || [];
      req.auth.outletAccess    = (sub.outletAccess || []).map(String);
      req.auth.financialAccess = Boolean(sub.financialAccess);
      req.auth.varianceAccess  = Boolean(sub.varianceAccess);
      req.auth.editAccess      = Boolean(sub.editAccess);
    } catch (e) { return res.status(500).json({ error: 'Could not verify your session' }); }
    // Without edit access a staff member can add and count, but cannot change
    // or delete anything that already exists.
    const path = (req.originalUrl || '').split('?')[0];
    if (!req.auth.editAccess && (['PUT', 'PATCH', 'DELETE'].includes(req.method) || EDIT_POST_PATHS.some(rx => rx.test(path))))
      return res.status(403).json({ error: 'Your account can add and count, but not edit or delete. Ask your manager for edit access.', deniedSection: 'edit' });
  }
  // A sub-user acts inside the owner's account, so userId always points at the owner.
  if (req.auth.sa) { supportTrail(req, res); return actor.run({ sa: true }, () => financialFilter(req, res, next)); }
  financialFilter(req, res, next);
}

// ══════════════════════════════════════════════════════════════════════════════
// ACCESS CONTROL
//
// A sub-user's token carries their granted sections, outlets and money flag.
// The sidebar hides what they lack, but the API is what actually enforces it —
// a hidden section is still refused if called directly.
// ══════════════════════════════════════════════════════════════════════════════

const SECTIONS = [
  { key:'dashboard',   label:'Dashboard' },
  { key:'inventory',   label:'Inventory (take count)' },
  { key:'stockroom',   label:'Stock Room' },
  { key:'barinventory',label:'Bar Inventory' },
  { key:'addstock',    label:'Add Stock' },
  { key:'assign',      label:'Assign to Bar' },
  { key:'transfers',   label:'Transfers' },
  { key:'products',    label:'Products' },
  { key:'prebatch',    label:'Cocktail / Mocktail (Pre-Batch)' },
  { key:'keg',         label:'Keg / Draft Beer' },
  { key:'parstock',    label:'Par Stock Alerts' },
  { key:'reports',     label:'Reports' },
  { key:'salesreport', label:'Sales Report' },
  { key:'excise',      label:'Excise Report' },
  { key:'history',     label:'History' },
  { key:'outlets',     label:'Outlets & Bars' },
  { key:'subusers',    label:'Sub-Users' },
  { key:'pos',         label:'POS Stock' },
  { key:'possales',    label:'POS Sales & NC Reports' },
  { key:'scale',       label:'Weighing Scale' },
  { key:'settings',    label:'Settings' },
];
const SECTION_KEYS = SECTIONS.map(s => s.key);

const isSub = req => req.auth?.role === 'subuser';

// Owners have everything; sub-users only what was ticked.
function hasSection(req, key) {
  if (!isSub(req)) return true;
  return Array.isArray(req.auth.sections) && req.auth.sections.includes(key);
}
function canSeeMoney(req) {
  return !isSub(req) || req.auth.financialAccess === true;
}
function canSeeVariance(req) {
  return !isSub(req) || req.auth.varianceAccess === true;
}
function canSeePosSales(req) {
  return hasSection(req, 'possales');
}
function canEdit(req) {
  return !isSub(req) || req.auth.editAccess === true;
}
function allowedOutlets(req) {
  return isSub(req) ? (req.auth.outletAccess || []).map(String) : null; // null = all
}
function canUseOutlet(req, outletId) {
  const list = allowedOutlets(req);
  if (!list) return true;
  return !outletId || list.includes(String(outletId));
}

// Route guard. Accepts one key or several — any one of them is enough.
function requireSection(...keys) {
  return (req, res, next) => {
    if (keys.some(k => hasSection(req, k))) return next();
    const label = SECTIONS.find(s => s.key === keys[0])?.label || keys[0];
    return res.status(403).json({ error: `Your account does not have access to ${label}`, deniedSection: keys[0] });
  };
}

// Blocks an outlet the sub-user was never assigned, wherever it appears.
// Report filters can pick several: "a,b" (or a repeated query key) → ['a','b']
const qList = v => [...new Set((Array.isArray(v) ? v : [v]).flatMap(x => String(x ?? '').split(',')).map(x => x.trim()).filter(Boolean))];
const qIn = l => l.length > 1 ? { $in: l } : l[0];
// Outlets / places / bottles picked in a report; a category picks its bottles
async function reportPick(req) {
  const outlets = qList(req.query.outletId), locations = qList(req.query.locationId), cats = qList(req.query.category);
  let products = qList(req.query.productId);
  if (cats.length) {
    const inCats = await UserProduct.find({ userId: req.auth.userId, category: { $in: cats } }).select('_id').lean();
    products = [...new Set([...products, ...inCats.map(p => String(p._id))])];
    if (!products.length) products = ['000000000000000000000000'];       // a category with no bottles = nothing
  }
  const has = (list, v) => !list.length || list.includes(String(v));
  return { outlets, locations, products, has };
}

function guardOutlet(req, res, next) {
  const outletId = req.query.outletId || req.body?.outletId || req.params?.outletId;
  if (outletId && qList(outletId).some(id => !canUseOutlet(req, id))) {
    return res.status(403).json({ error: 'You do not have access to this outlet' });
  }
  next();
}

// Money is stripped server-side, not just hidden in the UI, so a sub-user
// without financial access cannot read prices out of the network tab.
const MONEY_FIELDS = ['cost','totalSell','stockValue','totalStockValue','salesValue','unitPrice','lineTotal','lineDiscount','price','amount','totalCost','value',
  'posSalesValue','varianceValue','gapValue','costOfSales','totalValue','totalPosSales','totalVarianceValue',
  'menuValue','ncCostValue','totalNcCostValue','barPrices',
  'landingCost','landingCosts','avgCost','lastCost','landingPrice','landingValue','totalLandingValue','sellingPrice','outletPrices'];
// Variance figures, hidden from staff without "Variance visible"
const VARIANCE_FIELDS = ['varianceMl','variancePct','varianceValue','variance','totalVarianceMl','totalVarianceValue',
  'gapMl','gapValue','shortOnShelf','excess','short','shrinkage','surplus'];
// POS sales & NC figures, hidden from staff without the "POS Sales & NC Reports" section
const POS_SALES_FIELDS = ['posSoldMl','posSoldQty','posBills','posSalesValue','posConsumedMl','posQty','ncMl','ncQty',
  'ncCostValue','totalPosMl','totalPosSales','totalNcMl','totalNcQty','totalNcCostValue','posLinked','posSalesML'];
// Pages that are POS by nature keep their POS figures (they have their own section)
const POS_FIELDS_EXEMPT = [/^\/api\/pos-stock/, /^\/api\/pos\//, /^\/api\/kegs/];
// POST routes that change existing records (all PUT/PATCH/DELETE count already)
const EDIT_POST_PATHS = [/^\/api\/stock\/adjust/, /^\/api\/pos\/menu\//];

// The response is turned into plain JSON first. Walking raw database documents
// broke every ID and date (an ID became {"i0":…}), so staff without money
// access saw no outlets at all.
function stripFields(payload, drop) {
  if (Array.isArray(payload)) return payload.map(x => stripFields(x, drop));
  if (payload && typeof payload === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(payload)) {
      if (drop.has(k)) continue;
      out[k] = (v && typeof v === 'object') ? stripFields(v, drop) : v;
    }
    return out;
  }
  return payload;
}
function stripMoney(payload) {
  if (payload === undefined) return payload;
  return stripFields(JSON.parse(JSON.stringify(payload)), new Set(MONEY_FIELDS));
}

// Wraps res.json once per request so every handler is covered automatically.
// Decided when the response is sent, using the access loaded for this request.
function financialFilter(req, res, next) {
  const original = res.json.bind(res);
  res.json = body => {
    if (body === undefined || !isSub(req)) return original(body);
    const path = (req.originalUrl || '').split('?')[0];
    const drop = new Set([
      ...(canSeeMoney(req)    ? [] : MONEY_FIELDS),
      ...(canSeeVariance(req) ? [] : VARIANCE_FIELDS),
      ...(canSeePosSales(req) || POS_FIELDS_EXEMPT.some(rx => rx.test(path)) ? [] : POS_SALES_FIELDS),
    ]);
    if (!drop.size) return original(body);
    return original(stripFields(JSON.parse(JSON.stringify(body)), drop));
  };
  next();
}

function adminMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    const decoded = verifyToken(token);
    if (decoded.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
    req.auth = decoded;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

async function subscriptionCheck(req, res, next) {
  try {
    const user = await cached(`u:${req.auth.userId}`, () => User.findById(req.auth.userId).lean());
    if (!user) return res.status(401).json({ error: 'User not found' });
    if (user.status === 'Blocked') return res.status(403).json({ error: 'Account blocked. Contact SIROO support.' });
    if (new Date(user.subscriptionEnds) < new Date()) return res.status(403).json({ error: 'Subscription expired. Contact SIROO to renew.' });
    // Owner's password changed after this login was issued
    const validAfter = req.auth.sa ? user.support?.tokensValidAfter : user.tokensValidAfter;
    if (req.auth.role !== 'subuser' && validAfter && req.auth.iat * 1000 < validAfter.getTime() - 1000)
      return res.status(401).json({ error: 'Session expired. Please log in again.' });
    req.user = user;
    next();
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}

function locationName(outlet, locationId) {
  return outlet?.bars?.find(b => b._id?.toString() === locationId || b.id === locationId)?.name || '';
}

async function addHistory(userId, action, details = {}) {
  await History.create({ userId, action, at: new Date(), ...details, ...(stealth() ? { hidden: true, userName: undefined } : {}) }).catch(() => {});
}

// countMethod:
//   'empty' (default) — user enters the EMPTY bottle count. Original logic, untouched.
//   'full'            — user enters the REMAINING FULL bottle count; the difference
//                       against opening is treated as consumed bottles.
// Both paths end at the same ml maths, so downstream inventory/reporting is unchanged.
function calculateConsumption({ openingFullBottles, openingOpenMl, emptyBottles, remainingMl, bottleSizeMl, cost, countMethod = 'empty', closingFullBottles: closingFullInput }) {
  const size      = Math.max(1, Number(bottleSizeMl || 1));
  const openFull  = Math.max(0, Number(openingFullBottles || 0));
  const openMl    = Math.max(0, Number(openingOpenMl || 0));
  const closingMl = Math.max(0, Number(remainingMl || 0));

  // Total ml available at opening = open bottle + full bottles
  const totalOpeningMl = openMl + openFull * size;

  let closingFullBottles;
  if (countMethod === 'full') {
    // User physically counted the unopened bottles left on the shelf
    closingFullBottles = Math.max(0, Number(closingFullInput || 0));
  } else {
    // Existing behaviour — drain from the open bottle first, then count full bottles consumed
    const empties = Math.max(0, Number(emptyBottles || 0));
    closingFullBottles = Math.max(0, openFull - empties - (closingMl > 0 ? 1 : 0));
  }

  const totalClosingMl  = closingMl + closingFullBottles * size;
  const consumedMl      = Math.max(0, Math.round(totalOpeningMl - totalClosingMl));
  const consumedBottles = Math.max(0, openFull - closingFullBottles);

  const perMl = Number(cost || 0) / size;
  return { consumedMl, totalSell: Math.round(consumedMl * perMl), closingFullBottles, consumedBottles };
}

// Selling price at a bar: that bar's own price if one is set, else its outlet's
// price, else the product price.
function priceAt(product, locationId, outletId) {
  if (!product) return 0;
  if (locationId != null) {
    const hit = (product.barPrices || []).find(b => String(b.locationId) === String(locationId));
    if (hit && Number(hit.price) > 0) return Number(hit.price);
  }
  if (outletId != null) {
    const op = (product.outletPrices || []).find(o => String(o.outletId) === String(outletId));
    if (op && Number(op.price) > 0) return Number(op.price);
  }
  return Number(product.cost || 0);
}

// The bottle as weighed at one outlet: that outlet's full weight if it has its
// own, else the product's. Used to turn a scale reading into ML.
function outletWeightOf(product, outletId) {
  if (!product || outletId == null) return null;
  const w = (product.outletWeights || []).find(o => String(o.outletId) === String(outletId));
  return w && Number(w.fullBottleWeightG) > 0 ? w : null;
}
function productAtOutlet(product, outletId) {
  const w = outletWeightOf(product, outletId);
  if (!w) return product;
  return { bottleSizeMl: product.bottleSizeMl, emptyWeightManual: product.emptyWeightManual,
           emptyBottleWeightG: product.emptyBottleWeightG, fullBottleWeightG: Number(w.fullBottleWeightG) };
}

// ── Landing cost (what a bottle cost to bring in) ───────────────────────────
// One weighted average per product per outlet. The Stock Room and the bars of
// an outlet share it, because assigning a bottle to a bar doesn't change what
// it cost. Stock value = bottles on hand × this average.
const round2 = n => Math.round(Number(n) * 100) / 100;

function landingCostAt(product, outletId) {
  if (!product || !outletId) return null;
  const hit = (product.landingCosts || []).find(l => String(l.outletId) === String(outletId));
  return hit && Number(hit.avgCost) > 0 ? Number(hit.avgCost) : null;
}

// Bottles (full + open as a fraction) of a product across one outlet
async function outletBottlesOnHand(userId, outletId, product) {
  const size  = Math.max(1, Number(product.bottleSizeMl || 1));
  const lines = await Stock.find({ userId, outletId, productId: product._id });
  return lines.reduce((a, l) => a + Number(l.fullBottles || 0) + Number(l.openMl || 0) / size, 0);
}

// A purchase of `qty` bottles at `price` each blends into the average:
//   new avg = (bottles already on hand × old avg + qty × price) ÷ (on hand + qty)
// Call BEFORE the bottles are added to stock. Stock with no landing cost yet
// takes the new price.
async function applyPurchaseCost(userId, product, outletId, qty, price) {
  const q = Number(qty), c = Number(price);
  if (!(q > 0) || !(c > 0)) return null;
  const onHand = Math.max(0, await outletBottlesOnHand(userId, outletId, product));
  const prev   = landingCostAt(product, outletId);
  const avg    = prev && onHand > 0 ? (onHand * prev + q * c) / (onHand + q) : c;
  setLandingCost(product, outletId, avg, c);
  await product.save();
  return round2(avg);
}

// Sets the average directly (opening stock, or a correction from Edit Bottle)
function setLandingCost(product, outletId, avgCost, lastCost) {
  const list = (product.landingCosts || []).filter(l => String(l.outletId) !== String(outletId));
  list.push({ outletId, avgCost: round2(avgCost), lastCost: round2(lastCost ?? avgCost), updatedAt: new Date() });
  product.landingCosts = list;
}

function stockValueOf(product, line) {
  const cost = landingCostAt(product, line.outletId);
  if (!cost) return 0;
  const size = Math.max(1, Number(product.bottleSizeMl || 1));
  return Number(line.fullBottles || 0) * cost + (Number(line.openMl || 0) / size) * cost;
}

// Moves the POS mirror of a bar by a number of ML (stock corrections and opening
// stock), so the live POS level doesn't drift from the shelf.
async function mirrorShiftMl(userId, outletId, locationId, product, deltaMl) {
  if (!deltaMl || !(await isBar(outletId, locationId))) return;
  const m = await PosStock.findOne({ userId, outletId, locationId, productId: product._id });
  if (!m) return;
  const size = Math.max(1, Number(product.bottleSizeMl || 750));
  const totalMl = m.fullBottles * size + m.openMl + Number(deltaMl);
  m.fullBottles = Math.floor(totalMl / size);
  m.openMl      = Math.round(totalMl - m.fullBottles * size);
  await m.save();
}

async function getOrCreateStock(userId, outletId, locationId, productId) {
  let line = await Stock.findOne({ userId, outletId, locationId, productId });
  if (!line) {
    line = await Stock.create({ userId, outletId, locationId, productId, fullBottles: 0, openMl: 0 });
  }
  return line;
}

// Products for a set of stock lines in ONE database trip (not one per line)
async function productsById(ids) {
  const uniq = [...new Set(ids.filter(Boolean).map(String))];
  if (!uniq.length) return new Map();
  const list = await UserProduct.find({ _id: { $in: uniq } });
  return new Map(list.map(p => [String(p._id), p]));
}

async function enrichStock(userId, outletId, locationId) {
  const lines = await Stock.find({ userId, outletId, locationId });
  const byId = await productsById(lines.map(l => l.productId));
  const result = [];
  for (const line of lines) {
    const p = byId.get(String(line.productId));
    if (!p) continue;
    const price = priceAt(p, line.locationId, line.outletId);
    const landingCost = landingCostAt(p, line.outletId);
    const stockValue = stockValueOf(p, line);
    result.push({
      productId: line.productId,
      id: p._id,
      name: p.name,
      category: p.category,
      bottleSizeMl: p.bottleSizeMl,
      cost: price,                 // selling price at this bar
      landingCost,                 // weighted average landing cost (null = not set yet)
      barcode: p.barcode,
      fullBottles: line.fullBottles,
      openMl: Math.round(line.openMl),
      stockValue: Math.round(stockValue),
    });
  }
  return result;
}

// ─── Seed Master Bottles ────────────────────────────────────────────────────

// ══════════════════════════════════════════════════════════════════════════════
// POS INTEGRATION ENGINE
//
// Petpooja's Global API is event-driven and push-only: when the cashier hits
// "SAVE AND PRINT", Petpooja POSTs the bill to our webhook. There is no orders
// endpoint and no menu endpoint to pull from, so there is nothing to poll.
//
// Payload shape (per Global API doc):
//   { token, event: "orderdetails", properties: { Restaurant, Customer, Order,
//     Tax[], Discount[], OrderItem[{ ..., addon[] }] } }
// ══════════════════════════════════════════════════════════════════════════════

// The doc's own sample payloads use "token" in three places and "Token" in the
// aggregator example, so both spellings are accepted.
function readPayloadToken(body, req) {
  const fromBody = body?.token ?? body?.Token ?? body?.properties?.token ?? body?.properties?.Token ?? body?.properties?.Restaurant?.token ?? '';
  if (String(fromBody || '').trim()) return fromBody;
  // some set-ups put it in the address (?token=…) or a header instead
  const h = req?.headers || {};
  const bearer = String(h.authorization || '').replace(/^Bearer\s+/i, '');
  return req?.query?.token || h['x-siroo-token'] || h['x-token'] || h.token || (bearer.startsWith('spt_') ? bearer : '') || '';
}
// Petpooja may send the bill as JSON, as a form or as plain text: all become the same object
function webhookBody(req, res, next) {
  let b = req.body;
  try {
    if (typeof b === 'string') b = b.trim() ? JSON.parse(b) : {};
    if (b && typeof b === 'object' && !b.properties) {
      // form posts: the JSON can be the value of one field (data / payload / json / body), or the only key
      for (const k of ['data', 'payload', 'json', 'body', 'order', 'orderdetails']) {
        if (typeof b[k] === 'string' && b[k].trim().startsWith('{')) { const inner = JSON.parse(b[k]); b = { ...inner, token: inner.token || b.token }; break; }
      }
      const keys = Object.keys(b);
      if (keys.length === 1 && keys[0].trim().startsWith('{') && !b[keys[0]]) b = JSON.parse(keys[0]);
    }
  } catch { /* left as it is — the log shows what arrived */ }
  req.body = b && typeof b === 'object' ? b : {};
  next();
}
const webhookParsers = [express.urlencoded({ extended: true, limit: '2mb' }), express.text({ type: () => true, limit: '2mb' }), webhookBody];

function petpoojaOrderDate(order) {
  // "2025-04-04 11:45:35" — India time
  const raw = order?.created_on;
  if (!raw) return new Date();
  const m = String(raw).match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (!m) { const d = new Date(raw); return isNaN(d) ? new Date() : d; }
  // Petpooja sends India time; the server may run in UTC (Render does)
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) - 330 * 60000);
}

// A billed item is keyed by Petpooja's item id; a variation ("250 Ml", "Bottle")
// makes it a different item with its own link and recipe.
const varKey = v => normName(v).replace(/ /g, '');
const menuKey = (name, variation) => `${normName(name)}|${varKey(variation)}`;
const str = v => (typeof v === 'string' || typeof v === 'number') ? String(v).trim() : '';
function lineIdentity(item) {
  const id = str(item?.itemid) || str(item?.itemcode);
  const variation = str(item?.variation_name) || str(item?.variationname) || str(item?.variation) || str(item?.variation_title);
  const vk = varKey(variation) || (str(item?.variation_id) || str(item?.variationid) ? `v${str(item?.variation_id) || str(item?.variationid)}` : '');
  return { posItemId: id && vk ? `${id}~${vk}` : id, variation: variation || undefined, itemCode: str(item?.itemcode) || undefined };
}
// "Toit Wit (250 Ml)" billed under the item's own id: the uploaded menu says
// whether "(250 Ml)" is a variation of "Toit Wit"
const parenVar = name => { const m = String(name || '').match(/^(.*\S)\s*\(([^()]+)\)\s*$/); return m ? { base: m[1], variation: m[2].trim() } : null; };
async function identifyLines(cfg, lines, varKeys) {
  const cand = lines.filter(l => l.kind === 'item' && !l.variation && parenVar(l.posItemName));
  if (!cand.length) return lines;
  const keys = cand.map(l => { const p = parenVar(l.posItemName); return menuKey(p.base, p.variation); });
  const hit = varKeys || new Set((await PosMenuItem.find({ posConfigId: cfg._id, nameKey: { $in: keys }, variation: { $nin: [null, ''] } }).select('nameKey').lean()).map(m => m.nameKey));
  cand.forEach((l, i) => {
    if (!hit.has(keys[i])) return;
    const p = parenVar(l.posItemName);
    Object.assign(l, { variation: p.variation, posItemName: p.base, posItemId: `${l.posItemId}~${varKey(p.variation)}` });
  });
  return lines;
}

// Flatten a bill into billable lines. Addons carry their own id and their
// quantity multiplies the parent item's quantity.
function flattenOrderItems(orderItems = []) {
  const lines = [];
  let idx = 0;
  for (const item of orderItems) {
    const itemQty = Math.max(0, Number(item?.quantity ?? 1) || 0);
    lines.push({
      lineIndex:   idx++,
      kind:        'item',
      ...lineIdentity(item),
      posItemName: item?.name || '',
      posCategory: item?.category_name || '',
      posGroup:    String(item?.GroupName ?? item?.group_name ?? item?.groupname ?? '').trim(),
      quantity:    itemQty,
      unitPrice:   Number(item?.price || 0),
      lineTotal:   Number(item?.total || 0),
      lineDiscount:Number(item?.discount || 0),
    });
    for (const ad of item?.addon || []) {
      // addon quantity arrives as a string in the doc's samples
      const adQty = Math.max(0, Number(ad?.quantity ?? 1) || 0);
      lines.push({
        lineIndex:   idx++,
        kind:        'addon',
        posItemId:   String(ad?.addon_id ?? '').trim(),
        posItemName: ad?.name || '',
        posCategory: ad?.group_name || '',
        posGroup:    String(item?.GroupName ?? item?.groupname ?? '').trim(),
        quantity:    itemQty * adQty,
        unitPrice:   Number(ad?.price || 0),
        lineTotal:   Number(ad?.price || 0) * itemQty * adQty,
        lineDiscount:0,
      });
    }
  }
  return lines.filter(l => l.posItemId);
}

// ── Full-bottle tolerance ────────────────────────────────────────────────────
// Scale readings and glass weights vary a little, so a reading within this many
// ML of the bottle size is an untouched full bottle (746 of 750 → 750).
// Applies to every bottle size.
const FULL_BOTTLE_TOLERANCE_ML = 10;
function snapFullBottle(ml, bottleSizeMl) {
  const size = Number(bottleSizeMl || 0);
  const v    = Math.max(0, Number(ml || 0));
  if (size > 0 && Math.abs(size - v) <= FULL_BOTTLE_TOLERANCE_ML) return size;
  return v;
}

// ── NC (non-chargeable) detection ────────────────────────────────────────────
// A bill is NC when the POS settles it as NC / complimentary. A single line is
// NC when it carries a price but was billed at zero (100% comped).
const NC_PATTERN = /(^|[^a-z])(nc|n\.c\.?|non[\s-]?charge(able)?|complimentary|comp)([^a-z]|$)/i;
function ncReasonForOrder(order = {}) {
  if (order.is_nc === true || order.is_nc === 1 || order.is_nc === '1') return 'NC bill';
  const fields = [order.payment_type, order.order_type, order.sub_order_type,
                  order.nc_reason, order.comment, order.settlement_type];
  for (const f of fields) if (f && NC_PATTERN.test(String(f))) return `NC bill (${String(f).trim()})`;
  return '';
}
function ncReasonForLine(line) {
  if (line.unitPrice > 0 && line.quantity > 0 && Number(line.lineTotal || 0) <= 0) return 'Item billed at zero';
  if (line.posItemName && /\(nc\)|\bnc\b/i.test(line.posItemName)) return 'NC item';
  return '';
}
// ML a POS line stands for
function saleMl(s) {
  if (s.servedMl !== undefined && s.servedMl !== null) return Number(s.servedMl) || 0;
  return Math.round(Number(s.quantity || 0) * Number(s.mlPerServe || 0));
}

// Copy a settlement's figures onto the count it belongs to
async function stampLogFromSettlement(st) {
  if (!st?.inventoryLogId) return;
  await InventoryLog.findByIdAndUpdate(st.inventoryLogId, {
    settlementId: st._id, posComparedAt: st.periodTo, posWindowFrom: st.periodFrom,
    posBills: st.posLines || 0, posSoldQty: st.posQty || 0,
    posSoldMl: st.posConsumedMl || 0, posSalesValue: st.posSalesValue || 0,
    ncQty: st.ncQty || 0, ncMl: st.ncMl || 0, varianceMl: st.varianceMl,
  }).catch(() => {});
}

// ── POS mirror helpers ───────────────────────────────────────────────────────
// The mirror only exists at bars, because that is where the POS sells from.
async function isBar(outletId, locationId) {
  const outlet = await cachedOutlet(outletId);
  const bar = outlet?.bars?.find(b => String(b._id) === String(locationId));
  return bar && bar.type !== 'stockroom' ? bar : null;
}

async function getMirror(userId, outletId, locationId, productId) {
  return PosStock.findOneAndUpdate(
    { userId, outletId, locationId, productId },
    { $setOnInsert: { userId, outletId, locationId, productId, anchoredAt: new Date() } },
    { upsert: true, new: true, setDefaultsOnInsert: true }
  );
}

// Receipts have to land in both ledgers or the mirror drifts negative and the
// variance becomes meaningless. Consumption is the only thing that differs.
async function mirrorReceipt(userId, outletId, locationId, productId, bottles) {
  if (!bottles) return;
  if (!(await isBar(outletId, locationId))) return;      // stock room is not POS-facing
  const m = await getMirror(userId, outletId, locationId, productId);
  m.fullBottles += Number(bottles) || 0;
  await m.save();
}

// A POS sale drains the mirror. Negative is permitted and meaningful: it means
// stock arrived without being recorded, or an item is mapped to the wrong bar.
async function mirrorSale(userId, outletId, locationId, productId, ml, value, { isNc = false, qty = 0, size: known } = {}) {
  const m = await getMirror(userId, outletId, locationId, productId);
  const size = Math.max(1, Number(known || (await UserProduct.findById(productId).select('bottleSizeMl').lean().catch(() => null))?.bottleSizeMl || 750));

  // NC drinks leave the bottle too, so both kinds drain the mirror level
  const totalMl = m.fullBottles * size + m.openMl - Number(ml || 0);
  m.fullBottles = Math.floor(totalMl / size);
  m.openMl      = Math.round(totalMl - m.fullBottles * size);

  if (isNc) {
    m.ncMl  = (m.ncMl  || 0) + Number(ml || 0);
    m.ncQty = (m.ncQty || 0) + Number(qty || 0);
  } else {
    m.posConsumedMl += Number(ml || 0);
    m.posSalesValue += Number(value || 0);
    m.posQty         = (m.posQty || 0) + Number(qty || 0);
  }
  m.posLines      += Number(ml || 0) < 0 ? -1 : 1;   // a reversal takes its line back off
  if (Number(ml || 0) > 0) m.lastSaleAt = new Date();
  await m.save();
  return m;
}

// Re-anchor the mirror to a physical count and bank the variance for that period.
// Without this the mirror carries cumulative drift forever and no report is useful.
async function settleMirror({ userId, outletId, locationId, productId, actualFullBottles, actualOpenMl, physicalConsumedMl, reason = 'count', inventoryLogId, product }) {
  const bar = await isBar(outletId, locationId);
  if (!bar) return null;

  let m = await PosStock.findOne({ userId, outletId, locationId, productId });
  if (!m) {
    // nothing billed for this bottle yet — at a bar with a POS or sales upload the
    // count is still compared (the whole consumption is unbilled), as shown live
    if (!(await barSalesConfigs(userId, outletId, locationId)).length) return null;
    const prev = await InventoryLog.findOne({ userId, outletId, locationId, productId, type: 'closing', ...(inventoryLogId ? { _id: { $ne: inventoryLogId } } : {}) })
      .sort({ at: -1 }).select('at').lean();
    m = await PosStock.findOneAndUpdate({ userId, outletId, locationId, productId },
      { $setOnInsert: { userId, outletId, locationId, productId, fullBottles: Number(actualFullBottles || 0), openMl: Math.round(Number(actualOpenMl || 0)) + Math.round(Number(physicalConsumedMl || 0)), anchoredAt: prev?.at || new Date() } },
      { upsert: true, new: true, setDefaultsOnInsert: true });
  }

  const p    = (product && String(product._id) === String(productId)) ? product : await UserProduct.findById(productId).catch(() => null);
  const size = Math.max(1, Number(p?.bottleSizeMl || 750));
  const outlet = await cachedOutlet(outletId);

  const mirrorBeforeMl = m.fullBottles * size + m.openMl;
  const actualAfterMl  = Number(actualFullBottles || 0) * size + Number(actualOpenMl || 0);
  const posMl          = Number(m.posConsumedMl || 0);
  const ncMl           = Number(m.ncMl || 0);
  const physMl         = Number(physicalConsumedMl ?? 0);
  // NC was poured on purpose, so it is taken out of the variance
  const varianceMl     = Math.round(physMl - posMl - ncMl);
  const perMl          = priceAt(p, locationId, outletId) / size;

  const settlement = await PosSettlement.create({
    userId, outletId, outletName: outlet?.name || '',
    locationId, locationName: bar.name,
    productId, productName: p?.name || '', bottleSizeMl: size,
    periodFrom: m.anchoredAt, periodTo: new Date(),
    posConsumedMl: posMl,
    posQty: m.posQty || 0,
    ncMl: Math.round(ncMl),
    ncQty: m.ncQty || 0,
    physicalConsumedMl: physMl,
    varianceMl,
    inventoryLogId: inventoryLogId || undefined,
    varianceValue: Math.round(varianceMl * perMl),
    posSalesValue: Math.round(m.posSalesValue || 0),
    posLines: m.posLines || 0,
    mirrorBeforeMl, actualAfterMl, reason,
  });

  // Reset the mirror to what was actually counted, and start a fresh period
  m.fullBottles    = Number(actualFullBottles || 0);
  m.openMl         = Math.round(Number(actualOpenMl || 0));
  m.posConsumedMl  = 0;
  m.posSalesValue  = 0;
  m.posLines       = 0;
  m.posQty         = 0;
  m.ncMl           = 0;
  m.ncQty          = 0;
  m.anchoredAt     = new Date();
  await m.save();

  await stampLogFromSettlement(settlement);
  return settlement;
}

// A bill cancelled after its period was already settled at a count. The mirror
// has since been re-anchored to the physical count, so it is left alone; the
// banked settlement (and its count) is corrected instead.
async function unwindSettledSale(sale, productId, locationId, outletId) {
  const st = await PosSettlement.findOne({
    userId: sale.userId, outletId, locationId: String(locationId), productId,
    periodFrom: { $lte: sale.mirroredAt || sale.createdAt }, periodTo: { $gte: sale.mirroredAt || sale.createdAt },
  }).sort({ periodTo: -1 });
  if (!st) return;
  const ml = saleMl(sale);
  if (sale.isNc) {
    st.ncMl  = Math.max(0, (st.ncMl  || 0) - ml);
    st.ncQty = Math.max(0, (st.ncQty || 0) - (sale.quantity || 0));
  } else {
    st.posConsumedMl = Math.max(0, (st.posConsumedMl || 0) - ml);
    st.posSalesValue = Math.round((st.posSalesValue || 0) - (sale.lineTotal || 0));
    st.posQty        = Math.max(0, (st.posQty || 0) - (sale.quantity || 0));
  }
  st.posLines   = Math.max(0, (st.posLines || 0) - 1);
  st.varianceMl = Math.round((st.physicalConsumedMl || 0) - (st.posConsumedMl || 0) - (st.ncMl || 0));
  const p = await UserProduct.findById(productId).catch(() => null);
  const size = Math.max(1, Number(p?.bottleSizeMl || st.bottleSizeMl || 750));
  st.varianceValue = Math.round(st.varianceMl * (priceAt(p, locationId, outletId) / size));
  await st.save();
  await stampLogFromSettlement(st);
}

// ── Stock movement helpers ───────────────────────────────────────────────────
// ml > 0 deducts, ml < 0 puts stock back. Total millilitres are recomputed and
// split back into full bottles + open ml, which makes every move reversible.
async function moveBottleStock(userId, outletId, locationId, productId, ml) {
  const line = await Stock.findOne({ userId, outletId, locationId, productId });
  if (!line) return { ok: false, moved: 0, shortfall: Math.max(0, ml), reason: 'No stock for this product at the mapped bar' };

  const p    = await UserProduct.findById(productId).catch(() => null);
  const size = Math.max(1, Number(p?.bottleSizeMl || 750));

  const available = line.fullBottles * size + line.openMl;
  const wanted    = Number(ml);
  const moved     = wanted > 0 ? Math.min(wanted, available) : wanted;
  const shortfall = wanted > 0 ? Math.max(0, wanted - available) : 0;

  const remaining = Math.max(0, available - moved);
  line.fullBottles = Math.floor(remaining / size);
  line.openMl      = Math.round(remaining % size);
  await line.save();

  return { ok: true, moved, shortfall };
}

// ══════════════════════════════════════════════════════════════════════════════
// POURING A BILLED LINE (Update 24)
//   A line pours "parts": [{ bottleId | pbRecipeId | kegBeerId, ml }].
//   Bottle parts move the bar's POS stock (and real stock for bottles nobody
//   weighs); pre-batch and keg parts are compared when the batch / keg is counted.
//   What a line pours, in this order:
//     1. Petpooja's recipe for the item (Petpooja always wins)
//     2. the item's own link (bottle + ML, keg, pre-batch)
//     3. the SIROO cocktail / mocktail recipe it is sold as
//   else the item waits in To Do.
// ══════════════════════════════════════════════════════════════════════════════
const partsSig = parts => parts.map(p => `${p.bottleId || p.pbRecipeId || p.kegBeerId || ''}:${Math.round(p.ml)}`).sort().join('|');

// Everything needed to pour a set of lines, read in one go
async function pourCtx(cfg, lines, rawKeys = []) {
  const ids = [...new Set(lines.map(l => l.posItemId).filter(Boolean))];
  const [maps, recipes, drinks] = await Promise.all([
    MenuMapping.find({ posConfigId: cfg._id, posItemId: { $in: ids }, active: { $ne: false } }).lean(),
    PosRecipe.find({ posConfigId: cfg._id, posItemId: { $in: ids } }).lean(),
    DrinkRecipe.find({ userId: cfg.userId, outletId: cfg.siRooOutletId, active: { $ne: false },
      posItems: { $elemMatch: { posConfigId: cfg._id, posItemId: { $in: ids } } } }).lean(),
  ]);
  const ctx = { map: new Map(maps.map(m => [`${m.kind}:${m.posItemId}`, m])), recipe: new Map(recipes.map(r => [r.posItemId, r])),
                drink: new Map(), raw: new Map(), prod: new Map() };
  for (const d of drinks) for (const it of d.posItems) if (String(it.posConfigId) === String(cfg._id)) ctx.drink.set(it.posItemId, d);
  await ctxNeeds(cfg, ctx, [...recipes.flatMap(r => r.ingredients.map(i => i.key)), ...rawKeys],
    [...maps.map(m => m.bottleId), ...drinks.flatMap(d => d.ingredients.map(i => i.productId))]);
  return ctx;
}
// add raw materials (by key) and products (by id) to a context
async function ctxNeeds(cfg, ctx, keys, prodIds = []) {
  const k = [...new Set(keys)].filter(x => x && !ctx.raw.has(x));
  if (k.length) for (const r of await PosRawMaterial.find({ userId: cfg.userId, key: { $in: k } }).lean()) { ctx.raw.set(r.key, r); if (r.bottleId) prodIds.push(r.bottleId); }
  const p = [...new Set(prodIds.filter(Boolean).map(String))].filter(x => !ctx.prod.has(x));
  if (p.length) for (const x of await UserProduct.find({ _id: { $in: p } }).lean()) ctx.prod.set(String(x._id), x);
}

// Petpooja ingredients (for one unit) × quantity → parts, through the raw material links
async function partsOfIngredients(ings, q, ctx) {
  const parts = [], unlinked = [];
  for (const ing of ings || []) {
    const rm = ctx.raw.get(ing.key);
    if (rm?.ignored) continue;
    const prod = rm?.bottleId ? ctx.prod.get(String(rm.bottleId)) : null;
    if (!prod && !rm?.kegBeerId && !rm?.pbRecipeId) { unlinked.push(ing.name); continue; }
    const ml = await rawMl(Number(ing.qtyPerUnit || 0) * q, ing.unit, rm, prod);
    if (ml == null) { unlinked.push(`${ing.name} (unit "${ing.unit}")`); continue; }
    if (ml > 0) parts.push({ ...(prod ? { bottleId: prod._id } : rm.kegBeerId ? { kegBeerId: rm.kegBeerId } : { pbRecipeId: rm.pbRecipeId }), rawName: ing.name, ml: Math.round(ml) });
  }
  return { parts, unlinked };
}

async function planFor(cfg, line, ctx) {
  const q = Number(line.quantity || 0), isItem = line.kind === 'item';
  const drink = isItem ? ctx.drink.get(line.posItemId) : null;
  const recipe = isItem ? ctx.recipe.get(line.posItemId) : null;
  let wait = null;
  if (recipe) {
    const { parts, unlinked } = await partsOfIngredients(recipe.ingredients, q, ctx);
    if (parts.length || !unlinked.length) return { parts, drink, version: recipe.version,
      note: unlinked.length ? `Not counted (not linked): ${unlinked.join(', ')}` : parts.length ? `From POS recipe v${recipe.version}` : 'POS recipe has nothing SIROO tracks' };
    wait = `Recipe known — link these POS raw materials: ${unlinked.join(', ')}`;
  }
  const m = ctx.map.get(`${line.kind}:${line.posItemId}`);
  if (m && Number(m.mlPerServe) > 0 && (m.targetType !== 'bottle' || ctx.prod.has(String(m.bottleId)))) {
    const ml = Math.round(q * Number(m.mlPerServe));
    return { mapping: m, parts: [m.targetType === 'bottle' ? { bottleId: m.bottleId, ml } : m.targetType === 'keg' ? { kegBeerId: m.kegBeerId, ml } : { pbRecipeId: m.pbRecipeId, ml }] };
  }
  if (drink) {
    const parts = [];
    for (const ing of drink.ingredients || []) {
      if (!(ing.ml > 0)) continue;
      const ml = Math.round(ing.ml * q);
      if (ing.type === 'bottle' && ctx.prod.has(String(ing.productId))) parts.push({ bottleId: ing.productId, rawName: ing.name, ml });
      else if (ing.type === 'prebatch' && ing.pbRecipeId) parts.push({ pbRecipeId: ing.pbRecipeId, rawName: ing.name, ml });
      else if (ing.type === 'keg' && ing.kegBeerId) parts.push({ kegBeerId: ing.kegBeerId, rawName: ing.name, ml });
    }
    return { parts, drink, note: parts.length ? `From SIROO recipe "${drink.name}"` : `SIROO recipe "${drink.name}" — nothing to count (${drink.kind})` };
  }
  return wait ? { wait } : null;
}

// Book ML against a bottle at a bar. A line poured late (after a count that
// covers the bill's time) goes into that count's comparison, else onto the open period.
async function bookMl(cfg, { locId, prod, ml, value, isNc, qty, soldAt, late }) {
  const size = Math.max(1, Number(prod.bottleSizeMl || 750));
  let at;
  const st = late && soldAt ? await PosSettlement.findOne({ userId: cfg.userId, outletId: cfg.siRooOutletId, locationId: locId, productId: prod._id,
    reason: 'count', periodFrom: { $lte: soldAt }, periodTo: { $gte: soldAt } }).sort({ periodTo: -1 }) : null;
  if (st) {
    if (isNc) { st.ncMl = Math.round((st.ncMl || 0) + ml); st.ncQty = (st.ncQty || 0) + (qty || 0); }
    else {
      st.posConsumedMl = (st.posConsumedMl || 0) + ml;
      st.posSalesValue = Math.round((st.posSalesValue || 0) + (value || 0));
      st.posQty        = (st.posQty || 0) + (qty || 0);
    }
    st.posLines   = (st.posLines || 0) + 1;
    st.varianceMl = Math.round((st.physicalConsumedMl || 0) - (st.posConsumedMl || 0) - (st.ncMl || 0));
    st.varianceValue = Math.round(st.varianceMl * (priceAt(prod, locId, cfg.siRooOutletId) / size));
    await st.save();
    await stampLogFromSettlement(st);
    at = soldAt;                              // before that count → taking it back unwinds that settlement
  } else {
    await mirrorSale(cfg.userId, cfg.siRooOutletId, locId, prod._id, ml, value, { isNc, qty, size });
    at = new Date();                          // after the mirror exists, so a first pour is never taken for "before a count"
  }
  // bottles nobody weighs (tracking mode "POS") come off real stock as well
  let deducted = 0, shortfall = 0;
  if (prod.trackingMode === 'pos' && cfg.autoDeduct) {
    const r = await moveBottleStock(cfg.userId, cfg.siRooOutletId, locId, prod._id, ml);
    deducted = Math.max(0, r.moved || 0); shortfall = r.shortfall || 0;
  }
  return { at, deducted, shortfall };
}

// ── Pre-batch first ──────────────────────────────────────────────────────────
// A cocktail linked to a pre-batch pours from the batch while the bar has some,
// and from the spirits when the batch is empty — split by whole drinks.
async function batchLeftMl(cfg, recipeId, locId) {
  const batches = await PbBatch.find({ userId: cfg.userId, recipeId, status: { $nin: ['expired', 'wasted'] },
    $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] }).select('_id').lean();
  if (!batches.length) return 0;
  const bottles = await PbBottle.find({ batchId: { $in: batches.map(b => b._id) }, locationId: locId, status: 'assigned', remainingMl: { $gt: 0 } })
    .select('remainingMl assignedAt createdAt').lean();
  if (!bottles.length) return 0;
  const last = await PbCountLog.findOne({ userId: cfg.userId, recipeId, locationId: locId }).sort({ at: -1 }).select('at').lean();
  const since = last?.at || new Date(Math.min(...bottles.map(b => +(b.assignedAt || b.createdAt))));
  // what the bills have poured from it since it was last counted
  const [used] = await PosSale.aggregate([
    { $match: { userId: cfg.userId, locationId: locId, reversed: { $ne: true }, 'recipeParts.pbRecipeId': recipeId, pbCounted: { $ne: recipeId }, createdAt: { $gt: since } } },
    { $unwind: '$recipeParts' }, { $match: { 'recipeParts.pbRecipeId': recipeId } }, { $group: { _id: null, ml: { $sum: '$recipeParts.ml' } } }]);
  return bottles.reduce((a, b) => a + (b.remainingMl || 0), 0) - (used?.ml || 0);
}
// ML of batch one drink uses: the spirits the batch replaces ÷ their share of the batch
function batchMlPerDrink(pb, spirits, q) {
  const ids = new Set(spirits.map(p => String(p.bottleId)));
  const inBatch = (pb.ingredients || []).filter(i => i.productId && ids.has(String(i.productId))).reduce((a, i) => a + Number(i.quantityMl || 0), 0);
  const perDrink = spirits.reduce((a, p) => a + p.ml, 0) / q;
  return inBatch > 0 && pb.yieldMl > 0 ? Math.round(perDrink / (inBatch / pb.yieldMl)) : 0;
}
async function withBatch(cfg, drink, parts, q, locId) {
  const pb = q > 0 ? await PbRecipe.findById(drink.batch.pbRecipeId).lean().catch(() => null) : null;
  if (!pb) return parts;
  const inBatch = new Set((pb.ingredients || []).filter(i => i.productId).map(i => String(i.productId)));
  const spirits = parts.filter(p => p.bottleId && inBatch.has(String(p.bottleId)));
  const perDrink = !spirits.length ? 0 : drink.batch.ml > 0 ? Number(drink.batch.ml) : batchMlPerDrink(pb, spirits, q);
  if (!(perDrink > 0)) return parts;
  const n = Math.min(q, Math.floor(await batchLeftMl(cfg, pb._id, locId) / perDrink));     // drinks the batch still covers
  if (n <= 0) return parts;
  return [{ pbRecipeId: pb._id, rawName: pb.name, ml: Math.round(perDrink * n) },
    ...parts.map(p => spirits.includes(p) ? { ...p, ml: Math.round(p.ml * (q - n) / q) } : p).filter(p => p.ml > 0)];
}

// Pour one stored line. Safe to call again on a line that is still unlinked.
async function pourSale(cfg, sale, plan, ctx, { late = false } = {}) {
  if (sale.mapped || sale.reversed) return { applied: false, deductedMl: 0 };
  const m = plan.mapping;
  const loc = locationForBill(cfg, sale.area) || (m ? { id: m.locationId, name: m.locationName } : sale.locationId ? { id: sale.locationId, name: sale.locationName } : null);
  if (!loc?.id) {
    await PosSale.updateOne({ _id: sale._id }, { note: `Linked — the POS area "${sale.area || 'none'}" is not linked to a bar yet` });
    return { applied: false, deductedMl: 0 };
  }
  const q = Number(sale.quantity || 0), locId = String(loc.id);
  const srcSig = partsSig(plan.parts);
  let parts = plan.parts.map(p => ({ ...p }));
  if (!m && plan.drink?.batch?.pbRecipeId) parts = await withBatch(cfg, plan.drink, parts, q, locId).catch(() => parts);
  const totalMl = parts.reduce((a, p) => a + p.ml, 0);
  let deducted = 0, shortfall = 0;
  for (const p of parts) {
    p.locationId = locId;
    const prod = p.bottleId && ctx.prod.get(String(p.bottleId));
    if (!prod || !(p.ml > 0)) continue;
    const r = await bookMl(cfg, { locId, prod, ml: p.ml, value: (sale.lineTotal || 0) * p.ml / totalMl, isNc: sale.isNc, qty: q, soldAt: sale.soldAt, late }).catch(() => null);
    if (!r) continue;
    p.pouredAt = r.at; deducted += r.deducted; shortfall += r.shortfall;
    if (r.deducted) p.deductedMl = r.deducted;
  }
  const bottles = parts.filter(p => p.bottleId);
  const name = loc.name || (await cachedOutlet(cfg.siRooOutletId))?.bars?.find(b => String(b._id) === locId)?.name || sale.locationName || '';
  const set = {
    mapped: true, reversed: false, locationId: locId, locationName: name, srcSig,
    targetType: m ? m.targetType : 'recipe', bottleId: bottles.length === 1 && parts.length === 1 ? bottles[0].bottleId : null,
    recipeParts: m ? [] : parts, drinkRecipeId: plan.drink?._id || null,
    mlPerServe: m ? m.mlPerServe : q ? Math.round(totalMl / q) : totalMl, servedMl: totalMl,
    totalMlDeducted: deducted, deducted: deducted > 0, shortfallMl: shortfall,
    note: plan.note || (!cfg.autoDeduct ? 'Auto-deduct off — recorded for comparison only'
      : shortfall > 0 ? `Only ${deducted} of ${totalMl} ML available at ${name || 'the bar'}`
      : deducted > 0 ? '' : 'Physically counted item — POS recorded, real stock untouched'),
  };
  if (plan.version) set.recipeVersion = plan.version;
  const at = bottles.find(p => p.pouredAt)?.pouredAt || (m ? null : new Date());
  if (at) set.mirroredAt = at;
  await PosSale.updateOne({ _id: sale._id }, { $set: set });
  // a draught line: is the connected keg now empty?
  for (const p of m?.targetType === 'keg' ? [{ kegBeerId: m.kegBeerId }] : parts.filter(x => x.kegBeerId))
    scheduleKegCheck(cfg.userId, cfg.siRooOutletId, locId, p.kegBeerId);
  return { applied: true, deductedMl: deducted };
}

// Take back what a line poured (a cancelled bill, or a line corrected to what Petpooja deducted)
async function unpourSale(cfg, s) {
  const parts = s.targetType === 'recipe' ? (s.recipeParts || [])
    : s.mapped && s.targetType === 'bottle' && s.bottleId && saleMl(s) > 0
      ? [{ bottleId: s.bottleId, locationId: s.locationId, ml: saleMl(s), deductedMl: s.totalMlDeducted }] : [];
  let returned = 0;
  for (const part of parts) {
    if (!(part.ml > 0) || !part.bottleId || !part.locationId) continue;
    const share = s.servedMl > 0 ? (s.lineTotal || 0) * part.ml / s.servedMl : 0;
    const pouredAt = part.pouredAt || s.mirroredAt || s.createdAt;
    const m = await PosStock.findOne({ userId: cfg.userId, outletId: cfg.siRooOutletId, locationId: String(part.locationId), productId: part.bottleId }).select('anchoredAt').lean();
    // banked at a count only if it was poured before that count — then that count is corrected
    if (m && pouredAt && pouredAt < m.anchoredAt)
      await unwindSettledSale({ ...(s.toObject ? s.toObject() : s), mirroredAt: pouredAt, servedMl: part.ml, lineTotal: share }, part.bottleId, part.locationId, cfg.siRooOutletId).catch(() => {});
    else await mirrorSale(cfg.userId, cfg.siRooOutletId, part.locationId, part.bottleId, -part.ml, -share, { isNc: s.isNc, qty: -(s.quantity || 0) }).catch(() => {});
    if (part.deductedMl > 0) {
      const r = await moveBottleStock(cfg.userId, cfg.siRooOutletId, part.locationId, part.bottleId, -part.deductedMl).catch(() => ({}));
      if (r?.ok) returned += part.deductedMl;
    }
  }
  return returned;
}

// ── Cancellation: put back everything this order took ────────────────────────
async function reversePosOrder(cfg, orderId, reason) {
  const sales = await PosSale.find({ posConfigId: cfg._id, posOrderId: orderId, reversed: { $ne: true } });
  let returned = 0;
  for (const s of sales) {
    returned += await unpourSale(cfg, s);
    s.reversed = true; s.orderStatus = 'Cancelled'; s.note = 'Reversed — order cancelled on POS';
    if (reason) s.cancelReason = String(reason).slice(0, 300);
    await s.save();
  }
  return { reversedLines: sales.length, returnedMl: returned };
}

// ── The connection's menu ────────────────────────────────────────────────────
// Every item that was uploaded or billed. An uploaded item is known by name
// ("n:<name>") until its first bill gives it Petpooja's id; its links follow.
async function rekeyMenuItem(cfg, row, id) {
  const old = row.posItemId, mine = { posConfigId: cfg._id, kind: 'item' };
  if (await MenuMapping.exists({ ...mine, posItemId: id })) await MenuMapping.deleteOne({ ...mine, posItemId: old });
  else await MenuMapping.updateOne({ ...mine, posItemId: old }, { $set: { posItemId: id } });
  await DrinkRecipe.updateMany({ posItems: { $elemMatch: { posConfigId: cfg._id, posItemId: old } } }, { $set: { 'posItems.$.posItemId': id } });
  // already on the menu from a bill: that row stays and takes what the upload knew
  const twin = await PosMenuItem.findOne({ ...mine, posItemId: id, _id: { $ne: row._id } }).select('_id').lean();
  if (twin) {
    await PosMenuItem.updateOne({ _id: twin._id }, { $set: compact({ category: row.category, area: row.area, shortCode: row.shortCode, price: row.price, uploaded: true, ignored: row.ignored }) });
    await PosMenuItem.deleteOne({ _id: row._id });
  } else await PosMenuItem.updateOne({ _id: row._id }, { $set: { posItemId: id } });
  row.posItemId = id;
}
async function menuForLines(cfg, lines, soldAt) {
  const k = l => `${l.kind}:${l.posItemId}`;
  const known = new Map((await PosMenuItem.find({ posConfigId: cfg._id, posItemId: { $in: lines.map(l => l.posItemId) } }).lean()).map(m => [k(m), m]));
  const missing = lines.filter(l => l.posItemId && !known.has(k(l)));
  if (missing.length) {
    const waiting = await PosMenuItem.find({ posConfigId: cfg._id, kind: 'item', posItemId: /^n:/, nameKey: { $in: missing.map(l => menuKey(l.posItemName, l.variation)) } });
    for (const l of missing) {
      if (known.has(k(l))) continue;
      const nameKey = menuKey(l.posItemName, l.variation);
      let row = l.kind === 'item' ? waiting.find(w => w.nameKey === nameKey && w.posItemId.startsWith('n:')) : null;
      if (row) await rekeyMenuItem(cfg, row, l.posItemId).catch(e => console.error('[POS] menu id', e.message));
      else row = await PosMenuItem.findOneAndUpdate({ posConfigId: cfg._id, kind: l.kind, posItemId: l.posItemId }, { $setOnInsert: compact({
        userId: cfg.userId, nameKey, name: l.posItemName, variation: l.variation, shortCode: l.itemCode, category: l.posCategory, group: l.posGroup, price: l.unitPrice }) },
        { upsert: true, new: true }).catch(() => null);
      if (row) known.set(k(l), row.toObject ? row.toObject() : row);
    }
  }
  if (soldAt && known.size) PosMenuItem.updateMany({ _id: { $in: [...known.values()].map(m => m._id) } }, { $set: { lastSoldAt: soldAt }, $inc: { timesSold: 1 } }).catch(() => {});
  return known;
}

// ── Main webhook processor ───────────────────────────────────────────────────
// The same bill can arrive twice at once (Petpooja retries when a reply is
// slow). Copies of one bill are handled one after another, so the second sees
// the first and is skipped instead of being counted again.
const orderLocks = new Map();
function processPetpoojaOrder(cfg, body, opts) {
  const o = body?.properties?.Order || {};
  const key = `${cfg._id}|${String(o.orderID ?? o.customer_invoice_id ?? '')}`;
  const prev = orderLocks.get(key) || Promise.resolve();
  const run = prev.catch(() => {}).then(() => processPetpoojaOrderNow(cfg, body, opts));
  const tail = run.catch(() => {}).finally(() => { if (orderLocks.get(key) === tail) orderLocks.delete(key); });
  orderLocks.set(key, tail);
  return run;
}
async function processPetpoojaOrderNow(cfg, body, opts = {}) {
  const props  = body?.properties || {};
  const order  = props.Order || {};
  const orderId= String(order.orderID ?? order.customer_invoice_id ?? '').trim();
  if (!orderId) return { ok: false, message: 'Payload has no orderID' };

  const status = String(order.status || 'Success');
  const soldAt = petpoojaOrderDate(order);

  if (/cancel/i.test(status)) {
    const rev = await reversePosOrder(cfg, orderId, order.reason);
    await PosConfig.findByIdAndUpdate(cfg._id, { lastEventAt: new Date(), lastOrderId: orderId });
    return { ok: true, cancelled: true, message: `Order ${orderId} cancelled — ${rev.reversedLines} line(s) reversed, ${rev.returnedMl} ML returned`, ...rev };
  }

  const lines = await identifyLines(cfg, flattenOrderItems(props.OrderItem));
  await dropPulledUnits(cfg, orderId);
  // Petpooja marks a complimentary (NC) bill with status "Complimentary"
  const orderNc = /complimentary/i.test(status)
    ? `NC${order.reason ? ` — ${String(order.reason).trim()}` : ''}`
    : ncReasonForOrder(order);
  // Area the bill was served in (e.g. "Garden", "AC") → the bar it belongs to
  const area = String(order.sub_order_type || '').trim();
  if (area && !(cfg.areasSeen || []).includes(area))
    await PosConfig.updateOne({ _id: cfg._id }, { $addToSet: { areasSeen: area } }).catch(() => {});
  const billLoc = locationForBill(cfg, area);
  const orderDiscounts = (Array.isArray(props.Discount) ? props.Discount : []).map(d => ({
    title: String(d?.title || ''), type: String(d?.type || ''), rate: Number(d?.rate || 0), amount: Number(d?.amount || 0) }));
  // Setup, or billed before the go-live date: the bill is kept, nothing is poured
  const hold = Boolean(cfg.setup || (cfg.liveFrom && soldAt < cfg.liveFrom));
  // a bill that reaches SIROO long after it was made is booked by its own time
  const late = opts.late ?? (Date.now() - soldAt.getTime() > 12 * 3600000);
  // the menu first: an uploaded item takes its Petpooja id here, and its links follow it
  const menu = await menuForLines(cfg, lines, soldAt);
  const [stored, ctx] = await Promise.all([
    PosSale.find({ posConfigId: cfg._id, posOrderId: orderId }).select('kind posItemId lineIndex mapped deducted mirroredAt reversed').lean(),
    pourCtx(cfg, lines),
  ]);
  let mappedCount = 0, mlDeducted = 0, fresh = 0;

  for (const line of lines) {
    const key = { posConfigId: cfg._id, posOrderId: orderId, kind: line.kind, posItemId: line.posItemId, lineIndex: line.lineIndex };
    // Re-printing a bill pushes the same order again — never pour twice
    const was = stored.find(x => x.kind === line.kind && x.posItemId === line.posItemId && x.lineIndex === line.lineIndex);
    if (was && !was.reversed && (was.deducted || was.mapped || was.mirroredAt)) continue;
    if (!was) fresh++;
    const sale = await PosSale.findOneAndUpdate(key, {
      userId: cfg.userId, posConfigId: cfg._id, siRooOutletId: cfg.siRooOutletId,
      posOrderId: orderId, invoiceId: String(order.customer_invoice_id || ''),
      ...line,
      orderStatus: 'Success',
      orderType:   order.order_type   || '',
      paymentType: order.payment_type || '',
      orderFrom:   order.order_from   || '',
      subOrderType:order.sub_order_type || '',
      tableNo:     String(order.table_no || ''),
      biller:      order.biller || '',
      area, orderDiscounts,
      ...(billLoc ? { locationId: String(billLoc.id), locationName: billLoc.name || '' } : {}),
      isNc:        Boolean(orderNc || ncReasonForLine(line)),
      ncReason:    orderNc || ncReasonForLine(line) || undefined,
      soldAt, mapped: false, totalMlDeducted: 0, deducted: false, reversed: false,
      preLive: hold, note: hold ? (cfg.setup ? 'Connection in setup — not counted until Go live' : 'Before the go-live date — not counted') : '',
    }, { upsert: true, new: true }).catch(() => null);
    if (!sale) continue;

    const plan = await planFor(cfg, line, ctx);
    if (plan?.parts && !hold) {
      const r = await pourSale(cfg, sale, plan, ctx, { late });
      if (r.applied) { mappedCount++; mlDeducted += r.deductedMl; }
      continue;
    }
    if (plan?.parts) continue;
    if (plan?.wait) { if (!hold) await PosSale.updateOne({ _id: sale._id }, { note: plan.wait }); continue; }
    if (menu.get(`${line.kind}:${line.posItemId}`)?.ignored) continue;      // marked "Not tracked"
    // nothing linked: the item waits in To Do (and is poured as soon as it is linked)
    await PosUnmapped.findOneAndUpdate(
      { posConfigId: cfg._id, kind: line.kind, posItemId: line.posItemId },
      {
        $set: { userId: cfg.userId, posItemName: line.variation ? `${line.posItemName} · ${line.variation}` : line.posItemName,
                posCategory: line.posCategory, posGroup: line.posGroup || undefined, lastPrice: line.unitPrice, lastSeenAt: soldAt },
        $inc: { timesSeen: 1, qtySeen: line.quantity },
        $setOnInsert: { firstSeenAt: soldAt },
      },
      { upsert: true }
    ).catch(() => {});
    scheduleAutoMap(cfg.userId);      // a new item may match a bottle by name (runs later, never slows the bill)
  }

  await PosConfig.updateOne({ _id: cfg._id }, { $set: { lastEventAt: new Date(), lastOrderId: orderId }, ...(fresh ? { $inc: { ordersReceived: 1 } } : {}) });

  if (mlDeducted > 0) {
    await addHistory(cfg.userId, 'POS_SALE', {
      outletId: cfg.siRooOutletId,
      productName: `POS order ${orderId}`,
      consumedMl: mlDeducted, totalSell: Number(order.total || 0),
      notes: `${cfg.label || cfg.posName} · ${order.order_from || 'POS'}`,
    });
  }

  return {
    ok: true,
    message: hold ? `Order ${orderId}: ${lines.length} line(s) kept — ${cfg.setup ? 'connection in setup' : 'before the go-live date'}`
      : `Order ${orderId}: ${lines.length} line(s), ${mappedCount} mapped, ${mlDeducted} ML deducted`,
    linesTotal: lines.length, linesMapped: mappedCount, mlDeducted,
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PETPOOJA SYNC (Update 13)
//   Bills are PUSHED to the webhook. Purchases, transfers and consumption
//   (recipes) can only be PULLED, so SIROO asks Petpooja every few minutes
//   (POS_SYNC_MINUTES, default 5) and on "Sync now".
//   Keys: PETPOOJA_APP_KEY / PETPOOJA_APP_SECRET / PETPOOJA_ACCESS_TOKEN
//   (the same for every customer); per outlet: the connection's menuSharingCode.
// ══════════════════════════════════════════════════════════════════════════════

const PETPOOJA_BASE = (process.env.PETPOOJA_API_BASE || 'https://api.petpooja.com/V1/thirdparty').replace(/\/+$/, '');
const petpoojaKeys = () => ({
  app_key:      process.env.PETPOOJA_APP_KEY || '',
  app_secret:   process.env.PETPOOJA_APP_SECRET || '',
  access_token: process.env.PETPOOJA_ACCESS_TOKEN || '',
});
const petpoojaReady = () => { const k = petpoojaKeys(); return Boolean(k.app_key && k.app_secret && k.access_token); };

async function petpoojaCall(path, payload) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 25000);
  try {
    const r = await fetch(`${PETPOOJA_BASE}/${path}/`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...petpoojaKeys(), ...payload }), signal: ctl.signal,
    });
    const data = await r.json().catch(() => null);
    if (!r.ok || !data) throw new Error(`POS ${path}: HTTP ${r.status}`);
    if (String(data.success) !== '1' && String(data.code) !== '200') throw new Error(`POS ${path}: ${data.message || 'request failed'}`);
    return data;
  } finally { clearTimeout(t); }
}

// Dates in India time (Petpooja works in IST, the server may not)
const istParts = d => { const x = new Date(d.getTime() + 330 * 60000); return { y: x.getUTCFullYear(), m: x.getUTCMonth() + 1, d: x.getUTCDate() }; };
const pad2 = n => String(n).padStart(2, '0');
const istYmd = d => { const p = istParts(d); return `${p.y}-${pad2(p.m)}-${pad2(p.d)}`; };
const istDmy = d => { const p = istParts(d); return `${pad2(p.d)}-${pad2(p.m)}-${p.y}`; };

// ── SIROO's trading day: 6:00 AM to 6:00 AM India time ───────────────────────
// Every date filter and every per-day figure uses it, whatever the server clock
// says and whatever day Petpooja puts a bill in. "2026-11-15" runs from 15 Nov
// 6:00 AM to 16 Nov 5:59:59 AM IST, so a 2 AM bill belongs to the night before.
const DAY_START_H = 6;
// a plain date as it is; a date-and-time → its date in India (not the UTC date in the string)
const ymdOf = v => { const t = String(v ?? ''); if (/^\d{4}-\d{2}-\d{2}T/.test(t) && !isNaN(new Date(t))) return istYmd(new Date(t)); return (t.match(/^\d{4}-\d{2}-\d{2}/) || [])[0]; };
const dayFrom = v => { const y = ymdOf(v); return y ? new Date(`${y}T${pad2(DAY_START_H)}:00:00+05:30`) : null; };
const dayTo = v => { const a = dayFrom(v); return a && new Date(a.getTime() + 86400000 - 1); };
const tradingDay = (d = new Date()) => istYmd(new Date(new Date(d).getTime() - DAY_START_H * 3600000));
// { $gte, $lte } for a from / to pair of dates; null when neither is a date
function dayRange(from, to) {
  const a = dayFrom(from), b = dayTo(to), r = {};
  if (a) r.$gte = a; if (b) r.$lte = b;
  return a || b ? r : null;
}

// ── Units: everything becomes ML, then bottles of that SIROO product ─────────
function unitKind(u) {
  const x = String(u || '').toLowerCase().replace(/[^a-z]/g, '');
  if (['ml', 'mls', 'milliliter', 'millilitre', 'milliliters', 'millilitres'].includes(x)) return 'ml';
  if (['l', 'lt', 'ltr', 'ltrs', 'litre', 'liter', 'litres', 'liters'].includes(x)) return 'l';
  if (x === 'cl') return 'cl';
  if (['g', 'gm', 'gms', 'gram', 'grams', 'grm'].includes(x)) return 'g';
  if (['kg', 'kgs', 'kilogram', 'kilograms'].includes(x)) return 'kg';
  if (['btl', 'btls', 'bottle', 'bottles', 'nos', 'no', 'pc', 'pcs', 'piece', 'pieces', 'unit', 'units', 'each', 'ea', 'can', 'cans', 'pint', 'pints'].includes(x)) return 'bottle';
  return '';
}
async function toMl(qty, unit, product) {
  const q = Number(qty) || 0, size = Math.max(1, Number(product?.bottleSizeMl || 750));
  switch (unitKind(unit)) {
    case 'ml': return q;
    case 'l':  return q * 1000;
    case 'cl': return q * 10;
    case 'bottle': return q * size;
    case 'g':  return q / (await densityInfo(product)).density;
    case 'kg': return (q * 1000) / (await densityInfo(product)).density;
    default:   return null;
  }
}

// ── Raw materials: SAP code when there is one, else the name ────────────────
const rmKey = (name, sap) => String(sap || '').trim() ? `sap:${String(sap).trim().toLowerCase()}` : `name:${normName(name)}`;
async function seeRawMaterial(userId, name, sap, unit, times = 1) {
  const key = rmKey(name, sap);
  // a material uploaded from Petpooja's report (known by name) whose SAP code is seen now is the same row
  if (key.startsWith('sap:') && !(await PosRawMaterial.exists({ userId, key })))
    await PosRawMaterial.updateOne({ userId, key: `name:${normName(name)}` }, { $set: { key } }).catch(() => {});
  return PosRawMaterial.findOneAndUpdate({ userId, key }, {
    $set: { name: String(name || '').trim(), sapCode: String(sap || '').trim() || undefined, lastSeenAt: new Date() },
    $addToSet: { units: String(unit || '').trim() || '?' },
    $inc: { timesSeen: times },
  }, { upsert: true, new: true }).catch(() => null);
}
// ML of a raw material quantity: a bottle's own size / density, else plain volume,
// else Petpooja's own "ML in one purchase unit" (a keg)
async function rawMl(qty, unit, rm, prod) {
  if (prod) return toMl(qty, unit, prod);
  const k = unitKind(unit), q = Number(qty) || 0;
  return k === 'ml' ? q : k === 'l' ? q * 1000 : k === 'cl' ? q * 10 : rm?.convQty > 0 ? q * rm.convQty : null;
}

// The bar a bill belongs to: the connection's own bar, else its area's bar,
// else the connection's default bar.
function locationForBill(cfg, area) {
  if (cfg.locationId) return { id: String(cfg.locationId), name: cfg.locationName || '' };
  const hit = area ? (cfg.areaMap || []).find(a => normName(a.area) === normName(area) && a.locationId) : null;
  if (hit) return { id: String(hit.locationId), name: hit.locationName || '' };
  if (cfg.defaultLocationId) return { id: String(cfg.defaultLocationId), name: '' };
  return null;
}

// ── Recipes from Petpooja's consumption data (API 14) ───────────────────────
// Each sold item carries the raw materials it used. That becomes the item's
// recipe (per one unit); a later bill with different quantities updates it and
// every SIROO copy of it (Petpooja always wins). The same data says what
// Petpooja deducted for each bill: a line SIROO poured differently is corrected.
const sameRecipe = (a, b) => a.length === b.length && a.every(x => {
  const y = b.find(z => z.key === x.key && unitKind(z.unit) === unitKind(x.unit));
  return y && Math.abs(Number(y.qtyPerUnit) - Number(x.qtyPerUnit)) <= Math.max(0.01, Math.abs(Number(x.qtyPerUnit)) * 0.01);
});
const recipeText = ings => ings.map(i => `${i.name} ${i.qtyPerUnit} ${i.unit}`).join(', ');

// One sync run reads what it needs once: the recipes it knows, the raw
// materials it knows, the menu's variations and the bills not compared yet.
async function consumptionRun(cfg) {
  const [recipes, raws, vars, sales] = await Promise.all([
    PosRecipe.find({ posConfigId: cfg._id }).lean(),
    PosRawMaterial.find({ userId: cfg.userId }).select('key').lean(),
    PosMenuItem.find({ posConfigId: cfg._id, variation: { $nin: [null, ''] } }).select('nameKey').lean(),
    PosSale.find({ posConfigId: cfg._id, kind: 'item', ppChecked: { $ne: true }, reversed: { $ne: true }, preLive: { $ne: true }, soldAt: { $gte: new Date(Date.now() - 3 * 86400000) } })
      .select('posOrderId posItemId lineIndex quantity mapped srcSig pbCountId kegLogId pbCounted kegCounted').sort({ lineIndex: 1 }).lean(),
  ]);
  const byOrder = new Map();
  for (const x of sales) byOrder.set(x.posOrderId, [...(byOrder.get(x.posOrderId) || []), x]);
  return { recipes: new Map(recipes.map(r => [r.posItemId, r])), knownRaw: new Set(raws.map(r => r.key)), newRaw: new Map(),
           varKeys: new Set(vars.map(v => v.nameKey)), sales: byOrder, check: [], seen: new Set(), fresh: [], extra: [] };
}
// How many times SIROO received a bill: Petpooja's consumption for a bill that
// was saved / printed again counts every save (2 prints → 2 × the ML)
async function billPrints(cfg, orderId, at) {
  if (!orderId) return 1;
  const t = at ? new Date(at).getTime() : Date.now();
  const n = await PosWebhookLog.countDocuments({ posConfigId: cfg._id, orderId, ok: true, at: { $gte: new Date(t - 6 * 3600000), $lte: new Date(t + 3 * 86400000) } });
  return Math.max(1, n);
}
async function learnFromConsumptionOrder(cfg, entry, stats, run) {
  const order = entry?.Order || {};
  if (/cancel/i.test(String(order.status || ''))) return;
  const at = petpoojaOrderDate(order), orderId = String(order.orderID || '');
  const lines = await identifyLines(cfg, (entry?.OrderItem || []).map(item => ({ item, kind: 'item', ...lineIdentity(item), posItemName: item?.name || '' })), run.varKeys);
  const waiting = run.sales.get(orderId) || [], nth = new Map();
  // Only a clean bill teaches a recipe or corrects a line: saved once, and the item on one
  // line at its price. A re-printed bill counts every print, and an offer (buy 1 get 1, a
  // free peg) can put the free unit's ML on the paid line — both would give wrong recipes.
  const prints = await billPrints(cfg, orderId, at);
  const lineCount = new Map(); for (const l of lines) lineCount.set(l.posItemId, (lineCount.get(l.posItemId) || 0) + 1);
  // Petpooja's own list of the bill can hold units the pushed bill didn't (a free unit of an
  // offer added after printing changes no total, so the bill is not pushed again): add them
  const held = run.held?.get(orderId);
  if (held?.length && !held.some(x => x.preLive)) {
    // compared by Petpooja's item id (a variation can be named differently in the two lists);
    // the added line takes the identity the pushed bill gave that item
    const base = id => String(id || '').split('~')[0];
    const want = new Map(), have = new Map(), sample = new Map(), pushed = new Map();
    for (const l of lines) { const q = Number(l.item?.quantity || 0), b = base(l.posItemId); if (!b || !(q > 0)) continue; want.set(b, (want.get(b) || 0) + q); if (!sample.has(b)) sample.set(b, l); }
    for (const x of held) { const b = base(x.posItemId); have.set(b, (have.get(b) || 0) + Number(x.quantity || 0)); if (!pushed.has(b)) pushed.set(b, x); }
    for (const [b, q] of want) {
      const extra = q - (have.get(b) || 0);
      if (!(extra > 0) || run.extra.some(e => e.orderId === orderId && base(e.line.posItemId) === b)) continue;
      const p = pushed.get(b), l = sample.get(b);
      run.extra.push({ orderId, quantity: extra, line: p ? { ...l, posItemId: p.posItemId, posItemName: p.posItemName, variation: p.variation, itemCode: p.itemCode } : l });
    }
  }
  if (prints > 1) stats.reprinted = (stats.reprinted || 0) + 1;
  for (const { item, posItemId, posItemName, variation } of lines) {
    const qty = Number(item?.quantity || 0);
    const consumed = Array.isArray(item?.consumed) ? item.consumed : [];
    const k = nth.get(posItemId) || 0; nth.set(posItemId, k + 1);
    if (!posItemId || !(qty > 0) || !consumed.length) continue;
    const oneLine = prints === 1 && lineCount.get(posItemId) === 1;
    const clean = oneLine && (item.price == null || Number(item.price) > 0) && !(Number(item.discount || 0) > 0);
    for (const c of consumed) { const key = rmKey(c.rawmaterialname, c.rawmaterialsapcode); if (!run.knownRaw.has(key) && !run.newRaw.has(key)) run.newRaw.set(key, c); }
    // an item sold with add-ons mixes the add-on's raw materials in — not a clean recipe
    if ((item.addon || []).length) continue;
    const ingredients = consumed.map(c => ({
      name: String(c.rawmaterialname || '').trim(), sapCode: String(c.rawmaterialsapcode || '').trim(),
      key: rmKey(c.rawmaterialname, c.rawmaterialsapcode),
      // Petpooja gives what the whole line used — one unit is that ÷ quantity
      qtyPerUnit: Math.round((Number(c.rawmaterialquantity || 0) / qty) * 10000) / 10000,
      unit: String(c.unitname || '').trim(),
    })).filter(i => i.name && i.qtyPerUnit > 0);
    if (!ingredients.length) continue;
    const cur = run.recipes.get(posItemId);
    if (!clean) {
      // not used to learn; a line of a bill saved once still shows what Petpooja deducted for it
    } else if (!cur) {
      const doc = await PosRecipe.create({ userId: cfg.userId, posConfigId: cfg._id, posItemId, posItemName: variation ? `${posItemName} · ${variation}` : posItemName,
        itemName: posItemName, variation, posCategory: item.categoryname || item.category_name, posGroup: item.GroupName || item.groupname || undefined,
        ingredients, version: 1, learnedFromOrder: orderId, learnedAt: at }).catch(() => null);
      if (!doc) continue;
      run.recipes.set(posItemId, doc.toObject()); run.fresh.push(doc);
      stats.recipesNew++; stats.items.add(posItemId);
    } else if (!sameRecipe(cur.ingredients, ingredients) && (!cur.learnedAt || at > cur.learnedAt)) {
      const doc = await PosRecipe.findByIdAndUpdate(cur._id, { $set: { ingredients, version: cur.version + 1, learnedAt: at, learnedFromOrder: orderId },
        $push: { changes: { $each: [{ at: new Date(), orderId, version: cur.version + 1, before: recipeText(cur.ingredients), after: recipeText(ingredients) }], $slice: -20 } } }, { new: true });
      run.recipes.set(posItemId, doc.toObject());
      await refreshDrinksFromPos(doc).catch(e => console.error('[cocktails] refresh', e.message));
      stats.recipesChanged++; stats.items.add(posItemId);
    }
    // this bill's own line, to compare with what SIROO poured for it
    const sale = oneLine ? waiting.filter(x => x.posItemId === posItemId)[k] : null;
    if (sale && Number(sale.quantity) === qty && !run.seen.has(String(sale._id))) { run.seen.add(String(sale._id)); run.check.push({ sale, ingredients }); }
  }
}

async function syncConsumption(cfg, day, stats, run) {
  let refId = '', pages = 0;
  for (;;) {
    const data = await petpoojaCall('get_orders_api', { menuSharingCode: cfg.menuSharingCode, order_date: istYmd(day), refId });
    const list = Array.isArray(data.order_json) ? data.order_json : [];
    // the lines SIROO holds for these bills, read once per page
    const ids = [...new Set(list.map(e => String(e?.Order?.orderID || '')).filter(Boolean))];
    run.held = new Map();
    if (ids.length) for (const x of await PosSale.find({ posConfigId: cfg._id, posOrderId: { $in: ids }, kind: 'item', reversed: { $ne: true } })
      .select('posOrderId posItemId posItemName variation itemCode quantity preLive').lean()) run.held.set(x.posOrderId, [...(run.held.get(x.posOrderId) || []), x]);
    for (const entry of list) { await learnFromConsumptionOrder(cfg, entry, stats, run); stats.orders++; }
    if (list.length < 50 || ++pages > 40) break;
    const last = list[list.length - 1]?.Order?.orderID;
    if (!last || String(last) === refId) break;
    refId = String(last);
  }
}
// Units Petpooja's order list has that the pushed bill did not (Update 24.10): one extra line
// per item (line 1000+), poured like any other. A new push of the bill replaces them.
const PULLED_LINE = 1000;
async function addMissingUnits(cfg, extra, stats) {
  const ctx = await pourCtx(cfg, extra.map(e => e.line));
  for (const { orderId, line, quantity } of extra) {
    const like = await PosSale.findOne({ posConfigId: cfg._id, posOrderId: orderId, kind: 'item', reversed: { $ne: true } }).sort({ lineIndex: 1 }).lean();
    if (!like) continue;
    const n = await PosSale.countDocuments({ posConfigId: cfg._id, posOrderId: orderId, lineIndex: { $gte: PULLED_LINE } });
    const pick = k => like[k];
    const sale = await PosSale.create({
      ...Object.fromEntries(['userId', 'siRooOutletId', 'invoiceId', 'orderType', 'paymentType', 'orderFrom', 'subOrderType', 'tableNo', 'biller', 'area', 'locationId', 'locationName', 'soldAt', 'isNc', 'ncReason'].map(k => [k, pick(k)])),
      posConfigId: cfg._id, posOrderId: orderId, orderStatus: 'Success', kind: 'item', lineIndex: PULLED_LINE + n,
      posItemId: line.posItemId, posItemName: line.posItemName, variation: line.variation, itemCode: line.itemCode,
      posCategory: line.item?.categoryname || line.item?.category_name || '', posGroup: String(line.item?.GroupName || line.item?.groupname || ''),
      quantity, unitPrice: Number(line.item?.price || 0), lineTotal: 0, lineDiscount: 0,
      mapped: false, totalMlDeducted: 0, deducted: false, reversed: false, ppChecked: true,
      note: 'In the POS bill, not in the bill it pushed (e.g. a free unit added after printing)',
    }).catch(() => null);
    if (!sale) continue;
    const plan = await planFor(cfg, sale, ctx);
    if (plan?.parts) await pourSale(cfg, sale, { ...plan, note: `${plan.note || 'Linked'} · added from the POS bill (missing in the pushed bill)` }, ctx, { late: true });
    else await PosSale.updateOne({ _id: sale._id }, { $set: { note: plan?.wait || 'Added from the POS bill — not linked yet' } });
    stats.unitsAdded = (stats.unitsAdded || 0) + quantity;
  }
}
// The bill is pushed again: it is the latest word, the units added from the order list go
async function dropPulledUnits(cfg, orderId) {
  for (const s of await PosSale.find({ posConfigId: cfg._id, posOrderId: orderId, lineIndex: { $gte: PULLED_LINE } })) {
    if (s.mapped && !s.reversed) await unpourSale(cfg, s);
    await PosSale.deleteOne({ _id: s._id });
  }
}

// Was this bill unfit to learn from (Update 24.9)? Saved more than once, or the item on
// more than one line / free / discounted — read from the bill as Petpooja sent it.
async function uncleanBill(cfg, orderId, posItemId, memo) {
  const k = `${orderId}|${posItemId}`;
  if (memo.has(k)) return memo.get(k);
  const logs = await PosWebhookLog.find({ posConfigId: cfg._id, orderId: String(orderId), ok: true }).sort({ at: -1 }).limit(20).select('payload.properties.OrderItem').lean();
  let why = '';
  if (logs.length > 1) why = `bill saved ${logs.length} times in the POS`;
  else if (logs.length === 1) {
    const mine = (logs[0].payload?.properties?.OrderItem || []).filter(it => { const id = lineIdentity(it).posItemId; return id === posItemId || id.split('~')[0] === String(posItemId).split('~')[0]; });
    if (mine.length > 1) why = 'item on more than one line of the bill (an offer)';
    else if (mine[0] && (!(Number(mine[0].price) > 0) || Number(mine[0].discount) > 0)) why = 'free / discounted item (an offer)';
  }
  memo.set(k, why);
  return why;
}
// "Heineken Pint 1 btl, Soda 200 ml" back into ingredients, by the names the recipe has now
function parseRecipeText(text, like) {
  const parts = String(text || '').split(', ');
  if (parts.length !== (like || []).length) return null;
  const out = [];
  for (const t of parts) {
    const m = t.match(/^(.*) ([\d.]+) ?(\S*)$/); if (!m) return null;
    const base = like.find(i => i.name === m[1].trim() && !out.includes(i)); if (!base) return null;
    out.push({ ...(base.toObject ? base.toObject() : base), qtyPerUnit: Number(m[2]) });
  }
  return out;
}
// One time per connection: recipes learned from such bills go back to what they were, and
// every line poured with them (or "as Petpooja deducted" for such a bill) is poured again
async function repairLearnedRecipes(cfg) {
  const memo = new Map(); let recipes = 0, lines = 0;
  for (const r of await PosRecipe.find({ posConfigId: cfg._id, 'changes.0': { $exists: true } })) {
    const bad = [];
    for (let i = r.changes.length - 1; i >= 0; i--) {
      const c = r.changes[i];
      if (!c.orderId || c.orderId === 'corrected' || !(await uncleanBill(cfg, c.orderId, r.posItemId, memo))) break;
      bad.push(c);
    }
    if (!bad.length) continue;
    const first = bad[bad.length - 1], ings = parseRecipeText(first.before, r.ingredients);
    if (!ings) continue;
    const before = recipeText(r.ingredients), v = r.version + 1;
    r.ingredients = ings; r.version = v;
    r.changes.push({ at: new Date(), orderId: 'corrected', version: v, before, after: recipeText(ings) });
    await r.save();
    await refreshDrinksFromPos(r).catch(() => {});
    recipes++;
    r._bad = { since: first.at, versions: new Set(bad.map(c => c.version)) };
    memo.set(`recipe:${r.posItemId}`, r._bad);
  }
  // lines to pour again: made with a corrected recipe version, or corrected from such a bill
  const sales = await PosSale.find({ posConfigId: cfg._id, kind: 'item', mapped: true, reversed: { $ne: true }, preLive: { $ne: true },
    soldAt: { $gte: new Date(Date.now() - 45 * 86400000) }, note: /^(From (Petpooja|POS) recipe v\d+|As (Petpooja|the POS) deducted for this bill)/ }).lean();
  const redo = [];
  for (const x of sales) {
    if (x.pbCountId || x.kegLogId || (x.pbCounted || []).length || (x.kegCounted || []).length) continue;
    const bad = memo.get(`recipe:${x.posItemId}`), v = Number((x.note.match(/recipe v(\d+)/) || [])[1]);
    if ((bad && v && bad.versions.has(v)) || (/^As (Petpooja|the POS)/.test(x.note) && await uncleanBill(cfg, x.posOrderId, x.posItemId, memo))) redo.push(x);
  }
  if (redo.length) {
    const ctx = await pourCtx(cfg, redo);
    for (const x of redo) {
      const doc = await PosSale.findById(x._id);
      if (!doc || doc.reversed || !doc.mapped) continue;
      await unpourSale(cfg, doc);
      await PosSale.updateOne({ _id: doc._id }, { $set: { mapped: false, recipeParts: [], servedMl: 0, totalMlDeducted: 0, deducted: false, bottleId: null }, $unset: { mirroredAt: 1 } });
      doc.mapped = false;
      const plan = await planFor(cfg, doc, ctx);
      if (plan?.parts?.length) { await pourSale(cfg, doc, { ...plan, note: `${plan.note || 'Poured again'} — corrected (Update 24.9)` }, ctx, { late: true }); lines++; }
    }
  }
  if (recipes || lines) console.log(`[pos] ${cfg.label || cfg._id}: ${recipes} recipe(s) put back, ${lines} line(s) poured again (re-printed / offer bills)`);
  await PosConfig.updateOne({ _id: cfg._id }, { $set: { recipeRepairAt: new Date() } });
  return { recipes, lines };
}

// After the pages are read: new raw materials, new cocktails, and bills SIROO
// poured differently from what Petpooja deducted for them
async function finishConsumption(cfg, run, stats) {
  for (const c of run.newRaw.values()) await seeRawMaterial(cfg.userId, c.rawmaterialname, c.rawmaterialsapcode, c.unitname);
  if (run.extra.length && !cfg.setup) await addMissingUnits(cfg, run.extra, stats).catch(e => console.error('[pos] missing units', e.message));
  // a new Petpooja recipe with several ingredients is a cocktail / mocktail: it is added to that section by itself
  const drinks = run.fresh.filter(r => r.ingredients.length > 1 && posItemKind({ group: r.posGroup, category: r.posCategory, name: r.posItemName }) !== 'food');
  if (drinks.length) await importPosRecipes(cfg.userId, cfg.siRooOutletId, drinks).catch(e => console.error('[cocktails] auto-import', e.message));
  if (!run.check.length) return;
  const ctx = await pourCtx(cfg, run.check.map(c => c.sale), run.check.flatMap(c => c.ingredients.map(i => i.key)));
  for (const { sale, ingredients } of run.check) {
    if (cfg.setup || (sale.mapped && !sale.srcSig)) continue;                       // poured before Update 24: left as it is
    if (sale.pbCountId || sale.kegLogId || (sale.pbCounted || []).length || (sale.kegCounted || []).length) continue;   // a batch / keg count already used it
    const { parts, unlinked } = await partsOfIngredients(ingredients, Number(sale.quantity), ctx);
    if (!parts.length || (sale.mapped && sale.srcSig === partsSig(parts))) continue;
    const doc = await PosSale.findById(sale._id);
    if (!doc || doc.reversed || doc.preLive) continue;
    if (doc.mapped) {
      await unpourSale(cfg, doc);
      await PosSale.updateOne({ _id: doc._id }, { $set: { mapped: false, recipeParts: [], servedMl: 0, totalMlDeducted: 0, deducted: false, bottleId: null }, $unset: { mirroredAt: 1 } });
      doc.mapped = false;
    }
    await pourSale(cfg, doc, { parts, drink: ctx.drink.get(sale.posItemId),
      note: `As the POS deducted for this bill${unlinked.length ? ` · not linked: ${unlinked.join(', ')}` : ''}` }, ctx, { late: true });
    stats.corrected++;
  }
  await PosSale.updateMany({ _id: { $in: run.check.map(c => c.sale._id) } }, { $set: { ppChecked: true } });
}

// ── Purchases and transfers ──────────────────────────────────────────────────
async function invLineTarget(cfg, line) {
  const rm = await seeRawMaterial(cfg.userId, line.name, line.sapCode, line.unit, 0);
  if (rm?.ignored) return { ignored: true };
  if (!rm?.bottleId) return { note: rm?.kegBeerId || rm?.pbRecipeId ? `"${line.name}" is a keg / pre-batch — add it in its own section` : `"${line.name}" is not linked to a SIROO bottle yet` };
  const prod = await UserProduct.findById(rm.bottleId).catch(() => null);
  if (!prod) return { note: `"${line.name}" is linked to a bottle that no longer exists` };
  const ml = await toMl(line.qty, line.unit, prod);
  if (ml == null) return { note: `Unit "${line.unit}" of "${line.name}" can't be turned into bottles` };
  const exact = ml / Math.max(1, Number(prod.bottleSizeMl || 750));
  const bottles = Math.round(exact);
  return { prod, bottles, exact, mlPerUnit: ml / Math.max(1e-9, Number(line.qty) || 1) };
}

function placeOf(outlet, dest, cfg) {
  if (!dest) return { loc: outlet.bars.find(b => b.type === 'stockroom') };
  const hit = (cfg.destMap || []).find(d => normName(d.dest) === normName(dest));
  if (!hit) return { unmapped: true };
  if (hit.locationId === 'ignore') return { ignored: true };
  const loc = outlet.bars.find(b => String(b._id) === String(hit.locationId));
  return loc ? { loc } : { unmapped: true };
}

// Where a connection's stock sits: the Stock Room for a store, else its bar
async function placeOfCfg(c) { return c.storeOnly ? 'stock' : (c.locationId || c.defaultLocationId || await autoBarId(c) || ''); }
// ── Petpooja purchases & transfers: who the other side is (Update 24.6) ──────
// restaurant_details.sender is always the outlet itself. The OTHER side is at the
// top of the record: a purchase names it by receiver_id / receiver_type, a transfer
// by sender_id / sender_type ('Supplier', or 'Kitchen' = an outlet).
// It is a connection when its Petpooja ID or menu sharing code matches one of THIS
// user's connections — never another user's.
function docOther(kind, raw) {
  const r = (raw.restaurant_details || {}).receiver || {};
  const name = str(r.receiver_name || r.name || r.restaurant_name || raw.supplier_name || raw.vendor_name || raw.to_department_name);
  return kind === 'purchase' ? { id: str(raw.receiver_id), type: str(raw.receiver_type), name }
                             : { id: str(raw.sender_id),   type: str(raw.sender_type),   name };
}
const isSupplier = o => /supplier|vendor/i.test(o.type || '');
const CONNS = Symbol('conns');
// This user's connections that hold stock — read once per sync
async function connsOf(userId, memo) {
  if (memo?.[CONNS]) return memo[CONNS];
  const list = await PosConfig.find({ userId, active: true, posName: { $ne: 'upload' } }).sort({ createdAt: 1 }).lean();
  if (memo) memo[CONNS] = list;
  return list;
}
// Where a connection's stock sits: the Stock Room for a store; its bar; the only
// bar of its outlet (Soy); else the Stock Room
function purchaseLoc(outlet, cfg) {
  const bars = outlet?.bars || [], room = bars.find(b => b.type === 'stockroom');
  if (cfg.storeOnly) return room;
  const id = cfg.locationId || cfg.defaultLocationId;
  const bar = id && bars.find(b => String(b._id) === String(id) && b.type !== 'stockroom');
  if (bar) return bar;
  const open = bars.filter(b => b.type !== 'stockroom' && b.active !== false);
  return open.length === 1 ? open[0] : room;
}
async function connPlace(c) {
  const outlet = await cachedOutlet(c.siRooOutletId);
  return { outlet, loc: outlet ? purchaseLoc(outlet, c) : null };
}
function docPlaces(outlet, cfg, doc) {
  const stockRoom = outlet.bars.find(b => b.type === 'stockroom');
  const at = id => ({ loc: id === 'stock' ? stockRoom : outlet.bars.find(b => String(b._id) === String(id)) });
  if (doc.fromLocationId && doc.toLocationId) return { from: at(doc.fromLocationId), to: at(doc.toLocationId), moves: true };
  if (doc.kind !== 'transfer') return { from: { loc: stockRoom }, to: { loc: stockRoom } };
  return { from: placeOf(outlet, doc.from, cfg), to: placeOf(outlet, doc.dest, cfg), moves: true };
}
const sameQty = (a, b) => { const q = d => Object.fromEntries(d.lines.map(l => [normName(l.name), Number(l.qty)])); const x = q(a), y = q(b);
  return !Object.keys({ ...x, ...y }).some(k => Math.abs((x[k] || 0) - (y[k] || 0)) > 1e-6); };
// documents within 10 days of a date (and, in a re-check, not before its start)
function nearDate(at) {
  const run = recheckALS.getStore(), t = at ? new Date(at).getTime() : null;
  if (!t) return run ? { docDate: { $gte: run.from } } : {};
  return { docDate: { $gte: new Date(Math.max(t - 10 * 86400000, run ? +run.from : 0)), $lte: new Date(t + 10 * 86400000) } };
}
// Where a document moves stock. New documents carry both sides (an empty side is
// outside SIROO: a supplier, an outlet that isn't connected); older ones are read
// the way they were applied.
async function docPlan(cfg, doc, outlet) {
  const at = async (oid, lid) => {
    const o = !oid || String(oid) === String(outlet._id) ? outlet : await cachedOutlet(oid);
    const loc = o && (lid === 'stock' ? o.bars.find(b => b.type === 'stockroom') : o.bars.find(b => String(b._id) === String(lid)));
    return loc ? { outlet: o, loc } : null;
  };
  if (doc.fromOutletId || doc.toOutletId || doc.fromLocationId || doc.toLocationId) {
    const from = doc.fromLocationId ? await at(doc.fromOutletId, doc.fromLocationId) : null;
    const to = doc.toLocationId ? await at(doc.toOutletId, doc.toLocationId) : null;
    if (doc.fromLocationId && !from) return { wait: 'The place it comes from is no longer in SIROO — choose the connection\'s bar again' };
    if (doc.toLocationId && !to) return { wait: 'The place it goes to is no longer in SIROO — choose the connection\'s bar again' };
    return { from, to };
  }
  if (doc.kind === 'purchase') { const loc = purchaseLoc(outlet, cfg); return loc ? { from: null, to: { outlet, loc } } : { wait: `${outlet.name} has no Stock Room` }; }
  // a transfer inside one Petpooja outlet: the department linked by hand
  const { from, to } = docPlaces(outlet, cfg, doc);
  if (to.ignored || from.ignored) return { ignored: 'Not stock SIROO tracks' };
  if (!to.loc || !from.loc) return { wait: `Link "${to.unmapped ? doc.dest : doc.from}" to a SIROO bar / stock room` };
  return { from: { outlet, loc: from.loc }, to: { outlet, loc: to.loc } };
}
// The bar's own mirror of what POS expects, by ML (made if missing)
async function mirrorMl(userId, outletId, locationId, product, ml) {
  if (!ml || !(await isBar(outletId, locationId))) return;
  const m = await getMirror(userId, outletId, locationId, product._id);
  const size = Math.max(1, Number(product.bottleSizeMl || 750));
  const t = m.fullBottles * size + Number(m.openMl || 0) + Number(ml);
  m.fullBottles = Math.floor(t / size); m.openMl = Math.round(t - m.fullBottles * size);
  await m.save();
}
// Add (+) or take (−) ML at a place. Taking stops at what is there, except in a
// re-check, which moves what Petpooja says. Returns the ML that really moved.
async function shiftMl(userId, place, p, delta) {
  const st = await getOrCreateStock(userId, place.outlet._id, String(place.loc._id), p._id);
  const size = Math.max(1, Number(p.bottleSizeMl || 750));
  const have = st.fullBottles * size + Number(st.openMl || 0);
  const d = delta < 0 && !recheckALS.getStore() ? -Math.min(-delta, Math.max(0, have)) : delta;
  const total = have + d;
  st.fullBottles = Math.floor(total / size); st.openMl = Math.round(total - st.fullBottles * size);
  await st.save();
  await mirrorMl(userId, place.outlet._id, String(place.loc._id), p, d).catch(() => {});
  return d;
}
const placeName = (pl, other) => other && String(other.outlet._id) !== String(pl.outlet._id) ? `${pl.outlet.name} · ${pl.loc.name}` : pl.loc.name;
// History of one line's move. Same outlet: ASSIGN / TRANSFER. Across outlets: one
// row on each side. From outside SIROO: ADD_STOCK. To outside SIROO: a transfer out.
async function logMove(userId, p, { from, to, fromQ, toQ, tag, at, outside, correction, landing }) {
  const base = { productId: p._id, productName: p.name, reason: tag, at: at || new Date(), addedAt: new Date(), ...(correction ? { correction: true } : {}) };
  if (from && to && String(from.outlet._id) === String(to.outlet._id)) {
    return addHistory(userId, from.loc.type === 'stockroom' && to.loc.type !== 'stockroom' ? 'ASSIGN' : 'TRANSFER', { ...base,
      outletId: from.outlet._id, outletName: from.outlet.name, fromLocationId: String(from.loc._id), toLocationId: String(to.loc._id),
      fromLocationName: from.loc.name, toLocationName: to.loc.name, quantity: toQ });
  }
  if (from && fromQ) await addHistory(userId, 'TRANSFER', { ...base, outletId: from.outlet._id, outletName: from.outlet.name,
    fromLocationId: String(from.loc._id), fromLocationName: from.loc.name, toLocationId: '', toLocationName: to ? placeName(to, from) : outside || 'Outside SIROO', quantity: fromQ });
  if (to && toQ) await addHistory(userId, from ? 'TRANSFER' : 'ADD_STOCK', from
    ? { ...base, outletId: to.outlet._id, outletName: to.outlet.name, fromLocationId: '', fromLocationName: placeName(from, to),
        toLocationId: String(to.loc._id), toLocationName: to.loc.name, quantity: toQ }
    : { ...base, outletId: to.outlet._id, outletName: to.outlet.name, locationId: String(to.loc._id), locationName: to.loc.name, qty: toQ,
        landingPrice: landing || undefined, landingValue: landing ? round2(landing * toQ) : undefined });
}
// A purchase entered with an earlier invoice date counts on that day in reports
function purchaseAt(doc) {
  const d = doc.docDate ? new Date(doc.docDate) : new Date();
  return doc.invoiceDay && doc.invoiceDay < tradingDay(d) ? new Date(`${doc.invoiceDay}T12:00:00+05:30`) : d;
}
// The sender's transfer answered: accepted, with the quantities the receiver took
async function markAccepted(sent, rec) {
  if (!sent || sent.state !== 'sent') return;
  const differs = !sameQty(sent, rec);
  sent.set({ state: 'applied', pairId: rec._id, accepted: { at: rec.appliedAt || new Date(), by: 'petpooja', differs, invoiceNo: rec.invoiceNo },
    message: `Accepted${differs ? ' — the quantities accepted differ from those sent; the accepted ones moved' : ''}` });
  await sent.save();
}
// The other side of a purchase / transfer, and where its stock moves
async function planDoc(cfg, doc, other, dest, memo) {
  Object.assign(doc, { received: false, peerConfigId: undefined, pairId: undefined, fromOutletId: undefined, fromLocationId: undefined,
    toOutletId: undefined, toLocationId: undefined, accepted: undefined, state: 'pending', message: '' });
  const me = await connPlace(cfg);
  const conns = await connsOf(cfg.userId, memo);
  const sibs = other.id && !isSupplier(other) ? conns.filter(c => restKnown(c, other.id))
    : !other.id && other.name && !isSupplier(other) ? conns.filter(c => [c.petpoojaName, c.label].some(n => n && normName(n) === normName(other.name))) : [];
  const self = sibs.some(c => String(c._id) === String(cfg._id)) || (other.id && restKnown(cfg, other.id));
  const peer = !self && sibs.length ? (sibs.find(c => c.storeOnly) || sibs.find(c => !c.locationId) || sibs[0]) : null;
  const them = peer ? await connPlace(peer) : null;
  const peerName = peer && (peer.petpoojaName || peer.label || other.name);
  doc.party = peer ? peerName : other.name || (doc.kind === 'purchase' ? 'Supplier' : '');
  if (!me.loc) return Object.assign(doc, { message: `${me.outlet?.name || 'This outlet'} has no Stock Room` });
  if (peer && !them.loc) return Object.assign(doc, { message: `${peerName} has no Stock Room or bar in SIROO` });
  if (doc.kind === 'purchase') {
    Object.assign(doc, { toOutletId: me.outlet._id, toLocationId: String(me.loc._id) });
    if (!peer) return;
    Object.assign(doc, { received: true, peerConfigId: peer._id, fromOutletId: them.outlet._id, fromLocationId: String(them.loc._id) });
    // the transfer this accepts: its sale_id is this purchase's po_id, else the same challan
    const ids = sibs.map(c => c._id), raw = doc.raw || {};
    const challans = [doc.invoiceNo, str(raw.po_invoice_number), str(raw.challan_no)].filter(Boolean);
    const pair = (doc.poId && await PosInvDoc.findOne({ posConfigId: { $in: ids }, kind: 'transfer', docId: doc.poId }))
      || (challans.length ? await PosInvDoc.findOne({ posConfigId: { $in: ids }, kind: 'transfer', invoiceNo: { $in: challans }, pairId: { $exists: false }, ...nearDate(doc.docDate) }) : null);
    if (pair) {
      doc.pairId = pair._id;
      if (pair.accepted?.by === 'siroo') Object.assign(doc, { state: 'ignored', message: 'Already moved when it was accepted in SIROO' });
    }
    return;
  }
  // a transfer: inside this Petpooja outlet (a department linked by hand), or a record that names no outlet
  const direct = (cfg.destMap || []).some(d => normName(d.dest) === normName(dest));
  if (direct || self || (!other.id && !peer)) {
    doc.dest = dest;
    if (!direct && !dest && !other.name) Object.assign(doc, { state: 'error', message: 'The record does not say where it was sent (no sender_id)' });
    return;
  }
  Object.assign(doc, { fromOutletId: me.outlet._id, fromLocationId: String(me.loc._id), dest: peer ? peerName : other.name || dest });
  if (!peer) return;                                      // an outlet SIROO doesn't track: only taken off here
  Object.assign(doc, { peerConfigId: peer._id, toOutletId: them.outlet._id, toLocationId: String(them.loc._id),
    state: 'sent', message: `Waiting for ${peerName} to accept it` });
  const rec = await PosInvDoc.findOne({ userId: cfg.userId, kind: 'purchase', poId: doc.docId, posConfigId: { $in: sibs.map(c => c._id) } })
    || (doc.invoiceNo ? await PosInvDoc.findOne({ posConfigId: { $in: sibs.map(c => c._id) }, kind: 'purchase', invoiceNo: doc.invoiceNo, pairId: { $exists: false }, ...nearDate(doc.docDate) }) : null);
  if (rec) doc.pairId = rec._id;
}
// After a transfer is saved: the receiver's purchase, if already read, answers it.
// One read before Update 24.6 as a supplier purchase is read again with these rules.
async function settleSent(doc) {
  if (doc.state !== 'sent' || !doc.pairId) return;
  const rec = await PosInvDoc.findById(doc.pairId);
  if (!rec) return;
  if (!rec.pairId) { rec.pairId = doc._id; await rec.save(); }        // saved through the document (a re-check journals it)
  if (!rec.received && rec.raw && rec.state !== 'reversed') {
    const rcfg = await PosConfig.findById(rec.posConfigId);
    if (rcfg) { await upsertInvDoc(rcfg, 'purchase', rec.raw, { edited: 0, purchases: 0, transfers: 0, wastage: 0 }, true); return; }
  }
  if (rec.received && ['applied', 'partial'].includes(rec.state)) await markAccepted(doc, rec);
}

// Where wastage comes off: the place chosen on the connection, else the
// connection's own bar, else the Stock Room.
function wastagePlace(outlet, cfg) {
  if (cfg.wastageLocationId === 'ignore') return { ignored: true };
  const id = cfg.wastageLocationId || cfg.locationId;
  const loc = id ? outlet.bars.find(b => String(b._id) === String(id)) : null;
  return { loc: loc || outlet.bars.find(b => b.type === 'stockroom') };
}

async function applyWastageDoc(cfg, doc, outlet) {
  const place = wastagePlace(outlet, cfg);
  if (place.ignored) { doc.state = 'ignored'; doc.message = 'Wastage is not taken off SIROO stock for this connection'; await doc.save(); return doc; }
  const loc = place.loc;
  const tag = `POS wastage ${doc.invoiceNo || doc.docId}`;
  for (const line of doc.lines) {
    if (line.applied) continue;
    const t = await invLineTarget(cfg, line);
    if (t.ignored) { line.applied = true; line.ml = 0; line.note = 'Not tracked in SIROO'; continue; }
    if (!t.prod) { line.note = t.note; continue; }
    const p = t.prod, size = Math.max(1, Number(p.bottleSizeMl || 750));
    const want = Math.round(t.mlPerUnit * Number(line.qty || 0));
    if (!(want > 0)) { line.applied = true; line.ml = 0; line.note = 'Nothing to take off'; continue; }
    const st = await getOrCreateStock(cfg.userId, outlet._id, String(loc._id), p._id);
    const prevFull = st.fullBottles, prevOpen = Math.round(st.openMl);
    const r = await moveBottleStock(cfg.userId, outlet._id, String(loc._id), p._id, want);
    const moved = Math.max(0, r.moved || 0);
    if (moved > 0) {
      const after = await Stock.findById(st._id);
      await mirrorShiftMl(cfg.userId, outlet._id, String(loc._id), p, -moved).catch(() => {});
      await InventoryLog.create({
        userId: cfg.userId, outletId: outlet._id, outletName: outlet.name,
        locationId: String(loc._id), locationName: loc.name,
        productId: p._id, productName: p.name, category: p.category, bottleSizeMl: p.bottleSizeMl,
        type: 'wastage',
        openingFullBottles: prevFull, openingOpenMl: prevOpen,
        closingFullBottles: after.fullBottles, closingOpenMl: Math.round(after.openMl),
        remainingMl: Math.round(after.openMl), emptyBottles: 0,
        consumedMl: 0, consumedBottles: 0, wastageMl: moved,
        adjustmentMl: -moved, adjustmentBottles: after.fullBottles - prevFull,
        totalSell: 0, wastageReason: line.note || '', note: tag, at: new Date(),
      });
      await addHistory(cfg.userId, 'WASTAGE', { outletId: outlet._id, outletName: outlet.name, locationId: String(loc._id),
        locationName: loc.name, productId: p._id, productName: p.name, consumedMl: moved, reason: tag });
    }
    line.note = moved < want ? `Only ${moved} of ${want} ML was in ${loc.name}` : '';
    line.bottleId = p._id; line.ml = moved; line.locationId = String(loc._id); line.bottles = Math.round(moved / size * 100) / 100; line.applied = true;
  }
  const done = doc.lines.filter(l => l.applied).length, took = doc.lines.some(l => l.applied && l.ml > 0);
  doc.state = done === doc.lines.length ? (took ? 'applied' : 'ignored') : done ? 'partial' : 'pending';
  doc.message = doc.state === 'applied' ? `Taken from ${loc.name}` : doc.state === 'ignored' ? 'Nothing here is stock SIROO tracks — no stock changed' : (doc.lines.find(l => !l.applied)?.note || '');
  doc.appliedAt = new Date();
  doc.markModified('lines');
  await doc.save();
  return doc;
}

async function applyInvDoc(cfg, doc) {
  if (!['pending', 'partial'].includes(doc.state)) return doc;
  if (doc.state === 'partial' && doc.lines.every(l => l.applied)) return doc;   // all moved, a shortfall noted: nothing left to do
  const outlet = await Outlet.findById(cfg.siRooOutletId);
  if (!outlet) return doc;
  if (doc.kind === 'wastage') return applyWastageDoc(cfg, doc, outlet);
  const plan = await docPlan(cfg, doc, outlet);
  if (plan.ignored) { doc.state = 'ignored'; doc.message = plan.ignored; await doc.save(); return doc; }
  if (plan.wait) { doc.state = 'pending'; doc.message = plan.wait; await doc.save(); return doc; }
  const { from, to } = plan;
  const pair = doc.received && doc.pairId ? await PosInvDoc.findById(doc.pairId) : null;
  if (pair?.accepted?.by === 'siroo') { doc.state = 'ignored'; doc.message = 'Already moved when it was accepted in SIROO'; await doc.save(); return doc; }
  const supplier = doc.kind === 'purchase' && !from;
  const at = supplier ? purchaseAt(doc) : (doc.docDate || new Date());
  const tag = `${doc.kind === 'purchase' ? (doc.received ? 'POS transfer received' : 'POS purchase') : 'POS transfer'} ${doc.invoiceNo || doc.docId}`;
  for (const line of doc.lines) {
    if (line.applied) continue;
    const t = await invLineTarget(cfg, line);
    if (t.ignored) { Object.assign(line, { applied: true, ml: 0, fromMl: 0, bottles: 0, note: 'Not tracked in SIROO' }); continue; }
    if (!t.prod) { line.note = t.note; continue; }
    const p = t.prod, size = Math.max(1, Number(p.bottleSizeMl || 750));
    const ml = Math.round(t.mlPerUnit * Number(line.qty || 0));     // exact ML: a 600 ML line moves 600 ML
    if (!(ml > 0)) { Object.assign(line, { applied: true, ml: 0, fromMl: 0, bottles: 0, note: 'Nothing to move' }); continue; }
    const took = from ? -(await shiftMl(cfg.userId, from, p, -ml)) : 0;
    if (to) await shiftMl(cfg.userId, to, p, ml);
    let landing;
    if (supplier) {
      // price is per Petpooja unit → per bottle = price × (bottle ML ÷ ML in one unit)
      landing = line.landingPerBottle = Math.round(Number(line.price || 0) * size / Math.max(1e-9, t.mlPerUnit) * 100) / 100;
      if ((p.outletIds || []).length && !p.outletIds.some(id => String(id) === String(to.outlet._id))) p.outletIds.push(to.outlet._id);
      // a re-check re-reads old purchases: their price was taken when they first came in
      if (landing > 0 && !recheckALS.getStore()) await applyPurchaseCost(cfg.userId, p, to.outlet._id, round2(ml / size), landing);
      else await p.save();
    }
    await logMove(cfg.userId, p, { from, to, fromQ: round2(took / size), toQ: round2(ml / size), tag, at, outside: doc.dest || doc.party, landing });
    const short = from ? ml - took : 0;
    Object.assign(line, { bottleId: p._id, size, bottles: round2(ml / size), ml: to ? ml : 0, fromMl: from ? took : 0, short: short > 0 ? short : undefined,
      locationId: String((to || from).loc._id), applied: true,
      note: short > 0 ? `${from.loc.name} had only ${fmtQty(took, size)} of ${fmtQty(ml, size)} — ${fmtQty(short, size)} short in SIROO` : '' });
  }
  const moved = doc.lines.filter(l => l.applied && (l.ml || l.fromMl)), open = doc.lines.filter(l => !l.applied), short = doc.lines.find(l => l.short > 0);
  doc.state = open.length ? (moved.length ? 'partial' : 'pending') : !moved.length ? 'ignored' : short ? 'partial' : 'applied';
  doc.message = doc.state === 'ignored' ? 'Nothing here is stock SIROO tracks — no stock changed'
    : doc.state === 'applied' ? (doc.accepted?.by === 'siroo' ? 'Accepted in SIROO' : '')
    : (open[0]?.note || short?.note || '');
  doc.appliedAt = new Date();
  doc.markModified('lines');
  await doc.save();
  if (pair && ['applied', 'partial'].includes(doc.state)) await markAccepted(pair, doc);
  return doc;
}
// 2 btl · 600 ML · 1 btl + 150 ML
function fmtQty(ml, size) {
  const m = Math.round(Math.abs(ml)), s = Math.max(1, size || 750), b = Math.floor(m / s), r = Math.round(m - b * s);
  return (ml < 0 ? '−' : '') + (b && r ? `${b} btl + ${r} ML` : b ? `${b} btl` : `${r} ML`);
}

// An edited or cancelled Petpooja document: take back what SIROO applied
async function reverseInvDoc(cfg, doc, why) {
  const outlet = await Outlet.findById(cfg.siRooOutletId);
  if (!outlet) return;
  const stockRoom = outlet.bars.find(b => b.type === 'stockroom');
  const tag = `${doc.kind === 'purchase' && !doc.received ? 'POS purchase' : doc.kind === 'wastage' ? 'POS wastage' : 'POS transfer'} ${doc.invoiceNo || doc.docId} ${why}`;
  if (doc.kind === 'wastage') {
    for (const line of doc.lines) {
      if (line.applied && line.ml > 0 && line.bottleId && line.locationId) {
        const p = await UserProduct.findById(line.bottleId).catch(() => null);
        const loc = outlet.bars.find(b => String(b._id) === String(line.locationId));
        if (p && loc) {
          const st = await getOrCreateStock(cfg.userId, outlet._id, String(loc._id), p._id);
          const prevFull = st.fullBottles, prevOpen = Math.round(st.openMl);
          await moveBottleStock(cfg.userId, outlet._id, String(loc._id), p._id, -line.ml);
          const after = await Stock.findById(st._id);
          await mirrorShiftMl(cfg.userId, outlet._id, String(loc._id), p, line.ml).catch(() => {});
          await InventoryLog.create({ userId: cfg.userId, outletId: outlet._id, outletName: outlet.name,
            locationId: String(loc._id), locationName: loc.name, productId: p._id, productName: p.name,
            category: p.category, bottleSizeMl: p.bottleSizeMl, type: 'adjustment',
            openingFullBottles: prevFull, openingOpenMl: prevOpen, closingFullBottles: after.fullBottles, closingOpenMl: Math.round(after.openMl),
            remainingMl: Math.round(after.openMl), emptyBottles: 0, consumedMl: 0, consumedBottles: 0,
            adjustmentMl: line.ml, adjustmentBottles: after.fullBottles - prevFull, totalSell: 0, note: tag, at: new Date() });
          await addHistory(cfg.userId, 'STOCK_ADJUST', { outletId: outlet._id, outletName: outlet.name, locationId: String(loc._id),
            locationName: loc.name, productId: p._id, productName: p.name, quantity: after.fullBottles, qty: after.fullBottles, reason: tag });
        }
      }
      line.applied = false; line.ml = 0; line.bottles = 0;
    }
    doc.markModified('lines');
    return;
  }
  // purchases and transfers: take back exactly what moved, as a correction (never a transfer in reports)
  const plan = doc.lines.some(l => l.applied && l.bottleId) ? await docPlan(cfg, doc, outlet) : {};
  const supplier = doc.kind === 'purchase' && !plan.from;
  const at = supplier ? purchaseAt(doc) : (doc.docDate || new Date());
  for (const line of doc.lines) {
    if (!line.applied || !line.bottleId) { line.applied = false; continue; }
    const p = await UserProduct.findById(line.bottleId).catch(() => null);
    if (!p) { line.applied = false; continue; }
    const size = Math.max(1, Number(p.bottleSizeMl || 750));
    // documents applied before Update 24.6 kept whole bottles only, the same on both sides
    const legacy = line.ml == null && line.fromMl == null;
    let to = plan.to || null, from = plan.from || null;
    if (legacy && doc.kind === 'purchase' && !doc.received) {
      const loc = outlet.bars.find(b => String(b._id) === String(line.locationId)) || stockRoom;
      to = loc ? { outlet, loc } : null; from = null;
    }
    const toMl = to ? (legacy ? (line.bottles || 0) * size : line.ml || 0) : 0;
    const fromMl = from ? (legacy ? (line.bottles || 0) * size : line.fromMl || 0) : 0;
    const back = toMl ? -(await shiftMl(cfg.userId, to, p, -toMl)) : 0;
    if (fromMl) await shiftMl(cfg.userId, from, p, fromMl);
    if (supplier && to) await addHistory(cfg.userId, 'ADD_STOCK', { outletId: to.outlet._id, outletName: to.outlet.name, locationId: String(to.loc._id),
      locationName: to.loc.name, productId: p._id, productName: p.name, qty: -round2(back / size), reason: tag, correction: true, at, addedAt: new Date() });
    else if (back || fromMl) await logMove(cfg.userId, p, { from: toMl ? to : null, to: fromMl ? from : null, fromQ: round2(back / size), toQ: round2(fromMl / size),
      tag, at, outside: doc.dest || doc.party, correction: true });
    Object.assign(line, { applied: false, bottles: 0, ml: 0, fromMl: 0, short: undefined });
  }
  doc.markModified('lines');
}


function docLinesFrom(items) {
  return (Array.isArray(items) ? items : []).map(it => ({
    name: String(it.itemname || it.name || '').trim(), sapCode: String(it.sap_code || '').trim(),
    itemId: String(it.item_id || ''), qty: Number(it.qty || 0), unit: String(it.lbl_unit || it.unit_name || it.unit || '').trim(),
    // weighted_price = price per unit including tax (the landing price)
    price: Number(it.weighted_price || it.price || 0), applied: false,
  })).filter(l => l.name && l.qty > 0);
}

async function upsertInvDoc(cfg, kind, raw, stats, force = false) {
  const docId = String((kind === 'purchase' ? raw.purchase_id : raw.sale_id) || '');
  if (!docId) return;
  const items = raw.item_details || raw.items || [];
  const sig = `${raw.modified_on || ''}|${raw.action_status || ''}`;
  const rd = raw.restaurant_details || {};
  const dest = kind === 'transfer'
    ? String(raw.to_department_name || items.find(i => i?.department_name)?.department_name || rd.receiver?.receiver_name || '').trim()
    : '';
  const from = kind === 'transfer' ? String(raw.from_department_name || '').trim() : '';
  if (kind === 'transfer') {
    for (const d of [dest, from].filter(Boolean))
      if (!(cfg.destsSeen || []).includes(d)) { await PosConfig.updateOne({ _id: cfg._id }, { $addToSet: { destsSeen: d } }); cfg.destsSeen = [...(cfg.destsSeen || []), d]; }
  }
  let doc = await PosInvDoc.findOne({ posConfigId: cfg._id, kind, docId });
  if (!doc && cfg.menuSharingCode) {
    // already taken by another connection of this outlet with the same Petpooja
    // outlet (e.g. before this one took over) → carry on with that document
    const sibs = (await invSiblings(cfg, { activeOnly: false })).filter(c => String(c._id) !== String(cfg._id)).map(c => c._id);
    if (sibs.length) {
      doc = await PosInvDoc.findOne({ posConfigId: { $in: sibs }, kind, docId });
      if (doc) { doc.posConfigId = cfg._id; await doc.save(); }
    }
  }
  if (doc && doc.modifiedOn === sig && !force && !recheckALS.getStore()) { if (['pending', 'partial'].includes(doc.state)) await applyInvDoc(cfg, doc); return; }
  const active = !/delet|cancel|reject|void|inactive/i.test(String(raw.action_status || ''));
  if (doc) {
    await reverseInvDoc(cfg, doc, active ? '(edited in the POS)' : '(cancelled in the POS)');
    if (!force) stats.edited++;
  } else doc = new PosInvDoc({ userId: cfg.userId, posConfigId: cfg._id, kind, docId });
  const byHand = kind === 'purchase' && doc.byHand;       // "came from the Stock Room" / "was a supplier purchase", set in SIROO: kept
  const keepAccepted = kind === 'transfer' && doc.accepted?.by === 'siroo';
  const other = docOther(kind, raw), lines = docLinesFrom(items);
  Object.assign(doc, {
    invoiceNo: String(raw.invoice_number || raw.mrn_no || ''), ...docWhen(raw), from, dest, actionStatus: String(raw.action_status || ''), modifiedOn: sig,
    lines, raw, otherId: other.id || undefined, otherType: other.type || undefined, poId: kind === 'purchase' ? str(raw.po_id) || undefined : undefined,
  });
  if (!active) Object.assign(doc, { state: 'reversed', message: 'Cancelled / deleted in the POS' });
  else if (!lines.length) Object.assign(doc, { state: 'error', message: items.length ? 'No item in the record has a name and a quantity' : 'The record has no items' });
  else if (kind === 'wastage') Object.assign(doc, { state: 'pending', message: '' });
  else if (byHand) Object.assign(doc, { state: 'pending', message: '' });
  else {
    const acc = doc.accepted;
    await planDoc(cfg, doc, other, dest, stats);
    if (keepAccepted && doc.state === 'sent') Object.assign(doc, { state: 'pending', accepted: acc });   // accepted in SIROO: it moves now
  }
  await doc.save();
  if (doc.state === 'sent') await settleSent(doc);
  if (['pending', 'partial'].includes(doc.state)) await applyInvDoc(cfg, doc);
  if (active && !force) stats[kind === 'purchase' ? 'purchases' : kind === 'wastage' ? 'wastage' : 'transfers']++;
}

// Several connections of one outlet can use the same Petpooja outlet (e.g. one
// token per bar, same menu sharing code). Its purchases, transfers and wastage
// are ONE set of documents for the outlet's one Stock Room, so exactly one of
// those connections takes them: a whole-outlet connection if there is one,
// else the oldest. The others still get their own bills and recipes.
async function invSiblings(cfg, { activeOnly = true } = {}) {
  if (!cfg.menuSharingCode) return [cfg];
  const f = { userId: cfg.userId, siRooOutletId: cfg.siRooOutletId, menuSharingCode: cfg.menuSharingCode };
  if (activeOnly) f.active = true;
  return PosConfig.find(f).sort({ createdAt: 1 });
}
async function invOwnerOf(cfg) {
  const list = (await invSiblings(cfg)).filter(c => c.sync?.enabled !== false);
  return list.find(c => !c.locationId) || list[0] || cfg;
}

// A document's time is when Petpooja recorded it; a bare invoice date has no time,
// so on its own it is placed at noon India time, inside its own trading day.
function docWhen(raw) {
  const invoiceDay = ymdOf(raw.invoice_date) || ymdOf(String(raw.invoice_date || '').split(/[-/]/).reverse().join('-')) || undefined;
  const at = raw.created_on ? petpoojaOrderDate({ created_on: raw.created_on }) : null;
  return { invoiceDay, docDate: at && !isNaN(at) ? at : invoiceDay ? new Date(`${invoiceDay}T12:00:00+05:30`) : undefined };
}

async function syncDocs(cfg, kind, stats, backfillFrom) {
  const run = recheckALS.getStore();
  const startFrom = run ? run.from : cfg.sync?.purchasesFrom || cfg.createdAt || new Date();
  // normally the last 3 days; a backfill reads from the day asked (at most 92 days back)
  const fromDay = new Date(Math.max(new Date(startFrom).getTime(), Date.now() - (backfillFrom || run ? 92 : 3) * 86400000));
  let refId = '', pages = 0;
  for (;;) {
    const data = kind === 'purchase'
      ? await petpoojaCall('get_purchase', { menuSharingCode: cfg.menuSharingCode, from_date: istDmy(fromDay), to_date: istDmy(new Date()), refId })
      : await petpoojaCall('get_sales', { menuSharingCode: cfg.menuSharingCode, from_date: istDmy(fromDay), to_date: istDmy(new Date()), refId, slType: kind });
    const list = Array.isArray(kind === 'purchase' ? data.purchases : data.sales) ? (kind === 'purchase' ? data.purchases : data.sales) : [];
    for (const raw of list) {
      // documents dated before the connection started are opening stock, not new purchases
      const when = raw.created_on ? petpoojaOrderDate({ created_on: raw.created_on }) : null;
      if (when && when < new Date(startFrom) - 60000) continue;
      await upsertInvDoc(cfg, kind, raw, stats);
    }
    if (list.length < 50 || ++pages > 40) break;
    const last = kind === 'purchase' ? list[list.length - 1]?.purchase_id : list[list.length - 1]?.sale_id;
    if (!last || String(last) === refId) break;
    refId = String(last);
  }
}

// Things that were waiting (a link, a recipe, a raw material link, an area or
// a destination) are applied as soon as they can be. A line from before the
// bottle's last count goes into that count's comparison.
async function reapplyPending(cfg, { since } = {}) {
  const fresh = await PosConfig.findById(cfg._id);
  if (!fresh || rechecking.has(String(fresh.siRooOutletId))) return;
  if (fresh.setup) return;
  const from = since || new Date(Math.max(Date.now() - 14 * 86400000, +(fresh.liveFrom || 0)));
  const waiting = await PosSale.find({ posConfigId: fresh._id, mapped: false, reversed: { $ne: true }, preLive: { $ne: true }, soldAt: { $gte: from } }).sort({ soldAt: 1 }).limit(5000);
  if (!waiting.length) return;
  const ctx = await pourCtx(fresh, waiting);
  const done = new Map();
  for (const s of waiting) {
    const plan = await planFor(fresh, s, ctx);
    if (!plan?.parts) continue;
    const r = await pourSale(fresh, s, plan, ctx, { late: true }).catch(e => { console.error('[POS] late pour', e.message); return null; });
    if (r?.applied) done.set(`${s.kind}:${s.posItemId}`, { kind: s.kind, posItemId: s.posItemId });
  }
  if (done.size) await PosUnmapped.deleteMany({ posConfigId: fresh._id, $or: [...done.values()] }).catch(() => {});
}

// ── Auto-mapping (close names) ───────────────────────────────────────────────
// Petpooja raw materials ("Bombay Sapphire 750 Ml") are linked to the customer's
// bottles, so Petpooja's own recipes give the ML. Menu items without a recipe
// are mapped when the bill itself says the serve ("… 60 ml", "… Bottle", beer by
// the bottle). Clear matches only; anything less sure is left as a suggestion.
const AUTO_MIN = 0.9, AUTO_GAP = 0.1, SUGGEST_MIN = 0.6;
// The ML one billed unit pours, read from the variation or the item name; a
// spirit with no size is one peg. cfg gives the outlet's peg / glass / taster.
function serveFromName(name, product, cfg = {}) {
  const n = String(name || '').toLowerCase();
  const size = Number(product?.bottleSizeMl || 0);
  const said = (ml, text) => ({ ml: Math.round(ml), from: `"${text.trim()}" in the item name` });
  let m = n.match(/(\d+(?:\.\d+)?)\s*(?:ml|mls)\b/);
  if (m) return said(Number(m[1]), m[0]);
  m = n.match(/(\d+(?:\.\d+)?)\s*cl\b/);
  if (m) return said(Number(m[1]) * 10, m[0]);
  m = n.match(/(\d+(?:\.\d+)?)\s*(?:l|lt|ltr|litre|liter)\b/);
  if (m) return said(Number(m[1]) * 1000, m[0]);
  m = n.match(/\b(30|45|60|90|180)\s*$/);                     // "Sky Vodka 30"
  if (m && Number(m[1]) !== size) return said(Number(m[1]), m[0]);
  if (/\btaster\b/.test(n)) return cfg.tasterMl > 0 ? { ml: cfg.tasterMl, from: 'the outlet\'s taster size' } : null;
  if (/\b(gls|glass)\b/.test(n)) return cfg.glassMl > 0 ? { ml: cfg.glassMl, from: 'the outlet\'s glass size' } : null;
  if (!size) return null;
  if (/\b(bottle|btl|full)\b/.test(n)) return { ml: size, from: 'a full bottle ("bottle" in the item name)' };
  if (/\bhalf\b/.test(n) && size >= 700) return { ml: Math.round(size / 2), from: 'half a bottle ("half" in the item name)' };
  if (/beer|beverage|soft|water|soda|juice|energy|mixer/i.test(product?.category || '') || size <= 400) return { ml: size, from: 'sold by the bottle / can' };
  if (/wine|champagne|sparkling/i.test(product?.category || '')) return null;          // glass or bottle — the name has to say
  return cfg.pegMl !== 0 ? { ml: cfg.pegMl || 30, from: `one peg (${cfg.pegMl || 30} ML)` } : null;
}
// Best bottle for a name: { item, score, gap, sure } — sizes of one brand are
// told apart by the size in the name (or given), the outlet, or which one is in stock
function pickBottle(index, name, { outletId, inStock, size } = {}) {
  const sp = splitSize(name);
  const hits = index(sp.size ? sp.base : name);
  if (!hits.length) return null;
  const best = hits[0];
  const brand = normName(best.item.name);
  let pool = hits.filter(h => normName(h.item.name) === brand);
  const rivals = hits.filter(h => normName(h.item.name) !== brand);
  const gap = rivals.length ? best.score - rivals[0].score : 1;
  if (outletId) { const here = pool.filter(h => !(h.item.outletIds || []).length || h.item.outletIds.some(id => String(id) === String(outletId))); if (here.length) pool = here; }
  let why = '';
  // a size that is one of the bottle sizes picks that bottle; any other size
  // ("… 60 ML") is the serve, not the bottle
  for (const want of [sp.size, size]) {
    const sized = want ? pool.filter(h => Math.abs(Number(h.item.bottleSizeMl) - want) < 1) : [];
    if (sized.length) { pool = sized; break; }
  }
  if (pool.length > 1 && inStock) {
    const has = pool.filter(h => inStock.has(String(h.item._id)));
    if (has.length === 1) pool = has; else why = `${best.item.name} comes in ${pool.map(h => h.item.bottleSizeMl + ' ML').join(' and ')}`;
  }
  return { item: pool[0].item, score: best.score, gap, sure: pool.length === 1, why };
}
const sureMatch = p => p && p.score >= AUTO_MIN && p.gap >= AUTO_GAP && p.sure;
// bottles that have stock at a bar (to tell two sizes of one brand apart)
async function stockedAt(userId, outletId, locationId) {
  if (!locationId) return null;
  const rows = await Stock.find({ userId, outletId, locationId, $or: [{ fullBottles: { $gt: 0 } }, { openMl: { $gt: 0 } }] }).select('productId').lean();
  return new Set(rows.map(r => String(r.productId)));
}

const autoMapRunning = new Set(), autoMapTimers = new Map();
function scheduleAutoMap(userId, delayMs = 15000) {
  const k = String(userId);
  if (autoMapTimers.has(k)) return;
  autoMapTimers.set(k, setTimeout(() => {
    autoMapTimers.delete(k);
    autoMapUser(userId).catch(e => console.error('[auto-map]', e.message));
  }, delayMs));
}
async function autoMapUser(userId, { reapply = true } = {}) {
  const k = String(userId);
  if (autoMapRunning.has(k)) return { skipped: true };
  autoMapRunning.add(k);
  const stats = { rawLinked: 0, itemsMapped: 0, suggestions: 0, linked: [], mapped: [] };
  try {
    const cfgs = await PosConfig.find({ userId, active: true, posName: { $ne: 'upload' } });
    if (!cfgs.length) return stats;
    const [products, beers] = await Promise.all([
      UserProduct.find({ userId, active: { $ne: false } }).select('name category bottleSizeMl outletIds').lean(),
      DraftBeer.find({ userId, active: { $ne: false } }).select('name').lean(),
    ]);
    if (!products.length && !beers.length) return stats;
    const index = nameIndex(products), beerIndex = nameIndex(beers);
    const now = new Date();

    // 1. Petpooja raw materials → bottles / kegs (recipes then pour with Petpooja's ML)
    const raws = await PosRawMaterial.find({ userId, ignored: { $ne: true }, bottleId: null, kegBeerId: null, pbRecipeId: null }).limit(2000);
    const linkedKeys = [];
    for (const rm of raws) {
      const isKeg = /\bkegs?\b/i.test(`${rm.name} ${rm.purchaseUnit || ''}`);
      const keg = isKeg ? beerIndex(splitSize(rm.name.replace(/\bkegs?\b/gi, ' ')).base)[0] : null;
      if (keg && keg.score >= AUTO_MIN) {
        rm.kegBeerId = keg.item._id; rm.autoLinked = true; rm.suggest = undefined;
        await rm.save(); linkedKeys.push(rm.key); stats.rawLinked++; stats.linked.push(`${rm.name} → ${keg.item.name} (keg)`); continue;
      }
      const pick = isKeg ? null : pickBottle(index, rm.name, { size: rm.convQty });
      if (!pick || pick.score < SUGGEST_MIN) { if (rm.suggest?.bottleId) { rm.suggest = undefined; await rm.save(); } continue; }
      if (sureMatch(pick)) {
        rm.bottleId = pick.item._id; rm.autoLinked = true; rm.suggest = undefined;
        await rm.save(); linkedKeys.push(rm.key); stats.rawLinked++; stats.linked.push(`${rm.name} → ${pick.item.name}`);
      } else {
        rm.suggest = { bottleId: pick.item._id, name: pick.item.name, sizeMl: pick.item.bottleSizeMl, score: pick.score, at: now };
        await rm.save(); stats.suggestions++;
      }
    }
    for (const key of linkedKeys) await refreshDrinksForRawKey(userId, key).catch(() => {});

    // 2. Menu items in To Do that have no Petpooja recipe
    const touched = new Set(linkedKeys.length ? cfgs.map(c => String(c._id)) : []);
    for (const cfg of cfgs) {
      const items = await PosUnmapped.find({ posConfigId: cfg._id, kind: 'item', ignored: { $ne: true } }).limit(1000);
      if (!items.length) continue;
      const outlet = await cachedOutlet(cfg.siRooOutletId);
      const locId = await autoBarId(cfg);
      const bar = locId ? (outlet?.bars || []).find(b => String(b._id) === String(locId)) : null;
      const ids = items.map(i => i.posItemId);
      const [maps, recs, inStock] = await Promise.all([
        MenuMapping.find({ posConfigId: cfg._id, kind: 'item', posItemId: { $in: ids } }).select('posItemId').lean(),
        PosRecipe.find({ posConfigId: cfg._id, posItemId: { $in: ids } }).select('posItemId').lean(),
        stockedAt(userId, cfg.siRooOutletId, locId),
      ]);
      const skip = new Set([...maps, ...recs].map(x => x.posItemId));
      for (const it of items) {
        if (skip.has(it.posItemId)) continue;
        const pick = pickBottle(index, it.posItemName, { outletId: cfg.siRooOutletId, inStock });
        if (!pick || pick.score < SUGGEST_MIN) { if (it.suggest?.bottleId) { it.suggest = undefined; await it.save(); } continue; }
        // the bill has to say the serve for a link nobody checks; a peg is only a suggestion
        const serve = serveFromName(it.posItemName, pick.item, cfg);
        const said = serve && !/^one peg/.test(serve.from);
        if (sureMatch(pick) && said && bar && !cfg.setup) {
          await MenuMapping.findOneAndUpdate({ posConfigId: cfg._id, kind: 'item', posItemId: it.posItemId }, {
            userId, posConfigId: cfg._id, kind: 'item', posItemId: it.posItemId, posItemName: it.posItemName, posCategory: it.posCategory,
            locationId: String(bar._id), locationName: bar.name, targetType: 'bottle', bottleId: pick.item._id, pbRecipeId: null, kegBeerId: null,
            mlPerServe: serve.ml, active: true, auto: true, notes: `Auto-mapped by close name · ML from ${serve.from}`,
          }, { upsert: true, setDefaultsOnInsert: true });
          it.suggest = undefined; await it.save();
          touched.add(String(cfg._id)); stats.itemsMapped++; stats.mapped.push(`${it.posItemName} → ${pick.item.name} (${serve.ml} ml)`);
        } else {
          const why = !sureMatch(pick) ? (pick.why || (pick.score < AUTO_MIN ? 'name is close, not exact' : 'two bottles are equally close'))
            : !serve ? 'the bill doesn\'t say how many ML — give it, or the POS recipe will (after the next sync)'
            : !said ? 'check the ML per serve' : !bar ? 'choose the bar it pours at' : 'connection in setup';
          it.suggest = { bottleId: pick.item._id, name: pick.item.name, sizeMl: pick.item.bottleSizeMl,
                         ml: serve?.ml, mlFrom: serve?.from, score: pick.score, why, at: now };
          await it.save(); stats.suggestions++;
        }
      }
    }
    if (reapply) for (const cfg of cfgs) if (touched.has(String(cfg._id))) await reapplyPending(cfg).catch(() => {});
    stats.touched = [...touched];
    if (stats.rawLinked || stats.itemsMapped) console.log(`[auto-map] ${userId}: ${stats.rawLinked} raw material(s) linked, ${stats.itemsMapped} item(s) mapped`);
    return stats;
  } finally { autoMapRunning.delete(k); }
}

// One sync: recipes and bill corrections from Petpooja's sales data (billing
// connections), purchases / transfers / wastage (the connection that owns them).
// from = backfill purchases and transfers from that day; days = sales days to read.
const syncRunning = new Set();
async function syncPetpooja(cfg, { from, days } = {}) {
  if (syncRunning.has(String(cfg._id))) return { skipped: true, message: 'A sync is already running' };
  if (!petpoojaReady()) return { ok: false, message: 'POS API keys are not set on the server (PETPOOJA_APP_KEY / PETPOOJA_APP_SECRET / PETPOOJA_ACCESS_TOKEN)' };
  if (!cfg.menuSharingCode) return { ok: false, message: 'Enter this outlet\'s POS menu sharing code first' };
  syncRunning.add(String(cfg._id));
  const stats = { orders: 0, recipesNew: 0, recipesChanged: 0, corrected: 0, purchases: 0, transfers: 0, wastage: 0, edited: 0, accepted: 0, items: new Set() };
  const errors = [];
  try {
    if (!cfg.storeOnly) {
      const run = await consumptionRun(cfg);
      const n = Math.min(60, Math.max(2, Number(days) || 2));
      for (let d = n - 1; d >= 0; d--)
        await syncConsumption(cfg, new Date(Date.now() - d * 86400000), stats, run).catch(e => errors.push(e.message));
      await finishConsumption(cfg, run, stats).catch(e => errors.push(e.message));
    }
    // Update 24.13: purchases, transfers and wastage are no longer read from the POS
    // (stock moves only through SIROO). What was already moved stays.
    const am = await autoMapUser(cfg.userId, { reapply: false }).catch(() => null);
    if (am && !am.skipped) { stats.autoLinked = am.rawLinked; stats.autoMapped = am.itemsMapped; }
    await bindMenuIds(cfg).catch(() => {});
    await reapplyPending(cfg);
  } finally { syncRunning.delete(String(cfg._id)); }
  const now = new Date();
  await PosConfig.updateOne({ _id: cfg._id }, { $set: {
    'sync.lastRunAt': now, ...(errors.length ? {} : { 'sync.lastOkAt': now }), 'sync.lastError': errors.join(' · ').slice(0, 500),
    'sync.counts': { purchases: stats.purchases, transfers: stats.transfers, wastage: stats.wastage, recipes: stats.recipesNew + stats.recipesChanged, orders: stats.orders, corrected: stats.corrected },
  } });
  const { items, ...rest } = stats;
  return { ok: !errors.length, message: errors.length ? errors.join(' · ') : 'Synced', ...rest };
}

let syncTimer = null;
function startPetpoojaSync() {
  const minutes = Math.max(1, Number(process.env.POS_SYNC_MINUTES) || 5);
  if (syncTimer) return;
  syncTimer = setInterval(async () => {
    if (!petpoojaReady()) return;
    const cfgs = await PosConfig.find({ active: true, menuSharingCode: { $nin: [null, ''] }, 'sync.enabled': { $ne: false } }).catch(() => []);
    for (const cfg of cfgs) await syncPetpooja(cfg).catch(e => console.error('[POS sync]', cfg._id, e.message));
  }, minutes * 60000);
  syncTimer.unref?.();
  console.log(`[POS] POS sync every ${minutes} min ${petpoojaReady() ? '' : '(API keys not set — sync is off)'}`);
}

// Bills arrive by webhook; purchases, transfers and recipes are pulled on a timer.
// Update 24, once per connection: its menu list starts from what SIROO already
// knows (links, Petpooja recipes, To Do items and the items billed lately).
async function seedMenu(cfg) {
  if (await PosMenuItem.exists({ posConfigId: cfg._id })) return;
  const f = { posConfigId: cfg._id };
  const [maps, recs, inbox, sold] = await Promise.all([
    MenuMapping.find(f).select('kind posItemId posItemName posCategory').lean(),
    PosRecipe.find(f).select('posItemId posItemName posCategory posGroup').lean(),
    PosUnmapped.find(f).select('kind posItemId posItemName posCategory posGroup lastPrice ignored').lean(),
    PosSale.aggregate([{ $match: { ...f, soldAt: { $gte: new Date(Date.now() - 90 * 86400000) } } }, { $sort: { soldAt: 1 } },
      { $group: { _id: { kind: '$kind', id: '$posItemId' }, name: { $last: '$posItemName' }, category: { $last: '$posCategory' }, group: { $last: '$posGroup' },
                  price: { $last: '$unitPrice' }, n: { $sum: 1 }, last: { $max: '$soldAt' } } }]),
  ]);
  const rows = new Map();
  const put = (kind, id, x) => { if (!id) return; const k = `${kind || 'item'}:${id}`; rows.set(k, { ...(rows.get(k) || {}), ...compact(x), kind: kind || 'item', posItemId: id }); };
  for (const x of sold) put(x._id.kind, x._id.id, { name: x.name, category: x.category, group: x.group, price: x.price, timesSold: x.n, lastSoldAt: x.last });
  for (const x of inbox) put(x.kind, x.posItemId, { name: x.posItemName, category: x.posCategory, group: x.posGroup, price: x.lastPrice, ignored: x.ignored || undefined });
  for (const x of recs) put('item', x.posItemId, { name: x.posItemName, category: x.posCategory, group: x.posGroup });
  for (const x of maps) put(x.kind, x.posItemId, { name: x.posItemName, category: x.posCategory });
  const docs = [...rows.values()].filter(r => r.name).map(r => ({ ...r, userId: cfg.userId, posConfigId: cfg._id, nameKey: menuKey(...String(r.name).split(' · ')) }));
  if (docs.length) await PosMenuItem.insertMany(docs, { ordered: false }).catch(() => {});
}

async function loadPosAdapters() {
  await recoverRechecks().catch(e => console.error('[recheck] recover', e.message));
  // Update 24.9, once per connection, a minute after start (never slows the start)
  setTimeout(async () => {
    for (const c of await PosConfig.find({ active: true, posName: { $ne: 'upload' }, storeOnly: { $ne: true }, recipeRepairAt: null }).catch(() => []))
      await repairLearnedRecipes(c).catch(e => console.error('[pos] recipe repair', e.message));
  }, Number(process.env.RECIPE_REPAIR_DELAY_MS || 60000));
  for await (const d of PosInvDoc.find({ $expr: { $and: [{ $eq: [{ $hour: '$docDate' }, 0] }, { $eq: [{ $minute: '$docDate' }, 0] }, { $eq: [{ $second: '$docDate' }, 0] }] } })
    .select('raw.created_on raw.invoice_date docDate').lean().cursor()) {
    const w = docWhen(d.raw || {});
    // saved before Update 24 (no Petpooja document kept): its invoice day at noon
    if (!w.docDate) Object.assign(w, { invoiceDay: d.docDate.toISOString().slice(0, 10), docDate: new Date(d.docDate.getTime() + 6.5 * 3600000) });
    await PosInvDoc.updateOne({ _id: d._id }, { $set: w }).catch(() => {});
  }
  // reconciliations used to be dated at the server's midnight (00:00 UTC on Render, or IST midnight):
  // move them to 6 AM IST of the same day, the start of the trading day they now belong to
  await Reconciliation.collection.updateMany(
    { $expr: { $or: [{ $and: [{ $eq: [{ $hour: '$date' }, 0] }, { $eq: [{ $minute: '$date' }, 0] }] },
                     { $and: [{ $eq: [{ $hour: '$date' }, 18] }, { $eq: [{ $minute: '$date' }, 30] }] }] } },
    [{ $set: { date: { $add: ['$date', { $cond: [{ $eq: [{ $hour: '$date' }, 0] }, 30 * 60000, 6 * 3600000] }] } } }]).catch(e => console.error('[POS] reconciliation dates', e.message));
  // Update 24: every customer has a SIROO admin ID, every connection a menu list
  for (const u of await User.find({ 'support.loginId': { $in: [null, ''] } }).select('brandName support').catch(() => [])) await ensureSupportId(u).catch(() => {});
  for (const cfg of await PosConfig.find({ posName: { $ne: 'upload' }, storeOnly: { $ne: true } }).select('userId').catch(() => [])) await seedMenu(cfg).catch(e => console.error('[POS] menu', e.message));
  const n = await PosConfig.countDocuments({ active: true }).catch(() => 0);
  console.log(`[POS] ${n} active connection(s) — bills arrive on /api/pos/webhook (one address, a token per connection)`);
  startPetpoojaSync();
}

// ── Beer (Update 24.13) ─────────────────────────────────────────────────────
// "Draught Beer" is the category of beers on tap (kegs) only. Bottled / canned
// beer ("Beer") is counted and shown in bottles, not ML.
const DRAUGHT = 'Draught Beer';
const isDraught = c => String(c || '').trim().toLowerCase() === 'draught beer';
const isBottleBeer = c => !isDraught(c) && /\bbeers?\b/i.test(String(c || ''));
// Beers already on a keg list move to Draught Beer; a master bottle that is also
// someone's bottled beer stays where it is (only the keg list's copy moves).
// Old stock corrections that kept their drop as consumption are cleaned once.
async function beerAndCorrectionFixes() {
  const meta = mongoose.connection.db.collection('siroo_meta'), key = 'fix-24.13';
  if (await meta.findOne({ _id: key })) return;                        // done once
  await DraftBeer.updateMany({ category: { $ne: DRAUGHT } }, { $set: { category: DRAUGHT } });
  await Keg.updateMany({ category: { $ne: DRAUGHT } }, { $set: { category: DRAUGHT } });
  const masters = await DraftBeer.distinct('masterBottleId', { masterBottleId: { $ne: null } });
  if (masters.length) {
    const bottled = new Set((await UserProduct.distinct('masterBottleId', { masterBottleId: { $in: masters } })).map(String));
    const move = masters.filter(id => !bottled.has(String(id)));
    if (move.length) await MasterBottle.updateMany({ _id: { $in: move }, category: { $ne: DRAUGHT } }, { $set: { category: DRAUGHT } });
  }
  const size = { $max: [1, { $ifNull: ['$bottleSizeMl', 750] }] };
  const level = (f, o) => ({ $add: [{ $ifNull: [`$${o}`, 0] }, { $multiply: [{ $ifNull: [`$${f}`, 0] }, size] }] });
  await InventoryLog.collection.updateMany({ type: { $in: NOT_CONSUMPTION }, $or: [{ consumedMl: { $gt: 0 } }, { totalSell: { $gt: 0 } }] }, [{ $set: {
    adjustmentMl: { $ifNull: ['$adjustmentMl', { $round: [{ $subtract: [level('closingFullBottles', 'closingOpenMl'), level('openingFullBottles', 'openingOpenMl')] }, 0] }] },
    consumedMl: 0, consumedBottles: 0, totalSell: 0 } }]);
  await meta.insertOne({ _id: key, at: new Date() });
}

async function seedSpiritCategories() {
  const defaults = [
    { name: 'Whisky',  gramToMlRatio: 0.93, description: 'Scotch, Bourbon, Irish, Japanese' },
    { name: 'Vodka',   gramToMlRatio: 0.91, description: 'All vodka spirits' },
    { name: 'Rum',     gramToMlRatio: 0.94, description: 'White, dark, spiced rum' },
    { name: 'Gin',     gramToMlRatio: 0.92, description: 'London dry, contemporary gin' },
    { name: 'Tequila', gramToMlRatio: 0.93, description: 'Blanco, reposado, anejo' },
    { name: 'Cognac',  gramToMlRatio: 0.94, description: 'VS, VSOP, XO cognac' },
    { name: 'Beer',    gramToMlRatio: 1.00, description: 'Lager, ale, stout' },
    { name: 'Wine',    gramToMlRatio: 0.99, description: 'Red, white, rose wine' },
    { name: DRAUGHT,   gramToMlRatio: 1.00, description: 'Beer on tap — kegs only' },
  ];
  for (const d of defaults) {
    await SpiritCategory.updateOne({ name: d.name }, { $setOnInsert: d }, { upsert: true }).catch(() => {});
  }
  console.log('Spirit categories seeded');
}

// Early versions created 9 sample bottles (made-up barcodes 890100000001–009) on
// every start, so deleted ones came back. They are no longer created; any still
// there and not used by a customer are removed.
async function removeSampleBottles() {
  const codes = Array.from({ length: 9 }, (_, i) => `89010000000${i + 1}`);
  const samples = await MasterBottle.find({ barcode: { $in: codes } }).select('_id name').lean();
  for (const b of samples) {
    if (await UserProduct.exists({ masterBottleId: b._id })) continue;
    await MasterBottle.deleteOne({ _id: b._id });
    await BottlePhoto.deleteOne({ masterBottleId: b._id }).catch(() => {});
    console.log('Removed old sample bottle:', b.name);
  }
}

// ── Master bottle → customers' products ─────────────────────────────────────
// A customer's product keeps its own copy of the name, category, size and
// barcode. When admin changes the master bottle, every copy is updated in one
// write right then — nothing is checked at login, so login stays fast.
const MASTER_COPY_FIELDS = ['name', 'category', 'bottleSizeMl', 'barcode', 'altBarcodes'];
async function pushMasterToProducts(master, before) {
  if (!master) return 0;
  const set = {};
  for (const f of MASTER_COPY_FIELDS) set[f] = f === 'altBarcodes' ? (master.altBarcodes || []) : master[f];
  const r = await UserProduct.updateMany({ masterBottleId: master._id }, { $set: set }).catch(() => null);
  // a new size changes the empty-glass weight worked out from the full weight
  if (before && Number(before.bottleSizeMl) !== Number(master.bottleSizeMl)) await refreshEmptyWeights(master._id);
  return r?.modifiedCount ?? r?.nModified ?? 0;
}
async function refreshEmptyWeights(masterId, onlyIds) {
  const filter = { masterBottleId: masterId, emptyWeightManual: { $ne: true } };
  if (onlyIds) filter._id = { $in: onlyIds };
  for (const p of await UserProduct.find(filter)) {
    const { density } = await densityInfo(p);
    const empty = emptyWeightFor(p, density);
    if (empty > 0 && empty !== p.emptyBottleWeightG) { p.emptyBottleWeightG = empty; await p.save(); }
  }
}
// Once after each start (in the background): products whose copy drifted from
// their master bottle (changed before this was automatic) are brought in line.
async function catchUpProductsWithMasters() {
  const masters = await MasterBottle.find({}).select(MASTER_COPY_FIELDS.join(' ')).lean();
  const byId = new Map(masters.map(m => [String(m._id), m]));
  const products = await UserProduct.find({}).select(['masterBottleId', ...MASTER_COPY_FIELDS].join(' ')).lean();
  const ops = [], resized = new Map();
  const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  for (const p of products) {
    const m = byId.get(String(p.masterBottleId));
    if (!m) continue;
    const set = {};
    for (const f of MASTER_COPY_FIELDS) {
      const want = f === 'altBarcodes' ? (m.altBarcodes || []) : m[f];
      const have = f === 'altBarcodes' ? (p.altBarcodes || []) : p[f];
      if (want !== undefined && !same(want, have)) set[f] = want;
    }
    if (!Object.keys(set).length) continue;
    ops.push({ updateOne: { filter: { _id: p._id }, update: { $set: set } } });
    if (set.bottleSizeMl !== undefined) resized.set(String(m._id), [...(resized.get(String(m._id)) || []), p._id]);
  }
  for (let i = 0; i < ops.length; i += 500) await UserProduct.bulkWrite(ops.slice(i, i + 500), { ordered: false }).catch(e => console.error('[master sync]', e.message));
  for (const [mid, ids] of resized) await refreshEmptyWeights(mid, ids).catch(() => {});
  if (ops.length) { console.log(`Products brought in line with master bottles: ${ops.length}`); }
}

// ─── Routes ─────────────────────────────────────────────────────────────────

app.get('/', (_, res) => res.json({ name: 'SIROO API', status: 'running' }));
app.get('/api/health', (_, res) => res.json({ ok: true, time: now() }));

// ── Spirit Categories ──────────────────────────────────────────────────────
app.get('/api/admin/categories', adminMiddleware, async (req, res) => {
  res.json(await SpiritCategory.find().sort({ name: 1 }));
});

app.get('/api/categories', async (req, res) => {
  res.json(await SpiritCategory.find().sort({ name: 1 }));
});

app.post('/api/admin/categories', adminMiddleware, async (req, res) => {
  try {
    const { name, gramToMlRatio, description, perBrandDensity } = req.body;
    if (!name || !gramToMlRatio) return res.status(400).json({ error: 'Name and gram:ml ratio are required' });
    const ratio = Number(gramToMlRatio);
    if (ratio <= 0 || ratio > 2) return res.status(400).json({ error: 'Ratio must be between 0.1 and 2.0' });
    const cat = await SpiritCategory.findOneAndUpdate(
      { name: exactCi(name) },
      { name, gramToMlRatio: ratio, description,
        perBrandDensity: perBrandDensity === undefined ? /liqu?eur/i.test(name) : Boolean(perBrandDensity) },
      { upsert: true, new: true }
    );
    res.json(cat);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/admin/categories/:id', adminMiddleware, async (req, res) => {
  try {
    const { name, gramToMlRatio, description, perBrandDensity } = req.body;
    const ratio = Number(gramToMlRatio);
    if (!(ratio > 0 && ratio <= 2)) return res.status(400).json({ error: 'Ratio must be between 0.1 and 2.0' });
    const cat = await SpiritCategory.findByIdAndUpdate(
      req.params.id,
      { name, gramToMlRatio: ratio, description, perBrandDensity: Boolean(perBrandDensity) },
      { new: true }
    );
    res.json(cat);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/categories/:id', adminMiddleware, async (req, res) => {
  await SpiritCategory.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
});

// ── Admin Auth ──────────────────────────────────────────────────────────────
app.post('/api/admin/login', adminLoginLimit, async (req, res) => {
  const { email, password } = req.body;
  if (typeof email !== 'string' || typeof password !== 'string' || !email || !password)
    return res.status(400).json({ error: 'Email and password required' });
  // Both checks always run, so the response time says nothing about which was wrong
  const emailOk = safeEqual(email.trim().toLowerCase(), ADMIN_EMAIL.toLowerCase());
  const passOk  = safeEqual(password, ADMIN_PASSWORD);
  if (!emailOk || !passOk) {
    console.warn(`[security] failed admin login from ${req.ip} at ${new Date().toISOString()}`);
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  console.log(`[security] admin login from ${req.ip} at ${new Date().toISOString()}`);
  const token = signToken({ role: 'admin', email: ADMIN_EMAIL }, '12h');
  res.json({ token, admin: { email: ADMIN_EMAIL, name: 'SIROO Admin' } });
});

// ── User Auth ───────────────────────────────────────────────────────────────
app.post('/api/auth/login', loginLimitIp, loginLimitAccount, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password)
      return res.status(400).json({ error: 'Email and password required' });
    if (password.length > 200) return res.status(400).json({ error: 'Invalid login or password' });
    const user = await User.findOne({ email: email.trim().toLowerCase() });

    // SIROO admin ID ("siroo.<brand>"): signs in as the owner of that account
    if (!user && /^siroo\./i.test(email.trim())) {
      const owner = await User.findOne({ 'support.loginId': email.trim().toLowerCase() });
      if (!owner?.support?.passwordHash || !(await bcrypt.compare(password, owner.support.passwordHash))) return res.status(401).json({ error: 'Invalid login or password' });
      if (owner.status === 'Blocked') return res.status(403).json({ error: 'Account blocked. Contact SIROO support.' });
      if (new Date(owner.subscriptionEnds) < new Date()) return res.status(403).json({ error: 'Subscription expired. Contact SIROO to renew.', subscriptionExpired: true });
      await User.updateOne({ _id: owner._id }, { $set: { 'support.lastLoginAt': new Date() } });
      return res.json({
        token: signToken({ role: 'user', userId: owner._id.toString(), brandName: owner.brandName, sa: true }),
        user: { id: owner._id, brandName: owner.brandName, ownerName: 'SIROO', email: owner.email, subscriptionEnds: owner.subscriptionEnds,
          isSubUser: false, sections: SECTION_KEYS, outletAccess: [], financialAccess: true, varianceAccess: true, editAccess: true },
      });
    }

    // Not an owner — try sub-users, who sign in with a username rather than an email
    if (!user) {
      const sub = await SubUser.findOne({ username: exactCi(email) });
      if (!sub || !sub.passwordHash) return res.status(401).json({ error: 'Invalid login or password' });
      if (!(await bcrypt.compare(password, sub.passwordHash))) return res.status(401).json({ error: 'Invalid login or password' });
      if (sub.status !== 'Active') return res.status(403).json({ error: 'This account has been disabled by your manager.' });

      const owner = await User.findById(sub.userId);
      if (!owner) return res.status(401).json({ error: 'Parent account not found' });
      if (owner.status === 'Blocked') return res.status(403).json({ error: 'Account blocked. Contact SIROO support.' });
      if (new Date(owner.subscriptionEnds) < new Date()) {
        return res.status(403).json({ error: 'Subscription expired. Contact SIROO to renew.', subscriptionExpired: true });
      }

      sub.lastLoginAt = new Date(); sub.lastActive = 'Just now';
      await sub.save();

      const token = signToken({
        role: 'subuser',
        userId: owner._id.toString(),          // acts inside the owner's data
        subUserId: sub._id.toString(),
        sections: sub.sections || [],
        outletAccess: (sub.outletAccess || []).map(String),
        financialAccess: Boolean(sub.financialAccess),
        brandName: owner.brandName,
      });
      return res.json({
        token,
        user: {
          id: owner._id, brandName: owner.brandName, ownerName: sub.name,
          email: sub.email || sub.username, subscriptionEnds: owner.subscriptionEnds,
          isSubUser: true, designation: sub.designation,
          sections: sub.sections || [],
          outletAccess: (sub.outletAccess || []).map(String),
          financialAccess: Boolean(sub.financialAccess),
          varianceAccess: Boolean(sub.varianceAccess),
          editAccess: Boolean(sub.editAccess),
        },
      });
    }

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match) return res.status(401).json({ error: 'Invalid email or password' });
    if (user.status === 'Blocked') return res.status(403).json({ error: 'Account blocked. Contact SIROO support.' });
    if (new Date(user.subscriptionEnds) < new Date()) {
      return res.status(403).json({ error: 'Subscription expired. Contact SIROO to renew.', subscriptionExpired: true });
    }
    const token = signToken({ role: 'user', userId: user._id.toString(), brandName: user.brandName });
    res.json({
      token,
      user: {
        id: user._id, brandName: user.brandName, ownerName: user.ownerName, email: user.email,
        subscriptionEnds: user.subscriptionEnds,
        isSubUser: false, sections: SECTION_KEYS, outletAccess: [], financialAccess: true, varianceAccess: true, editAccess: true,
      }
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: Users (CRUD) ─────────────────────────────────────────────────────
app.get('/api/admin/users', adminMiddleware, async (req, res) => {
  const users = await User.find().select('-passwordHash').sort({ createdAt: -1 }).lean();
  res.json(users.map(u => ({ ...u, support: { loginId: u.support?.loginId || '', hasPassword: Boolean(u.support?.passwordHash), lastLoginAt: u.support?.lastLoginAt } })));
});
// Every customer has a SIROO admin ID; this gives it one if it has none yet
async function ensureSupportId(user) {
  if (user.support?.loginId) return user.support.loginId;
  const base = `siroo.${String(user.brandName || 'customer').toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 24) || 'customer'}`;
  for (let i = 0; i < 50; i++) {
    const loginId = i ? `${base}${i + 1}` : base;
    const r = await User.updateOne({ _id: user._id, 'support.loginId': { $in: [null, ''] } }, { $set: { 'support.loginId': loginId } }).catch(() => null);
    if (r?.modifiedCount) return loginId;
    if (r) return (await User.findById(user._id).select('support.loginId').lean())?.support?.loginId;     // someone else just set it
  }
  throw new Error('Could not create a SIROO admin ID');
}
app.post('/api/admin/users/:id/support', adminMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.params.id).catch(() => null);
    if (!user) return res.status(404).json({ error: 'Customer not found' });
    const loginId = await ensureSupportId(user), { password } = req.body;
    if (password !== undefined) {
      if (String(password).length < 10) return res.status(400).json({ error: 'The SIROO admin password must be at least 10 characters' });
      await User.updateOne({ _id: user._id }, { $set: { 'support.passwordHash': await bcrypt.hash(String(password), 12), 'support.tokensValidAfter': new Date() } });
    }
    res.json({ ok: true, loginId, hasPassword: password !== undefined || Boolean(user.support?.passwordHash) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/admin/users/:id/support-log', adminMiddleware, async (req, res) => {
  res.json(await SupportLog.find({ userId: req.params.id }).sort({ at: -1 }).limit(300).lean().catch(() => []));
});

app.post('/api/admin/users', adminMiddleware, async (req, res) => {
  try {
    const { brandName, ownerName, mobile, email, password, subscriptionEnds } = req.body;
    if (!brandName || !ownerName || !email || !password || !subscriptionEnds) {
      return res.status(400).json({ error: 'Brand, owner, email, password and subscription date are required' });
    }
    if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
    const passwordHash = await bcrypt.hash(String(password), 12);
    if (/^siroo\./i.test(String(email).trim())) return res.status(400).json({ error: 'An email cannot start with "siroo."' });
    const user = await User.create({ brandName, ownerName, mobile, email: String(email).trim().toLowerCase(), passwordHash, subscriptionEnds });
    await ensureSupportId(user).catch(() => {});
    res.json({ ...user.toObject(), passwordHash: undefined, support: undefined, password });
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ error: 'Email already exists' });
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/admin/users/:id', adminMiddleware, async (req, res) => {
  try {
    const { brandName, ownerName, mobile, email, password, subscriptionEnds, status } = req.body;
    const update = { brandName, ownerName, mobile, email, subscriptionEnds, status };
    if (password) {
      if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
      update.passwordHash = await bcrypt.hash(String(password), 12);
      update.tokensValidAfter = new Date();      // signs the owner out on every device
    }
    for (const k of Object.keys(update)) if (update[k] === undefined) delete update[k];
    const user = await User.findByIdAndUpdate(req.params.id, update, { new: true }).lean();
    if (!user) return res.status(404).json({ error: 'User not found' });
    delete user.passwordHash; delete user.support;
    res.json(user);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/admin/users/:id/status', adminMiddleware, async (req, res) => {
  if (!['Active', 'Blocked'].includes(req.body?.status)) return res.status(400).json({ error: 'Status must be Active or Blocked' });
  const user = await User.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true }).lean();
  if (!user) return res.status(404).json({ error: 'User not found' });
  delete user.passwordHash; delete user.support;
  res.json(user);
});

// ── Admin: Master Bottles ───────────────────────────────────────────────────
// The list is sent WITHOUT photos (each can be ~1 MB and the list loads at
// every login). A bottle with a photo gets an imageUrl to load it on its own.
function masterOut(b) {
  if (!b) return b;
  const o = b.toObject ? b.toObject() : { ...b };
  const has = (typeof o.image === 'string' && o.image.length > 0) || Boolean(o.hasImage);
  delete o.image;
  o.hasImage = has;
  o.imageUrl = has ? `/master-bottles/${o._id}/image?v=${new Date(o.updatedAt || 0).getTime()}` : null;
  return o;
}
app.get('/api/master-bottles', async (req, res) => {
  try {
    const q = String(req.query.q || '').toLowerCase();
    const filter = q ? { $or: [{ name: containsCi(q) }, { category: containsCi(q) }] } : {};
    const bottles = await MasterBottle.find(filter).select('-image').lean();
    res.json(bottles.map(masterOut));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// One bottle photo, as an image file the browser can cache
app.get('/api/master-bottles/:id/image', async (req, res) => {
  try {
    const ph = await BottlePhoto.findOne({ masterBottleId: req.params.id }).select('image').lean().catch(() => null);
    const img = ph?.image || (await MasterBottle.findById(req.params.id).select('image').lean().catch(() => null))?.image || '';
    if (!img) return res.status(404).json({ error: 'No image' });
    if (/^https?:\/\//i.test(img)) return res.redirect(302, img);
    const m = img.match(/^data:(image\/(?:png|jpe?g|webp|gif));base64,(.+)$/i);
    if (!m) return res.status(404).json({ error: 'No image' });
    res.setHeader('Content-Type', m[1].toLowerCase().replace('jpg', 'jpeg'));
    res.setHeader('Cache-Control', 'public, max-age=604800, immutable');   // the URL changes when the photo does
    res.end(Buffer.from(m[2], 'base64'));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Bottle photos are uploaded from the admin panel as a data URL
// (data:image/png;base64,...) and kept on the master bottle itself, so they
// survive redeploys without any file storage. Old http(s) links still work.
// Master bottle density from the admin form: typed g/ML, or worked out from a
// full sealed bottle and an empty bottle. undefined = not sent, null = clear it.
function masterDensityFrom(body, sizeMl) {
  const full = Number(body.calibFullWeightG), empty = Number(body.calibEmptyWeightG);
  if (full > 0 && empty > 0) {
    if (empty >= full) throw Object.assign(new Error('The empty bottle must weigh less than the full bottle'), { status: 400 });
    const d = (full - empty) / sizeMl;
    if (!validDensity(d)) throw Object.assign(new Error(`That works out to ${round3(d)} g/ML — re-check both weights`), { status: 400 });
    return round3(d);
  }
  if (!('densityGPerMl' in body)) return undefined;
  if (body.densityGPerMl === null || body.densityGPerMl === '') return null;
  if (!validDensity(body.densityGPerMl)) throw Object.assign(new Error(`Density must be between ${DENSITY_MIN} and ${DENSITY_MAX} g per ML`), { status: 400 });
  return round3(body.densityGPerMl);
}

// Average full bottle weight from the admin form. undefined = not sent, null = clear
function avgWeightFrom(body) {
  if (!('avgFullWeightG' in body)) return undefined;
  if (body.avgFullWeightG === '' || body.avgFullWeightG === null) return null;
  const w = Number(body.avgFullWeightG);
  if (!(w > 0) || w > 10000) throw Object.assign(new Error('Average bottle weight must be a weight in grams (e.g. 1240)'), { status: 400 });
  return Math.round(w * 10) / 10;
}

// Customers who use the admin average follow a change to it (their own typed
// weights are left alone). The empty glass weight is worked out again.
async function followAdminWeight(master) {
  const w = Number(master.avgFullWeightG);
  if (!(w > 0)) return 0;
  let n = 0;
  const filter = { masterBottleId: master._id, $or: [{ fullWeightSource: 'admin' }, { 'outletWeights.source': 'admin' }] };
  for (const p of await UserProduct.find(filter)) {
    let changed = false;
    // outlets on the admin average
    p.outletWeights = (p.outletWeights || []).map(ow => {
      if (ow.source !== 'admin' || Number(ow.fullBottleWeightG) === w) return ow;
      changed = true;
      return { outletId: ow.outletId, fullBottleWeightG: w, source: 'admin' };
    });
    if (p.fullWeightSource === 'admin' && Number(p.fullBottleWeightG) !== w) { p.fullBottleWeightG = w; changed = true; }
    if (!changed) continue;
    if (!p.emptyWeightManual) {
      const { density } = await densityInfo(p);
      const empty = emptyWeightFor(p, density);
      if (empty > 0) p.emptyBottleWeightG = empty;
    }
    await p.save(); n++;
  }
  return n;
}

async function categoryNeedsDensity(name) {
  if (!name) return false;
  const cat = await SpiritCategory.findOne({ name: exactCi(name) }).select('perBrandDensity').catch(() => null);
  return Boolean(cat?.perBrandDensity);
}

const MAX_IMAGE_CHARS = 1_400_000;   // ≈1 MB image; the admin panel shrinks photos first
function cleanBottleImage(v) {
  if (v === undefined) return undefined;
  if (v === null || v === '') return '';
  const s = String(v);
  if (/^https?:\/\//i.test(s)) return s;
  if (!/^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(s))
    throw Object.assign(new Error('Upload a PNG, JPG, WEBP or GIF image'), { status: 400 });
  if (s.length > MAX_IMAGE_CHARS)
    throw Object.assign(new Error('Image is too large — please use a photo under 1 MB'), { status: 400 });
  return s;
}

app.post('/api/admin/master-bottles/:id/image', adminMiddleware, async (req, res) => {
  try {
    const image = cleanBottleImage(req.body.image ?? req.body.dataUrl);
    if (!(await MasterBottle.exists({ _id: req.params.id }))) return res.status(404).json({ error: 'Master bottle not found' });
    const bottle = await MasterBottle.findByIdAndUpdate(req.params.id, { ...(await storeBottlePhoto(req.params.id, image)), $unset: { image: 1 } }, { new: true });
    res.json(masterOut(bottle));
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// A barcode (main or other) already used by a different master bottle
async function barcodeClash(codes, selfId) {
  const variants = [...new Set(codes.filter(Boolean).flatMap(barcodeVariants))];
  if (!variants.length) return '';
  const other = await MasterBottle.findOne({ _id: { $ne: selfId || null }, $or: [{ barcode: { $in: variants } }, { altBarcodes: { $in: variants } }] })
    .select('name bottleSizeMl barcode altBarcodes').lean();
  if (!other) return '';
  const mine = new Set(codes.filter(Boolean).map(barcodeKey));
  const hit = [other.barcode, ...(other.altBarcodes || [])].find(b => mine.has(barcodeKey(b))) || other.barcode;
  return `Barcode ${hit} is already on ${other.name} (${other.bottleSizeMl} ML)`;
}
app.post('/api/admin/master-bottles', adminMiddleware, async (req, res) => {
  try {
    const { name, category, bottleSizeMl, barcode } = req.body;
    let image;
    try { image = cleanBottleImage(req.body.image); }
    catch (err) { return res.status(400).json({ error: err.message }); }
    if (!name || !category || !bottleSizeMl || !barcode) {
      return res.status(400).json({ error: 'Name, category, bottle size and barcode are required' });
    }
    let density, avgW;
    try { density = masterDensityFrom(req.body, Number(bottleSizeMl)); avgW = avgWeightFrom(req.body); }
    catch (err) { return res.status(400).json({ error: err.message }); }
    const existingByBarcode = await MasterBottle.findOne({ barcode }).select('densityGPerMl name category bottleSizeMl barcode altBarcodes');
    const altBarcodes = req.body.altBarcodes !== undefined ? cleanBarcodeList(req.body.altBarcodes, barcode) : undefined;
    const clash = await barcodeClash([barcode, ...(altBarcodes || [])], existingByBarcode?._id);
    if (clash) return res.status(409).json({ error: clash });
    if (await categoryNeedsDensity(category) && !(density || (density === undefined && existingByBarcode?.densityGPerMl)))
      return res.status(400).json({ error: `${category} needs a density for every bottle — type it, or enter a full and an empty bottle weight` });
    // Upsert: if barcode already exists update it, otherwise create new
    const bottle = await MasterBottle.findOneAndUpdate(
      { barcode },
      { name, category, bottleSizeMl: Number(bottleSizeMl), barcode,
        ...(altBarcodes !== undefined ? { altBarcodes } : {}),
        ...(density !== undefined ? (density === null ? { $unset: { densityGPerMl: 1 } } : { densityGPerMl: density }) : {}),
        ...(avgW ? { avgFullWeightG: avgW } : {}) },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    if (image) {
      await storeBottlePhoto(bottle._id, image);
      await MasterBottle.updateOne({ _id: bottle._id }, { hasImage: true, $unset: { image: 1 } });
      bottle.hasImage = true;
    }
    if (avgW) await followAdminWeight(bottle);
    if (existingByBarcode) await pushMasterToProducts(bottle, existingByBarcode);   // same barcode = an update
    res.json(masterOut(bottle));
  } catch (e) {
    if (e?.code === 11000) return res.status(409).json({ error: 'Another master bottle already has this barcode' });
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/admin/master-bottles/:id', adminMiddleware, async (req, res) => {
  try {
    const update = { ...req.body };
    const newImage = 'image' in update ? cleanBottleImage(update.image) : undefined;
    delete update.image; delete update.imageUrl; delete update.hasImage;
    const current = await MasterBottle.findById(req.params.id).select('-image');
    if (!current) return res.status(404).json({ error: 'Master bottle not found' });
    const density = masterDensityFrom(req.body, Number(update.bottleSizeMl || current.bottleSizeMl));
    const finalCategory = update.category || current.category;
    if (await categoryNeedsDensity(finalCategory) && !(density || (density === undefined && current.densityGPerMl)))
      return res.status(400).json({ error: `${finalCategory} needs a density for every bottle — type it, or enter a full and an empty bottle weight` });
    const avgW = avgWeightFrom(req.body);
    delete update.densityGPerMl; delete update.calibFullWeightG; delete update.calibEmptyWeightG; delete update.avgFullWeightG;
    delete update._id; delete update.id; delete update.createdAt; delete update.updatedAt; delete update.__v;
    if (update.barcode !== undefined) {
      update.barcode = String(update.barcode || '').trim();
      if (!update.barcode) return res.status(400).json({ error: 'Barcode is required' });
    }
    if (update.bottleSizeMl !== undefined && !(Number(update.bottleSizeMl) > 0)) return res.status(400).json({ error: 'Bottle size must be more than 0 ML' });
    if (update.altBarcodes !== undefined) update.altBarcodes = cleanBarcodeList(update.altBarcodes, update.barcode || current.barcode);
    const clash = await barcodeClash([update.barcode || current.barcode, ...(update.altBarcodes || current.altBarcodes || [])], current._id);
    if (clash) return res.status(409).json({ error: clash });
    if (density === null) update.$unset = { densityGPerMl: 1 };
    else if (density !== undefined) update.densityGPerMl = density;
    if (avgW === null) update.$unset = { ...(update.$unset || {}), avgFullWeightG: 1 };
    else if (avgW !== undefined) update.avgFullWeightG = avgW;
    if (newImage !== undefined) { Object.assign(update, await storeBottlePhoto(req.params.id, newImage)); update.$unset = { ...(update.$unset || {}), image: 1 }; }
    const bottle = await MasterBottle.findByIdAndUpdate(req.params.id, update, { new: true });
    // name / category / size / barcodes: every customer's copy follows right away
    if (MASTER_COPY_FIELDS.some(f => JSON.stringify(bottle[f] ?? null) !== JSON.stringify(current[f] ?? null))) await pushMasterToProducts(bottle, current);
    // Customers on the admin average move to the new weight
    if (avgW && avgW !== Number(current.avgFullWeightG)) await followAdminWeight(bottle);
    // Customers' products follow the new density (unless the bar calibrated its own)
    if (density !== undefined) {
      for (const p of await UserProduct.find({ masterBottleId: bottle._id, densityGPerMl: { $exists: false } })) {
        const { density: d } = await densityInfo(p);
        const empty = emptyWeightFor(p, d);
        if (!p.emptyWeightManual && empty > 0 && empty !== p.emptyBottleWeightG) { p.emptyBottleWeightG = empty; await p.save(); }
      }
    }
    res.json(masterOut(bottle));
  } catch (e) {
    if (e?.code === 11000) return res.status(409).json({ error: 'Another master bottle already has this barcode' });
    res.status(e.status || 500).json({ error: e.message });
  }
});

app.delete('/api/admin/master-bottles/:id', adminMiddleware, async (req, res) => {
  const used = await UserProduct.exists({ masterBottleId: req.params.id });
  if (used) return res.status(400).json({ error: 'Cannot delete — bottle already in use by a client' });
  await MasterBottle.findByIdAndDelete(req.params.id);
  await BottlePhoto.deleteOne({ masterBottleId: req.params.id }).catch(() => {});
  res.json({ ok: true });
});

// ── Admin: Outlets & Bars ───────────────────────────────────────────────────
app.get('/api/admin/outlets', adminMiddleware, async (req, res) => {
  const outlets = await Outlet.find(req.query.userId ? { userId: req.query.userId } : {});
  res.json(outlets);
});

app.post('/api/admin/outlets', adminMiddleware, async (req, res) => {
  try {
    const { userId, outletName } = req.body;
    if (!userId || !outletName) return res.status(400).json({ error: 'userId and outletName required' });
    const outlet = await Outlet.create({
      userId,
      name: outletName,
      bars: [{ name: 'Stock Room', type: 'stockroom' }],
    });
    await switchOnAllProducts(userId, outlet._id).catch(e => console.error('[outlet] products not switched on:', e.message));
    res.json(outlet);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Every bottle of a user is on at every one of their outlets: a new outlet gets
// all the user's bottles, at each bottle's default price and weight.
async function switchOnAllProducts(userId, outletId) {
  const prods = await UserProduct.find({ userId })
    .select('outletIds cost fullBottleWeightG fullWeightSource').lean();
  // (a bottle with no outlet list is already on everywhere)
  const ops = prods.filter(p => (p.outletIds || []).length && !p.outletIds.some(id => String(id) === String(outletId))).map(p => ({ updateOne: {
    filter: { _id: p._id },
    update: { $push: {
      outletIds: outletId,
      outletPrices:  { outletId, price: Number(p.cost) || 0 },
      outletWeights: { outletId, fullBottleWeightG: Number(p.fullBottleWeightG) || 0, source: p.fullWeightSource || 'user' },
    } },
  } }));
  if (ops.length) await UserProduct.bulkWrite(ops);
  return ops.length;
}

app.put('/api/admin/outlets/:id', adminMiddleware, async (req, res) => {
  const outlet = await Outlet.findByIdAndUpdate(req.params.id, { name: req.body.outletName }, { new: true });
  res.json(outlet);
});

app.post('/api/admin/outlets/:outletId/bars', adminMiddleware, async (req, res) => {
  const outlet = await Outlet.findById(req.params.outletId);
  if (!outlet) return res.status(404).json({ error: 'Outlet not found' });
  outlet.bars.push({ name: req.body.name, type: 'bar' });
  await outlet.save();
  res.json(outlet);
});

app.put('/api/admin/outlets/:outletId/bars/:barId', adminMiddleware, async (req, res) => {
  const outlet = await Outlet.findById(req.params.outletId);
  const bar = outlet?.bars.id(req.params.barId);
  if (!bar) return res.status(404).json({ error: 'Bar not found' });
  bar.name = req.body.name;
  await outlet.save();
  res.json(outlet);
});

// What still sits at an outlet (or one of its bars). Delete is refused while
// anything is there, so no stock, keg, pre-batch bottle or POS link is lost.
async function placeUsage(outlet, locationId) {
  const at = { outletId: outlet._id, ...(locationId ? { locationId: String(locationId) } : {}) };
  const [lines, kegs, pbBottles, posConnections, posMappings] = await Promise.all([
    Stock.find({ ...at, $or: [{ fullBottles: { $gt: 0 } }, { openMl: { $gt: 0 } }] }).select('fullBottles openMl'),
    Keg.countDocuments({ ...at, status: { $ne: 'closed' } }),
    PbBottle.countDocuments({ ...at, status: { $in: ['stockroom', 'assigned'] } }),
    PosConfig.countDocuments(locationId ? { siRooOutletId: outlet._id, locationId: String(locationId) } : { siRooOutletId: outlet._id }),
    locationId ? MenuMapping.countDocuments({ locationId: String(locationId) }) : Promise.resolve(0),
  ]);
  const u = { bottles: lines.reduce((a, l) => a + Number(l.fullBottles || 0), 0),
              openBottles: lines.filter(l => Number(l.openMl) > 0).length,
              kegs, pbBottles, posConnections, posMappings };
  const parts = [];
  if (u.bottles)        parts.push(`${u.bottles} full bottle(s)`);
  if (u.openBottles)    parts.push(`${u.openBottles} open bottle(s)`);
  if (u.kegs)           parts.push(`${u.kegs} keg(s)`);
  if (u.pbBottles)      parts.push(`${u.pbBottles} pre-batch bottle(s)`);
  if (u.posConnections) parts.push(`${u.posConnections} POS connection(s)`);
  if (u.posMappings)    parts.push(`${u.posMappings} POS item mapping(s)`);
  u.summary = parts.join(', ');
  u.inUse = parts.length > 0;
  return u;
}

app.get('/api/admin/outlets/:id/usage', adminMiddleware, async (req, res) => {
  try {
    const outlet = await Outlet.findById(req.params.id).catch(() => null);
    if (!outlet) return res.status(404).json({ error: 'Outlet not found' });
    res.json(await placeUsage(outlet, req.query.locationId));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Active / inactive. Inactive = hidden from the customer's app; nothing is
// deleted and it can be switched back on at any time.
app.patch('/api/admin/outlets/:id/status', adminMiddleware, async (req, res) => {
  try {
    const outlet = await Outlet.findByIdAndUpdate(req.params.id, { active: Boolean(req.body.active) }, { new: true });
    if (!outlet) return res.status(404).json({ error: 'Outlet not found' });
    res.json(outlet);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/admin/outlets/:outletId/bars/:barId/status', adminMiddleware, async (req, res) => {
  try {
    const outlet = await Outlet.findById(req.params.outletId);
    const bar = outlet?.bars.id(req.params.barId);
    if (!bar) return res.status(404).json({ error: 'Bar not found' });
    if (bar.type === 'stockroom') return res.status(400).json({ error: 'The Stock Room is part of the outlet — mark the whole outlet inactive instead' });
    bar.active = Boolean(req.body.active);
    await outlet.save();
    res.json(outlet);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Takes a deleted outlet (or one bar) off every bottle of that customer
async function forgetPlaceOnProducts(userId, outletId, locationId) {
  const same = (a, b) => String(a) === String(b);
  for (const p of await UserProduct.find({ userId })) {
    const before = JSON.stringify([p.outletIds, p.outletPrices, p.outletWeights, p.landingCosts, p.barPrices]);
    if (locationId) {
      p.barPrices = (p.barPrices || []).filter(b => !same(b.locationId, locationId));
    } else {
      p.outletIds     = (p.outletIds || []).filter(id => !same(id, outletId));
      p.outletPrices  = (p.outletPrices || []).filter(o => !same(o.outletId, outletId));
      p.outletWeights = (p.outletWeights || []).filter(o => !same(o.outletId, outletId));
      p.landingCosts  = (p.landingCosts || []).filter(o => !same(o.outletId, outletId));
      p.barPrices     = (p.barPrices || []).filter(b => !same(b.outletId, outletId));
    }
    if (JSON.stringify([p.outletIds, p.outletPrices, p.outletWeights, p.landingCosts, p.barPrices]) !== before) await p.save();
  }
}

// Delete — only when nothing is left there. Past reports and history keep
// their records (they store the outlet / bar name).
app.delete('/api/admin/outlets/:id', adminMiddleware, async (req, res) => {
  try {
    const outlet = await Outlet.findById(req.params.id);
    if (!outlet) return res.status(404).json({ error: 'Outlet not found' });
    const u = await placeUsage(outlet);
    if (u.inUse) return res.status(400).json({ error: `${outlet.name} still has ${u.summary}. Move or remove them first — or mark the outlet inactive instead.`, usage: u });
    const barIds = outlet.bars.map(b => String(b._id));
    await Promise.all([
      Stock.deleteMany({ outletId: outlet._id }),          // only empty lines are left
      PosStock.deleteMany({ outletId: outlet._id }),
      ParStock.deleteMany({ outletId: outlet._id }),
      forgetPlaceOnProducts(outlet.userId, outlet._id),
      SubUser.updateMany({ userId: outlet.userId }, { $pull: { outletAccess: outlet._id }, $pullAll: { barAccess: barIds } }),
    ]);
    await Outlet.deleteOne({ _id: outlet._id });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/outlets/:outletId/bars/:barId', adminMiddleware, async (req, res) => {
  try {
    const outlet = await Outlet.findById(req.params.outletId);
    const bar = outlet?.bars.id(req.params.barId);
    if (!bar) return res.status(404).json({ error: 'Bar not found' });
    if (bar.type === 'stockroom') return res.status(400).json({ error: 'The Stock Room cannot be deleted — it comes with the outlet' });
    const u = await placeUsage(outlet, bar._id);
    if (u.inUse) return res.status(400).json({ error: `${bar.name} still has ${u.summary}. Move or remove them first — or mark the bar inactive instead.`, usage: u });
    const loc = String(bar._id);
    await Promise.all([
      Stock.deleteMany({ outletId: outlet._id, locationId: loc }),
      PosStock.deleteMany({ outletId: outlet._id, locationId: loc }),
      ParStock.deleteMany({ outletId: outlet._id, locationId: loc }),
      forgetPlaceOnProducts(outlet.userId, outlet._id, loc),
      SubUser.updateMany({ userId: outlet.userId }, { $pull: { barAccess: loc } }),
    ]);
    outlet.bars.pull(bar._id);
    await outlet.save();
    res.json(outlet);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── User: Outlets ───────────────────────────────────────────────────────────
// Outlets drive navigation everywhere, so this is not gated on a section — but a
// sub-user only ever receives the outlets assigned to them. Filtering here rather
// than in the browser means an unassigned outlet is never sent in the first place.
app.get('/api/outlets', authMiddleware, subscriptionCheck, async (req, res) => {
  // Outlets and bars marked inactive by admin are not shown in the app
  const filter = { userId: req.auth.userId, active: { $ne: false } };
  const allowed = allowedOutlets(req);
  if (allowed) filter._id = { $in: allowed };
  const outlets = await Outlet.find(filter);
  res.json(outlets.map(o => { const x = o.toObject(); x.bars = (x.bars || []).filter(b => b.active !== false); return x; }));
});

// ── User: Products ──────────────────────────────────────────────────────────
// ── Density: bar calibration → master bottle → spirit category ──────────────
const DENSITY_MIN = 0.6, DENSITY_MAX = 1.6;
const validDensity = d => Number.isFinite(Number(d)) && Number(d) >= DENSITY_MIN && Number(d) <= DENSITY_MAX;
const round3 = n => Math.round(Number(n) * 1000) / 1000;

async function densityInfo(product, cache = {}) {
  const catKey = String(product.category || '').toLowerCase();
  if (!(catKey in (cache.cats ||= {})))
    cache.cats[catKey] = await SpiritCategory.findOne({ name: exactCi(product.category || '') }).catch(() => null);
  const cat = cache.cats[catKey];
  const mKey = String(product.masterBottleId || '');
  if (mKey && !(mKey in (cache.masters ||= {})))
    cache.masters[mKey] = await MasterBottle.findById(product.masterBottleId).select('densityGPerMl avgFullWeightG').catch(() => null);
  const master = mKey ? cache.masters[mKey] : null;

  let density, source;
  if (validDensity(product.densityGPerMl))      { density = Number(product.densityGPerMl); source = 'bar'; }
  else if (validDensity(master?.densityGPerMl)) { density = Number(master.densityGPerMl);  source = 'master'; }
  else if (cat?.gramToMlRatio)                  { density = Number(cat.gramToMlRatio);     source = 'category'; }
  else                                          { density = 1.0;                           source = 'default'; }
  const needsBrandDensity = Boolean(cat?.perBrandDensity) && (source === 'category' || source === 'default');
  return { density, source, needsBrandDensity, categoryRatio: cat?.gramToMlRatio ?? null,
           adminAvgWeightG: Number(master?.avgFullWeightG) > 0 ? Number(master.avgFullWeightG) : null };
}

// Empty glass weight to subtract. Derived from the full weight with the brand's
// density (so it follows a later calibration), unless it was typed in by hand.
function emptyWeightFor(product, density) {
  if (!product.emptyWeightManual && Number(product.fullBottleWeightG) > 0 && Number(product.bottleSizeMl) > 0)
    return Math.round(Number(product.fullBottleWeightG) - Number(product.bottleSizeMl) * density);
  return Number(product.emptyBottleWeightG || 0);
}

async function withDensity(products) {
  const cache = { cats: {}, masters: {} };
  const masterIds = [...new Set(products.map(p => String(p.masterBottleId || '')).filter(Boolean))];
  const [cats, masters] = await Promise.all([
    SpiritCategory.find({}).catch(() => []),
    masterIds.length ? MasterBottle.find({ _id: { $in: masterIds } }).select('densityGPerMl avgFullWeightG').catch(() => []) : [],
  ]);
  for (const c of cats) cache.cats[String(c.name || '').toLowerCase()] = c;
  for (const p of products) { const k = String(p.category || '').toLowerCase(); if (!(k in cache.cats)) cache.cats[k] = null; }
  for (const id of masterIds) cache.masters[id] = null;
  for (const m of masters) cache.masters[String(m._id)] = m;
  const out = [];
  for (const p of products) {
    const o = p.toObject ? p.toObject() : { ...p };
    const d = await densityInfo(p, cache);
    o.effectiveDensity  = round3(d.density);
    o.densitySource     = d.source;
    o.needsBrandDensity = d.needsBrandDensity;
    o.adminAvgWeightG   = d.adminAvgWeightG;               // master bottle average (null = not set)
    o.fullWeightSource  = o.fullWeightSource || 'user';     // older products: typed in by the customer
    o.outletWeights     = (o.outletWeights || []).map(w => ({ ...w, source: w.source || 'user',
      emptyBottleWeightG: emptyWeightFor(productAtOutlet(p, w.outletId), d.density) }));
    out.push(o);
  }
  return out;
}

app.get('/api/user-products', authMiddleware, subscriptionCheck, requireSection('products'), async (req, res) => {
  const q = String(req.query.q || '').toLowerCase();
  const category = req.query.category;
  let filter = { userId: req.auth.userId };
  if (q) filter.$or = [{ name: containsCi(q) }, { category: containsCi(q) }];
  if (category) filter.category = category;
  res.json(await withDensity(await UserProduct.find(filter)));
});

// Selling price per bar: [{ locationId, price }] → checked list. Blank price =
// that bar uses the product's selling price.
async function cleanBarPrices(userId, barPrices) {
  if (!Array.isArray(barPrices)) throw Object.assign(new Error('Bar prices must be a list'), { status: 400 });
  const outlets = await Outlet.find({ userId }).select('bars');
  const barOutlet = new Map();
  for (const o of outlets) for (const b of (o.bars || [])) barOutlet.set(String(b._id), o._id);
  const seen = new Set(), clean = [];
  for (const bp of barPrices) {
    const loc = String(bp?.locationId || '');
    if (!loc || bp.price === '' || bp.price === null || bp.price === undefined) continue;
    if (!barOutlet.has(loc)) throw Object.assign(new Error('One of the bars is not part of your outlets'), { status: 400 });
    const price = Number(bp.price);
    if (!(price > 0)) throw Object.assign(new Error('Bar prices must be greater than zero'), { status: 400 });
    if (seen.has(loc)) continue;
    seen.add(loc);
    clean.push({ outletId: barOutlet.get(loc), locationId: loc, price: round2(price) });
  }
  return clean;
}

// Outlets a bottle is ticked for, each with its own selling price and full
// bottle weight: [{ outletId, price, fullBottleWeightG, useAdminWeight }].
// A blank price / weight keeps what the outlet had (or the admin average).
const httpErr = (status, message) => Object.assign(new Error(message), { status });
async function cleanOutletSettings(userId, product, list, { adminAvg, sizeMl, density, outlets }) {
  if (!Array.isArray(list)) throw httpErr(400, 'Outlets must be a list');
  const mine = new Map((outlets || await Outlet.find({ userId }).select('_id name')).map(o => [String(o._id), o]));
  const seen = new Set(), out = [];
  for (const it of list) {
    const id = String(it?.outletId || '');
    if (!mine.has(id)) throw httpErr(400, 'One of the outlets is not yours');
    if (seen.has(id)) continue;
    seen.add(id);
    const name = mine.get(id).name;

    let price;
    if (it.price === '' || it.price == null) {
      price = product ? priceAt(product, null, id) : 0;          // keep what it had
      if (!(price > 0)) throw httpErr(400, `Enter the selling price for ${name}`);
    } else {
      price = Number(it.price);
      if (!(price > 0)) throw httpErr(400, `Selling price for ${name} must be greater than zero`);
    }

    const prevW = product ? outletWeightOf(product, id) : null;
    let full, source;
    if (it.useAdminWeight) {
      if (!(adminAvg > 0)) throw httpErr(400, 'Admin has not set an average weight for this bottle yet');
      full = adminAvg; source = 'admin';
    } else if (it.fullBottleWeightG === '' || it.fullBottleWeightG == null) {
      if (prevW)                                   { full = Number(prevW.fullBottleWeightG);  source = prevW.source || 'user'; }
      else if (Number(product?.fullBottleWeightG) > 0) { full = Number(product.fullBottleWeightG); source = product.fullWeightSource || 'user'; }
      else if (adminAvg > 0)                       { full = adminAvg; source = 'admin'; }
      else throw httpErr(400, `Enter the full bottle weight for ${name}`);
    } else {
      full = Number(it.fullBottleWeightG);
      if (!(full > 0)) throw httpErr(400, `Full bottle weight for ${name} must be greater than zero`);
      const before = prevW ? Number(prevW.fullBottleWeightG) : (product ? Number(product.fullBottleWeightG) : null);
      if (before === full) source = (prevW ? prevW.source : product?.fullWeightSource) || 'user';
      else source = full === adminAvg ? 'admin' : 'user';
    }
    if (full - sizeMl * density <= 0)
      throw httpErr(400, `Full bottle weight for ${name} must be more than the weight of its contents`);
    out.push({ outletId: id, price: round2(price), fullBottleWeightG: Math.round(full * 10) / 10, source });
  }
  if (!out.length) throw httpErr(400, 'Tick at least one outlet');
  return out;
}

// Writes the cleaned outlet list onto a product. The first outlet's price and
// weight also become the product's defaults (used by anything outlet-less).
function outletFields(list, barPrices = []) {
  return {
    outletIds:     list.map(o => o.outletId),
    outletPrices:  list.map(o => ({ outletId: o.outletId, price: o.price })),
    outletWeights: list.map(o => ({ outletId: o.outletId, fullBottleWeightG: o.fullBottleWeightG, source: o.source })),
    cost:              list[0].price,
    fullBottleWeightG: list[0].fullBottleWeightG,
    fullWeightSource:  list[0].source,
    barPrices: (barPrices || []).filter(b => list.some(o => String(o.outletId) === String(b.outletId))),
  };
}

app.post('/api/user-products', authMiddleware, subscriptionCheck, requireSection('products'), async (req, res) => {
  try {
    const { masterBottleId, cost, fullBottleWeightG, outletIds, barPrices, outlets } = req.body;
    const master = await MasterBottle.findById(masterBottleId).select('-image');
    if (!master) return res.status(400).json({ error: 'Select a valid admin bottle' });
    if (isDraught(master.category)) return res.status(400).json({ error: 'Draught Beer is for kegs — add it in Draft Beer Kegs → Beers' });
    const existing = await UserProduct.findOne({ userId: req.auth.userId, masterBottleId: master._id });
    if (existing) return res.status(409).json({ error: 'This bottle is already in your product list' });
    let cleanPrices = [];
    try { if (barPrices !== undefined) cleanPrices = await cleanBarPrices(req.auth.userId, barPrices); }
    catch (err) { return res.status(err.status || 400).json({ error: err.message }); }

    // Older app: one price and one weight for every ticked outlet
    const list = Array.isArray(outlets) ? outlets
      : (Array.isArray(outletIds) ? outletIds : []).map(id => ({ outletId: id, price: cost, fullBottleWeightG }));
    // A new bottle is on at ALL the user's outlets; any outlet not sent uses
    // the first outlet's price and weight.
    const allMine = await Outlet.find({ userId: req.auth.userId }).select('_id').lean();
    const first = list[0] || {};
    for (const o of allMine) if (!list.some(x => String(x.outletId) === String(o._id)))
      list.push({ outletId: String(o._id), price: first.price ?? cost,
        ...(first.useAdminWeight ? { useAdminWeight: true } : { fullBottleWeightG: first.fullBottleWeightG ?? fullBottleWeightG }) });
    const { density } = await densityInfo({ category: master.category, masterBottleId: master._id });
    let clean;
    try { clean = await cleanOutletSettings(req.auth.userId, null, list,
      { adminAvg: Number(master.avgFullWeightG || 0), sizeMl: master.bottleSizeMl, density }); }
    catch (err) { return res.status(err.status || 400).json({ error: err.message }); }
    const fields = outletFields(clean, cleanPrices);

    // Empty glass weight = full weight − contents, using the brand's density
    // (master bottle) or else the spirit category ratio
    const emptyBottleWeightG = Math.round(fields.fullBottleWeightG - master.bottleSizeMl * density);

    const product = await UserProduct.create({
      userId:            req.auth.userId,
      masterBottleId:    master._id,
      name:              master.name,
      category:          master.category,
      bottleSizeMl:      master.bottleSizeMl,
      emptyBottleWeightG,
      barcode:           master.barcode,
      active:            true,
      ...fields,
    });
    await addHistory(req.auth.userId, 'ADD_USER_PRODUCT', { productName: product.name, cost: product.cost });
    scheduleAutoMap(req.auth.userId);    // POS items / raw materials with this name map themselves
    res.json((await withDensity([product]))[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── "Link bottle" in an upload preview (Update 24.13) ──────────────────────
// The name a sheet used is remembered for that bottle, so the next upload
// matches it by itself. A name belongs to one bottle only.
async function saveAlias(Model, scope, id, name) {
  const key = normName(name);
  if (!key) throw httpErr(400, 'The name to link is blank');
  const item = await Model.findOne({ _id: id, ...scope }).select('name');
  if (!item) throw httpErr(404, 'Bottle not found');
  await Model.updateMany({ ...scope, aliases: key, _id: { $ne: item._id } }, { $pull: { aliases: key } });
  if (normName(item.name) !== key) await Model.updateOne({ _id: item._id }, { $addToSet: { aliases: key } });
  return { ok: true, message: `"${String(name).trim()}" is now ${item.name} in every upload` };
}
app.post('/api/products/alias', authMiddleware, subscriptionCheck, async (req, res) => {
  try { res.json(await saveAlias(UserProduct, { userId: req.auth.userId }, req.body.productId, req.body.name)); }
  catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});
// admin: a customer's bottle (userId + productId) or a master bottle (masterBottleId)
app.post('/api/admin/bottle-alias', adminMiddleware, async (req, res) => {
  try {
    const { userId, productId, masterBottleId, name } = req.body;
    res.json(masterBottleId ? await saveAlias(MasterBottle, {}, masterBottleId, name) : await saveAlias(UserProduct, { userId }, productId, name));
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.put('/api/user-products/:id', authMiddleware, subscriptionCheck, requireSection('products'), async (req, res) => {
  try {
    const p = await UserProduct.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!p) return res.status(404).json({ error: 'Product not found' });

    const { cost, active, fullBottleWeightG, emptyBottleWeightG, bottleSizeMl, name, category, barPrices,
            resetWeightToAdmin, landingCosts, outlets } = req.body;

    if (cost !== undefined) {
      const c = Number(cost);
      if (!c || c <= 0) return res.status(400).json({ error: 'Selling price must be greater than zero' });
      p.cost = c;
    }
    if (active !== undefined)   p.active   = Boolean(active);
    if (barPrices !== undefined) {
      try { p.barPrices = await cleanBarPrices(req.auth.userId, barPrices); }
      catch (err) { return res.status(err.status || 400).json({ error: err.message }); }
    }
    // Correcting the average landing cost of an outlet by hand
    // ([{ outletId, avgCost }], blank = leave as it is)
    if (Array.isArray(landingCosts)) {
      const mine = new Set((await Outlet.find({ userId: req.auth.userId }).select('_id')).map(o => String(o._id)));
      for (const lc of landingCosts) {
        if (lc?.avgCost === '' || lc?.avgCost == null) continue;
        if (!mine.has(String(lc.outletId))) return res.status(400).json({ error: 'One of the outlets is not yours' });
        const v = Number(lc.avgCost);
        if (!(v > 0)) return res.status(400).json({ error: 'Landing cost must be greater than zero' });
        if (round2(v) !== landingCostAt(p, lc.outletId)) setLandingCost(p, lc.outletId, v, v);
      }
    }
    if (name?.trim())           p.name     = name.trim();
    if (category?.trim())       p.category = category.trim();

    if (bottleSizeMl !== undefined && Number(bottleSizeMl) > 0) p.bottleSizeMl = Number(bottleSizeMl);

    // Outlets ticked in Edit Bottle, each with its own selling price and weight
    if (Array.isArray(outlets)) {
      const master = await MasterBottle.findById(p.masterBottleId).select('avgFullWeightG');
      const { density } = await densityInfo(p);
      let clean;
      try { clean = await cleanOutletSettings(req.auth.userId, p, outlets,
        { adminAvg: Number(master?.avgFullWeightG || 0), sizeMl: Number(p.bottleSizeMl), density }); }
      catch (err) { return res.status(err.status || 400).json({ error: err.message }); }
      // Inactive outlets aren't shown in the app, so they keep their settings
      const allOutlets = await Outlet.find({ userId: req.auth.userId }).select('_id active');
      const inactive = new Set(allOutlets.filter(o => o.active === false).map(o => String(o._id)));
      const before = (p.outletIds || []).length ? p.outletIds.map(String) : allOutlets.map(o => String(o._id));
      for (const id of before) {
        if (!inactive.has(id) || clean.some(o => o.outletId === id)) continue;
        const w = outletWeightOf(p, id);
        clean.push({ outletId: id, price: priceAt(p, null, id),
          fullBottleWeightG: w ? Number(w.fullBottleWeightG) : Number(p.fullBottleWeightG), source: w?.source || p.fullWeightSource || 'user' });
      }
      // An outlet can't be unticked while it still holds this bottle
      const removed = before.filter(id => !clean.some(o => o.outletId === id));
      if (removed.length) {
        const held = await Stock.findOne({ userId: req.auth.userId, productId: p._id, outletId: { $in: removed },
          $or: [{ fullBottles: { $gt: 0 } }, { openMl: { $gt: 0 } }] });
        if (held) {
          const o = await Outlet.findById(held.outletId).select('name');
          return res.status(400).json({ error: `${o?.name || 'An outlet'} still has stock of this bottle, so it can't be unticked` });
        }
      }
      Object.assign(p, outletFields(clean, p.barPrices));
    }

    // Full bottle weight drives the tare, unless the user overrides it explicitly.
    // Typing a weight makes it this customer's own; "use admin average" puts
    // the bottle back on the master bottle's average (and its future changes).
    if (Array.isArray(outlets)) {
      // weights already set per outlet above
    } else if (resetWeightToAdmin) {
      const master = await MasterBottle.findById(p.masterBottleId).select('avgFullWeightG');
      if (!(Number(master?.avgFullWeightG) > 0)) return res.status(400).json({ error: 'Admin has not set an average weight for this bottle yet' });
      p.fullBottleWeightG = Number(master.avgFullWeightG);
      p.fullWeightSource  = 'admin';
    } else if (fullBottleWeightG !== undefined && fullBottleWeightG !== '' && fullBottleWeightG !== null) {
      const fullWt = Number(fullBottleWeightG);
      if (!fullWt || fullWt <= 0) return res.status(400).json({ error: 'Full bottle weight must be greater than zero' });
      if (fullWt !== Number(p.fullBottleWeightG)) { p.fullBottleWeightG = fullWt; p.fullWeightSource = 'user'; }
    }
    if (emptyBottleWeightG !== undefined && emptyBottleWeightG !== '' && emptyBottleWeightG !== null) {
      const empty = Number(emptyBottleWeightG);
      if (!empty || empty <= 0) return res.status(400).json({ error: 'Empty bottle weight must be greater than zero' });
      if (p.fullBottleWeightG && empty >= p.fullBottleWeightG)
        return res.status(400).json({ error: 'Empty bottle weight must be less than the full bottle weight' });
      p.emptyBottleWeightG = empty;
      p.emptyWeightManual = true;
    } else if (!p.emptyWeightManual && p.fullBottleWeightG) {
      const { density } = await densityInfo(p);
      const empty = emptyWeightFor(p, density);
      if (empty <= 0) return res.status(400).json({ error: 'Full bottle weight must be greater than the weight of its contents' });
      p.emptyBottleWeightG = empty;
    }

    await p.save();
    await addHistory(req.auth.userId, 'EDIT_USER_PRODUCT', { productName: p.name, cost: p.cost, notes: p.barPrices?.length ? `${p.barPrices.length} bar price(s) set` : undefined });
    res.json((await withDensity([p]))[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});


app.delete('/api/user-products/:id', authMiddleware, subscriptionCheck, requireSection('products'), async (req, res) => {
  const p = await UserProduct.findOne({ _id: req.params.id, userId: req.auth.userId });
  if (!p) return res.status(404).json({ error: 'Product not found' });
  const inStock = await Stock.findOne({ userId: req.auth.userId, productId: p._id, $or: [{ fullBottles: { $gt: 0 } }, { openMl: { $gt: 0 } }] });
  if (inStock) return res.status(400).json({ error: 'Cannot delete — stock exists. Remove stock first.' });
  await UserProduct.deleteOne({ _id: p._id });
  await addHistory(req.auth.userId, 'DELETE_USER_PRODUCT', { productName: p.name });
  res.json({ ok: true });
});

// Scanner lookup. Barcodes match without spaces / leading zeros, on the bottle's
// main or other barcodes, and through the master bottle (so a barcode admin
// changed is found even before the customer's copy is refreshed).
app.get('/api/user-products/by-barcode/:barcode', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const code = String(req.params.barcode || '').trim();
    const variants = barcodeVariants(code);
    if (!variants.length) return res.status(400).json({ error: 'Empty barcode' });
    const byCode = { $or: [{ barcode: { $in: variants } }, { altBarcodes: { $in: variants } }] };
    let list = await UserProduct.find({ userId: req.auth.userId, ...byCode });
    let master = null;
    if (!list.length) {
      master = await MasterBottle.findOne(byCode).select('name category bottleSizeMl barcode altBarcodes').lean();
      if (master) {
        list = await UserProduct.find({ userId: req.auth.userId, masterBottleId: master._id });
        if (list.length) await pushMasterToProducts(master).catch(() => {});      // refresh the stale copy
      }
    }
    const outletId = req.query.outletId;
    if (outletId && list.length > 1) {
      const here = list.filter(p => !(p.outletIds || []).length || p.outletIds.some(id => String(id) === String(outletId)));
      if (here.length) list = here;
    }
    if (!list.length) {
      if (master) return res.status(404).json({ error: `${master.name} (${master.bottleSizeMl} ML) is not in your product list — add it under Products first`, master: { name: master.name, bottleSizeMl: master.bottleSizeMl } });
      return res.status(404).json({ error: `No bottle with barcode ${code} — ask SIROO admin to add this barcode to the bottle` });
    }
    const out = await withDensity(list);
    res.json(list.length === 1 ? out[0] : { matches: out });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Stock ───────────────────────────────────────────────────────────────────
app.get('/api/stock', authMiddleware, subscriptionCheck, requireSection('inventory','stockroom','barinventory'), guardOutlet, async (req, res) => {
  res.json(await enrichStock(req.auth.userId, req.query.outletId, req.query.locationId));
});

// ── Assign helpers ───────────────────────────────────────────────────────────
// Splits like [{ toBarId, quantity }] → checked list of bars in this outlet.
// Bars repeated in the list are added together.
function cleanAllocations(outlet, allocations) {
  if (!Array.isArray(allocations)) throw Object.assign(new Error('Bar quantities must be a list'), { status: 400 });
  const byBar = new Map();
  for (const a of allocations) {
    const qty = Number(a?.quantity ?? a?.qty ?? 0);
    if (!qty) continue;                                   // blank / 0 = nothing for this bar
    if (!Number.isInteger(qty) || qty < 0) throw Object.assign(new Error('Bottle quantities must be whole numbers'), { status: 400 });
    const bar = outlet?.bars?.find(b => String(b._id) === String(a.toBarId || a.locationId));
    if (!bar || bar.type !== 'bar') throw Object.assign(new Error('One of the bars is not part of this outlet'), { status: 400 });
    byBar.set(String(bar._id), { bar, quantity: (byBar.get(String(bar._id))?.quantity || 0) + qty });
  }
  return [...byBar.values()];
}

// Moves full bottles from the Stock Room to one bar (stock already checked)
async function assignToBar(userId, outlet, stockRoomId, bar, product, quantity) {
  const outletId = outlet._id;
  const src = await getOrCreateStock(userId, outletId, String(stockRoomId), product._id);
  src.fullBottles -= quantity;
  await src.save();
  const dst = await getOrCreateStock(userId, outletId, String(bar._id), product._id);
  dst.fullBottles += quantity;
  await dst.save();
  await mirrorReceipt(userId, outletId, String(bar._id), product._id, quantity).catch(() => {});
  await addHistory(userId, 'ASSIGN', { outletId, fromLocationId: String(stockRoomId), toLocationId: String(bar._id),
    fromLocationName: locationName(outlet, String(stockRoomId)), toLocationName: bar.name,
    productId: product._id, productName: product.name, quantity, outletName: outlet.name });
}

// Purchase into the Stock Room, with its landing price. Bottles can be sent on
// to one or more bars in the same step (allocations).
app.post('/api/stock/add', authMiddleware, subscriptionCheck, requireSection('addstock'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, productId, quantity, landingPrice, reason, allocations, date } = req.body;
    // a purchase can be entered later with its own date: it counts on that day in reports
    const today = tradingDay(), day = date ? ymdOf(date) : today;
    if (!day) return res.status(400).json({ error: 'Purchase date is not a date' });
    if (day > today) return res.status(400).json({ error: 'Purchase date cannot be in the future' });
    const boughtAt = day === today ? new Date() : new Date(`${day}T12:00:00+05:30`);
    const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId });
    const loc = outlet?.bars.find(b => b._id?.toString() === locationId || b.id === locationId);
    if (!loc || loc.type !== 'stockroom') return res.status(400).json({ error: 'Stock can only be added to Stock Room' });
    const p = await UserProduct.findOne({ _id: productId, userId: req.auth.userId });
    if (!p) return res.status(400).json({ error: 'Select a bottle from your product list' });
    const qty = Number(quantity || 0);
    if (!Number.isInteger(qty) || qty <= 0) return res.status(400).json({ error: 'Enter the number of full bottles (a whole number)' });
    const lp = Number(landingPrice);
    if (!(lp > 0)) return res.status(400).json({ error: 'Enter the landing price per bottle' });
    const splits = allocations ? cleanAllocations(outlet, allocations) : [];
    const toBars = splits.reduce((a, x) => a + x.quantity, 0);
    if (toBars > qty) return res.status(400).json({ error: `You are sending ${toBars} bottles to bars but only adding ${qty}` });

    // Buying it here switches the bottle on for this outlet
    if ((p.outletIds || []).length && !p.outletIds.some(id => String(id) === String(outlet._id))) p.outletIds.push(outlet._id);
    // Average first, while the stock on hand still excludes this purchase
    const avgCost = await applyPurchaseCost(req.auth.userId, p, outletId, qty, lp);
    const line = await getOrCreateStock(req.auth.userId, outletId, locationId, p._id);
    line.fullBottles += qty;
    await line.save();
    await mirrorReceipt(req.auth.userId, outletId, locationId, p._id, qty).catch(() => {});
    await addHistory(req.auth.userId, 'ADD_STOCK', { outletId, locationId, productId: p._id, productName: p.name, qty,
      outletName: outlet?.name, locationName: loc?.name, reason: reason || 'Add Stock',
      landingPrice: round2(lp), landingValue: round2(lp * qty), at: boughtAt, addedAt: new Date() });
    for (const s of splits) await assignToBar(req.auth.userId, outlet, locationId, s.bar, p, s.quantity);
    res.json({ ok: true, avgLandingCost: avgCost, assigned: splits.map(s => ({ bar: s.bar.name, quantity: s.quantity })),
      stock: await enrichStock(req.auth.userId, outletId, locationId) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// Recently added stock at a Stock Room — typed in and Excel imports alike
app.get('/api/stock/recent-adds', authMiddleware, subscriptionCheck, requireSection('addstock'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId } = req.query;
    const filter = { userId: req.auth.userId, action: 'ADD_STOCK' };
    if (outletId)   filter.outletId   = outletId;
    if (locationId) filter.locationId = String(locationId);
    const rows = await History.find(filter).sort({ at: -1 }).limit(Math.min(50, Number(req.query.limit) || 12)).lean();
    res.json(rows.map(h => ({ _id: h._id, at: h.at, productId: h.productId, productName: h.productName,
      quantity: h.qty ?? h.quantity, landingPrice: h.landingPrice ?? null, landingValue: h.landingValue ?? null, addedAt: h.addedAt || null,
      userName: h.userName || '' })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Bottles sent from the Stock Room to the bars lately (Assign page)
app.get('/api/stock/recent-assigns', authMiddleware, subscriptionCheck, requireSection('assign'), guardOutlet, async (req, res) => {
  try {
    const filter = { userId: req.auth.userId, action: 'ASSIGN' };
    if (req.query.outletId) filter.outletId = req.query.outletId;
    const rows = await History.find(filter).sort({ at: -1 }).limit(Math.min(50, Number(req.query.limit) || 12)).lean();
    const sizes = await productsById(rows.map(h => h.productId));
    res.json(rows.map(h => ({ _id: h._id, at: h.at, productId: h.productId, productName: h.productName, bottleSizeMl: sizes.get(String(h.productId))?.bottleSizeMl || null,
      quantity: h.qty ?? h.quantity, to: h.toLocationName || '', userName: h.userName || '' })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Stock Room → bar(s). One bar: { toBarId, quantity }. Several bars at once:
// { allocations: [{ toBarId, quantity }, ...] } — checked together, so either
// every bar gets its bottles or nothing moves.
app.post('/api/stock/assign', authMiddleware, subscriptionCheck, requireSection('assign'), guardOutlet, async (req, res) => {
  try {
    const { outletId, fromStockRoomId, toBarId, productId, quantity, allocations } = req.body;
    const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId });
    if (!outlet) return res.status(400).json({ error: 'Outlet not found' });
    const stockRoom = outlet.bars.find(b => String(b._id) === String(fromStockRoomId) && b.type === 'stockroom')
                   || outlet.bars.find(b => b.type === 'stockroom');
    const p = await UserProduct.findOne({ _id: productId, userId: req.auth.userId });
    if (!p) return res.status(400).json({ error: 'Select bottle and valid quantity' });
    const splits = cleanAllocations(outlet, allocations || [{ toBarId, quantity }]);
    const total = splits.reduce((a, x) => a + x.quantity, 0);
    if (!total) return res.status(400).json({ error: 'Enter how many bottles go to each bar' });
    const src = await getOrCreateStock(req.auth.userId, outlet._id, String(stockRoom._id), p._id);
    if (src.fullBottles < total)
      return res.status(400).json({ error: `Insufficient stock in Stock Room — ${src.fullBottles} full bottle(s) available, ${total} requested` });
    for (const s of splits) await assignToBar(req.auth.userId, outlet, stockRoom._id, s.bar, p, s.quantity);
    res.json({ ok: true, assigned: splits.map(s => ({ bar: s.bar.name, quantity: s.quantity })) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.post('/api/stock/transfer', authMiddleware, subscriptionCheck, requireSection('transfers'), guardOutlet, async (req, res) => {
  try {
    const { outletId, fromLocationId, toLocationId, productId, quantity, reason } = req.body;
    const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId });
    const from = outlet?.bars.find(b => b._id?.toString() === fromLocationId || b.id === fromLocationId);
    const to = outlet?.bars.find(b => b._id?.toString() === toLocationId || b.id === toLocationId);
    if (!from || !to) return res.status(400).json({ error: 'Invalid location' });
    if (fromLocationId === toLocationId) return res.status(400).json({ error: 'From and To cannot be same' });
    if (!productId || !Number.isInteger(Number(quantity)) || Number(quantity) <= 0) return res.status(400).json({ error: 'Select bottle and enter a whole number of bottles' });
    if (from.type === 'stockroom' && to.type === 'bar') return res.status(400).json({ error: 'Use Assign Inventory for Stock Room → Bar' });
    const srcLine = await getOrCreateStock(req.auth.userId, outletId, fromLocationId, productId);
    if (srcLine.fullBottles < Number(quantity)) return res.status(400).json({ error: 'Insufficient stock in source location' });
    srcLine.fullBottles -= Number(quantity);
    await srcLine.save();
    const dstLine = await getOrCreateStock(req.auth.userId, outletId, toLocationId, productId);
    dstLine.fullBottles += Number(quantity);
    await dstLine.save();
    // a transfer moves the mirror too, so neither bar drifts
    await mirrorReceipt(req.auth.userId, outletId, toLocationId, productId, Number(quantity || 0)).catch(() => {});
    await mirrorReceipt(req.auth.userId, outletId, fromLocationId, productId, -Number(quantity || 0)).catch(() => {});
    const p = await UserProduct.findById(productId);
    await addHistory(req.auth.userId, 'TRANSFER', { outletId, fromLocationId, toLocationId, fromLocationName: from.name, toLocationName: to.name, productId: p?._id, productName: p?.name, quantity: Number(quantity), outletName: outlet?.name,
      ...(reason ? { reason: String(reason).slice(0, 200) } : {}) });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Manual inventory correction from the Stock Room / Bar table
app.post('/api/stock/adjust', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { outletId, locationId, productId, fullBottles, openMl, reason } = req.body;
    if (!productId) return res.status(400).json({ error: 'Select a bottle' });

    const product = await UserProduct.findOne({ _id: productId, userId: req.auth.userId });
    if (!product) return res.status(400).json({ error: 'Product not found' });

    const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId });
    const loc = outlet?.bars?.find(b => b._id?.toString() === locationId || b.id === locationId);
    if (!loc) return res.status(400).json({ error: 'Invalid location' });

    const newFull = Math.round(Number(fullBottles ?? 0));
    const newOpen = Math.round(Number(openMl ?? 0));
    if (isNaN(newFull) || newFull < 0) return res.status(400).json({ error: 'Full bottles must be zero or more' });
    if (isNaN(newOpen) || newOpen < 0) return res.status(400).json({ error: 'Open ML must be zero or more' });
    if (newOpen > product.bottleSizeMl)
      return res.status(400).json({ error: `Open ML cannot exceed the bottle size of ${product.bottleSizeMl} ML` });

    const line = await getOrCreateStock(req.auth.userId, outletId, locationId, productId);
    const prevFull = line.fullBottles;
    const prevOpen = Math.round(line.openMl);
    if (prevFull === newFull && prevOpen === newOpen)
      return res.status(400).json({ error: 'No change — the values are the same as the current stock' });

    line.fullBottles = newFull;
    line.openMl      = newOpen;
    await line.save();

    // Recorded as an inventory log so it flows through to reports and audit.
    // A correction is NOT consumption — nothing was poured — so the change is
    // kept as an adjustment and consumption / sell stay at zero.
    const size    = Math.max(1, product.bottleSizeMl || 1);
    const deltaMl = (newOpen + newFull * size) - (prevOpen + prevFull * size);
    await mirrorShiftMl(req.auth.userId, outletId, locationId, product, deltaMl).catch(() => {});
    await InventoryLog.create({
      userId: req.auth.userId,
      outletId, outletName: outlet?.name || '',
      locationId, locationName: loc?.name || '',
      productId, productName: product.name,
      category: product.category,
      bottleSizeMl: product.bottleSizeMl,
      type: 'adjustment',
      openingFullBottles: prevFull, openingOpenMl: prevOpen,
      closingFullBottles: newFull,  closingOpenMl: newOpen,
      emptyBottles: 0,
      remainingMl:  newOpen,
      consumedMl:   0,
      consumedBottles: 0,
      adjustmentMl:      deltaMl,
      adjustmentBottles: newFull - prevFull,
      totalSell: 0,
      note: reason || 'Manual stock correction',
      at: new Date(),
    });
    await addHistory(req.auth.userId, 'STOCK_ADJUST', {
      outletId, locationId, outletName: outlet?.name, locationName: loc?.name,
      productId: product._id, productName: product.name,
      quantity: newFull, qty: newFull, reason: reason || 'Manual stock correction',
    });

    res.json({ ok: true, stock: await enrichStock(req.auth.userId, outletId, locationId) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═════════════════════════════════════════════════════════════════════════════
// EXCEL / CSV STOCK IMPORT
//   Admin  → opening stock of an outlet (sets the level, recorded as 'opening')
//   User   → Stock Room purchases (adds bottles, each row with its landing price)
// The browser sends the file as base64. It is read here (first sheet only), so
// there is one reader for both apps and nothing extra to install.
// ═════════════════════════════════════════════════════════════════════════════

const IMPORT_MAX_BYTES = 8 * 1024 * 1024;
const IMPORT_MAX_ROWS  = 5000;

function xmlText(s) {
  return String(s || '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
}

// Minimal ZIP reader (an .xlsx file is a ZIP of XML files)
function unzip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--)
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw Object.assign(new Error('This file could not be opened — save it as .xlsx or .csv and try again'), { status: 400 });
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const files = new Map();
  for (let n = 0; n < count && off + 46 <= buf.length; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) break;
    const method = buf.readUInt16LE(off + 10), csize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28), extraLen = buf.readUInt16LE(off + 30), commLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    files.set(buf.toString('utf8', off + 46, off + 46 + nameLen).replace(/^\/+/, ''), { method, csize, localOff });
    off += 46 + nameLen + extraLen + commLen;
  }
  return name => {
    const f = files.get(name);
    if (!f) return null;
    const start = f.localOff + 30 + buf.readUInt16LE(f.localOff + 26) + buf.readUInt16LE(f.localOff + 28);
    const data = buf.subarray(start, start + f.csize);
    if (f.method === 0) return data.toString('utf8');
    if (f.method !== 8) throw Object.assign(new Error('Unsupported file compression — re-save the file in Excel'), { status: 400 });
    return zlib.inflateRawSync(data, { maxOutputLength: 64 * 1024 * 1024 }).toString('utf8');
  };
}

function colIndex(ref) {
  const letters = String(ref || '').match(/^[A-Z]+/i)?.[0]?.toUpperCase() || '';
  let n = 0;
  for (const ch of letters) n = n * 26 + (ch.charCodeAt(0) - 64);
  return n - 1;
}

function readXlsxRows(buf) {
  const read = unzip(buf);
  const wb = read('xl/workbook.xml');
  if (!wb) throw Object.assign(new Error('This is not an Excel workbook — save it as .xlsx or .csv'), { status: 400 });
  // First sheet in the workbook's own order
  const firstSheet = wb.match(/<sheet\b[^>]*>/i)?.[0] || '';
  const rid = firstSheet.match(/\br:id="([^"]+)"/i)?.[1];
  let target = 'worksheets/sheet1.xml';
  const rels = read('xl/_rels/workbook.xml.rels');
  if (rid && rels) {
    for (const m of rels.matchAll(/<Relationship\b[^>]*>/gi)) {
      if (m[0].match(/\bId="([^"]+)"/i)?.[1] === rid) { target = m[0].match(/\bTarget="([^"]+)"/i)?.[1] || target; break; }
    }
  }
  const path = target.startsWith('/') ? target.slice(1) : 'xl/' + target.replace(/^\.\//, '');
  const sheet = read(path) || read('xl/worksheets/sheet1.xml');
  if (!sheet) throw Object.assign(new Error('The first sheet of this workbook is empty'), { status: 400 });

  const shared = [];
  const sst = read('xl/sharedStrings.xml');
  if (sst) for (const si of sst.matchAll(/<si>([\s\S]*?)<\/si>/g)) {
    const body = si[1].replace(/<rPh\b[\s\S]*?<\/rPh>/g, '');
    shared.push([...body.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)].map(t => xmlText(t[1])).join(''));
  }

  const rows = [];
  for (const rm of sheet.matchAll(/<row\b([^>]*?)(?:\/>|>([\s\S]*?)<\/row>)/g)) {
    const rowNo = Number(rm[1].match(/\br="(\d+)"/)?.[1]) || rows.length + 1;
    const cells = [];
    let seq = 0;
    for (const cm of (rm[2] || '').matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
      const attrs = cm[1], inner = cm[2] || '';
      const ref = attrs.match(/\br="([A-Z]+\d+)"/i)?.[1];
      const idx = ref ? colIndex(ref) : seq;
      seq = idx + 1;
      const t = attrs.match(/\bt="([^"]+)"/)?.[1];
      const v = inner.match(/<v>([\s\S]*?)<\/v>/)?.[1];
      let val = '';
      if (t === 's') val = shared[Number(v)] ?? '';
      else if (t === 'inlineStr') val = [...inner.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)].map(x => xmlText(x[1])).join('');
      else if (t === 'b') val = v === '1' ? 'TRUE' : 'FALSE';
      else val = v != null ? xmlText(v) : '';
      cells[idx] = String(val).trim();
    }
    while (rows.length < rowNo - 1) rows.push([]);     // keep Excel row numbers for messages
    rows.push(Array.from(cells, c => c ?? ''));
    if (rows.length > IMPORT_MAX_ROWS + 50) break;
  }
  return rows;
}

function readCsvRows(text) {
  text = text.replace(/^﻿/, '');
  const firstLine = text.split(/\r?\n/, 1)[0] || '';
  const delim = [',', ';', '\t'].sort((a, b) => firstLine.split(b).length - firstLine.split(a).length)[0];
  const rows = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') q = false;
      else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === delim) { row.push(cell.trim()); cell = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i++;
      row.push(cell.trim()); rows.push(row); row = []; cell = '';
      if (rows.length > IMPORT_MAX_ROWS + 50) break;
    } else cell += ch;
  }
  if (cell !== '' || row.length) { row.push(cell.trim()); rows.push(row); }
  return rows;
}

function readSpreadsheet(base64, fileName = '') {
  if (!base64 || typeof base64 !== 'string') throw Object.assign(new Error('Choose a file to upload'), { status: 400 });
  const buf = Buffer.from(base64.replace(/^data:[^,]*,/, ''), 'base64');
  if (!buf.length) throw Object.assign(new Error('The file is empty'), { status: 400 });
  if (buf.length > IMPORT_MAX_BYTES) throw Object.assign(new Error('The file is too large (8 MB max)'), { status: 400 });
  const hash = crypto.createHash('sha256').update(buf).digest('hex');
  if (buf[0] === 0x50 && buf[1] === 0x4b) return { rows: readXlsxRows(buf), hash };
  if (buf[0] === 0xd0 && buf[1] === 0xcf)
    throw Object.assign(new Error('Old Excel (.xls) files are not supported — in Excel use Save As → Excel Workbook (.xlsx)'), { status: 400 });
  if (/\.(xlsx|xls|xlsm)$/i.test(fileName))
    throw Object.assign(new Error('This file could not be read as Excel — save it as .xlsx or .csv and try again'), { status: 400 });
  return { rows: readCsvRows(buf.toString('utf8')), hash };
}

// Header names people actually use → our fields. Compared lower-case with
// spaces and symbols removed ("Full Bottles", "full_bottles" → "fullbottles").
const IMPORT_HEADERS = {
  product:      ['product','productname','bottle','bottlename','brand','brandname','brandbottle','bottlebrand','name','item','itemname','description'],
  barcode:      ['barcode','ean','eancode','barcodeno'],
  size:         ['size','sizeml','bottlesize','bottlesizeml','ml','volume','volumeml'],
  location:     ['bar','location','barlocation','barstockroom','locationname','barname','store'],
  fullBottles:  ['fullbottles','fullbottle','full','fullqty','qty','quantity','bottles','noofbottles','numberofbottles','stock','closingbottles','openingbottles','openingstock'],
  openMl:       ['openml','openbottleml','open','openbottle','looseml','openmls'],
  landingPrice: ['landingprice','landingcost','landing','purchaseprice','purchasecost','costprice','cost','rate','unitcost','priceperbottle','price','landingpriceperbottle'],
  sellingPrice: ['sellingprice','sellprice','saleprice','selling','mrp','menuprice'],
};
const normHeader = h => String(h || '').toLowerCase().replace(/\(.*?\)|₹|rs\.?/g, '').replace(/[^a-z0-9]/g, '');

function mapHeaders(rows) {
  for (let i = 0; i < Math.min(rows.length, 15); i++) {
    const map = {};
    (rows[i] || []).forEach((h, col) => {
      const n = normHeader(h);
      if (!n) return;
      for (const [field, names] of Object.entries(IMPORT_HEADERS))
        if (map[field] == null && names.includes(n)) { map[field] = col; break; }
    });
    if ((map.product != null || map.barcode != null) && (map.fullBottles != null || map.openMl != null)) return { headerRow: i, map };
  }
  throw Object.assign(new Error('Could not find the header row. The sheet needs a "Product" (or "Barcode") column and a "Full Bottles" (or "Quantity") column — download the template to see the layout'), { status: 400 });
}

const normName = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
// "Jose Cuervo Silver 1000 ML" → name without the size, and the size
function splitSize(name) {
  const m = String(name || '').match(/(\d+(?:\.\d+)?)\s*(ml|ltr|l|cl)\b\.?\s*$/i);
  if (!m) {
    // "Dewars Portuguese 700": a bare number at the end that is a bottle size
    const b = String(name || '').match(/^(.*[a-z].*?)\s+(180|187|200|250|275|300|330|350|375|500|650|700|720|750|1000|1500|1750|2000)\s*$/i);
    return b ? { base: b[1].trim(), size: Number(b[2]) } : { base: name, size: null };
  }
  const mult = /^l/i.test(m[2]) ? 1000 : /^cl$/i.test(m[2]) ? 10 : 1;
  return { base: String(name).slice(0, m.index).trim(), size: Math.round(Number(m[1]) * mult) };
}

// ── Bottle size from a cell: 750, "750 ml", "750ML", "1L", "1 Ltr", "75 cl", "1.75 L"
function cellSize(v) {
  if (v === '' || v == null) return null;
  const t = String(v).trim().toLowerCase().replace(/,/g, '');
  const m = t.match(/^(\d+(?:\.\d+)?)\s*(ml|mls|millilitres?|milliliters?|l|lt|ltr|ltrs|litres?|liters?|cl)?\.?$/);
  if (!m) return NaN;
  const n = Number(m[1]), u = m[2] || '';
  const ml = /^c/.test(u) ? n * 10 : (/^l/.test(u) || (!u && n > 0 && n < 5)) ? n * 1000 : n;
  return Math.round(ml);
}

// ── Close-name matching (imports, POS auto-mapping) ──────────────────────────
// "JW Black Label 750ml" ~ "Johnnie Walker Black Label", "Absolut" ~ "Absolut Vodka",
// "Glenfidich 12" ~ "Glenfiddich 12 Year Old" — but never "Glenlivet 12" ~ "Glenlivet 15".
const NAME_ALIASES = { jw: 'johnnie walker', jd: 'jack daniels', jdaniels: 'jack daniels', bkl: 'black label', rl: 'red label' };
const NAME_FILLER = new Set(['the', 'and', 'of', 'whisky', 'whiskey', 'whiskies', 'vodka', 'rum', 'gin', 'tequila', 'beer', 'wine', 'brandy', 'cognac',
  'liqueur', 'liquor', 'scotch', 'blended', 'premium', 'year', 'years', 'yr', 'yrs', 'old', 'yo', 'ml', 'ltr', 'bottle', 'btl', 'bottles',
  'peg', 'pegs', 'shot', 'shots', 'glass', 'large', 'small', 'regular', 'pint', 'pints', 'can', 'cans', 'nos', 'pc', 'pcs', 'x', 'single', 'double',
  'quarter', 'half', 'full', 'nip', 'lg', 'sm', 'irish', 'london', 'dry', 'tennessee', 'kentucky', 'straight', 'bourbon', 'malt',
  'imported', 'indian', 'original', 'classic']);
function nameTokens(s) {
  let t = String(s || '').toLowerCase().replace(/&/g, ' and ').replace(/['’`.]/g, '')
    .replace(/\b\d+(?:\.\d+)?\s*(?:ml|mls|l|lt|ltr|ltrs|litres?|liters?|cl)\b/g, ' ')   // sizes are matched separately
    .replace(/(\d+)\s*(?:yo|yrs?|years?)\b/g, '$1 ')
    .replace(/[^a-z0-9]+/g, ' ').trim();
  const out = [];
  for (const w of t.split(' ')) {
    if (!w) continue;
    const a = NAME_ALIASES[w];
    if (a) { out.push(...a.split(' ')); continue; }
    if (NAME_FILLER.has(w)) continue;
    out.push(w);
  }
  return out;
}
const lev1 = (a, b) => {           // edit distance ≤ 1
  if (a === b) return true;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0, j = 0, e = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { i++; j++; continue; }
    if (++e > 1) return false;
    if (a.length > b.length) i++; else if (b.length > a.length) j++; else { i++; j++; }
  }
  return e + (a.length - i) + (b.length - j) <= 1;
};
const tokSame = (a, b) => a === b || (a.length >= 5 && b.length >= 5 && lev1(a, b))
  || (a.length >= 4 && b.length >= 4 && !/\d/.test(a + b) && (a.startsWith(b) || b.startsWith(a)));
function trigrams(s) {
  const t = ` ${s} `, g = new Set();
  for (let i = 0; i < t.length - 2; i++) g.add(t.slice(i, i + 3));
  return g;
}
function nameProfile(name) {
  const toks = nameTokens(name);
  return { toks, nums: toks.filter(w => /^\d+$/.test(w)), tri: trigrams(toks.join(' ')) };
}
// 0..1 — 1 is the same name
function nameScore(a, b) {
  if (!a.toks.length || !b.toks.length) return 0;
  let hit = 0;
  const used = new Set();
  for (const x of a.toks) {
    const k = b.toks.findIndex((y, i) => !used.has(i) && tokSame(x, y));
    if (k >= 0) { used.add(k); hit++; }
  }
  const tok = (2 * hit) / (a.toks.length + b.toks.length);
  let inter = 0;
  for (const g of a.tri) if (b.tri.has(g)) inter++;
  const tri = (2 * inter) / Math.max(1, a.tri.size + b.tri.size);
  let score = 0.6 * tok + 0.4 * tri;
  // an age / number on both sides has to agree (12 vs 15 year old)
  if (a.nums.length && b.nums.length && !a.nums.some(n => b.nums.includes(n))) score *= 0.5;
  return Math.round(score * 1000) / 1000;
}
// Index over a list of items with a name: best(name) → [{ item, score }] best first.
// Only items sharing a word (or a close word) are scored, so big lists stay fast.
function nameIndex(items, nameOf = x => x.name) {
  const rows = items.map(item => ({ item, prof: nameProfile(nameOf(item)) }));
  const byTok = new Map();
  rows.forEach((r, i) => { for (const t of new Set(r.prof.toks)) { const k = t.slice(0, 3); if (!byTok.has(k)) byTok.set(k, []); byTok.get(k).push(i); } });
  return name => {
    const prof = nameProfile(name);
    const cand = new Set();
    for (const t of prof.toks) for (const i of byTok.get(t.slice(0, 3)) || []) cand.add(i);
    return [...cand].map(i => ({ item: rows[i].item, score: nameScore(prof, rows[i].prof) }))
      .filter(x => x.score > 0.35).sort((x, y) => y.score - x.score);
  };
}

// Finds a product by barcode, else by name (and size when given or in the name),
// else by the closest name (flagged so the preview can show what it matched to)
const CLOSE_NAME_MIN = 0.82, CLOSE_NAME_GAP = 0.08;
function productMatcher(items) {
  const byBarcode = new Map(), byName = new Map();
  for (const p of items) {
    for (const b of [p.barcode, ...(p.altBarcodes || [])]) if (b) byBarcode.set(barcodeKey(b), p);
    for (const k of new Set([normName(p.name), ...(p.aliases || [])])) byName.set(k, [...(byName.get(k) || []), p]);
  }
  let close = null;
  return ({ barcode, name, size }) => {
    if (barcode && byBarcode.has(barcodeKey(barcode))) return { item: byBarcode.get(barcodeKey(barcode)) };
    if (!name) return { error: barcode ? `Barcode ${barcode} not found` : 'Product name is blank' };
    let list = byName.get(normName(name)) || [];
    let wantSize = Number(size) || null;
    const sp = splitSize(name);
    if (!list.length && sp.size) { list = byName.get(normName(sp.base)) || []; }
    wantSize = wantSize || sp.size || null;
    const fits = p => !wantSize || Math.abs(Number(p.bottleSizeMl) - wantSize) < 1;
    if (wantSize) list = list.filter(fits);
    if (list.length === 1) return { item: list[0] };
    if (list.length > 1) return { error: `More than one "${name}" — add a Size or Barcode column`, unknown: name };
    // closest name (same size when a size is given)
    close = close || nameIndex(items);
    const hits = close(sp.size ? sp.base : name).filter(h => fits(h.item));
    const best = hits[0];
    if (best && best.score >= CLOSE_NAME_MIN) {
      const rivals = hits.filter(h => h.item !== best.item && normName(h.item.name) !== normName(best.item.name));
      const sameName = hits.filter(h => normName(h.item.name) === normName(best.item.name));
      if (sameName.length > 1 && !wantSize) return { error: `"${name}" is close to ${best.item.name}, which comes in ${sameName.map(h => h.item.bottleSizeMl + ' ML').join(' and ')} — add the Size`, unknown: name };;
      if (!rivals.length || best.score - rivals[0].score >= CLOSE_NAME_GAP)
        return { item: best.item, close: true, note: `Matched by closest name to "${best.item.name}" (${best.item.bottleSizeMl} ML) — check it is right` };
    }
    const sugg = [...new Map(hits.slice(0, 6).map(h => [h.item.name + h.item.bottleSizeMl, h])).values()].slice(0, 3)
      .map(h => `${h.item.name} (${h.item.bottleSizeMl} ML)`);
    return { error: `"${name}"${wantSize ? ` (${wantSize} ML)` : ''} not found${sugg.length ? ` — closest: ${sugg.join(', ')}` : ''}`, unknown: name };
  };
}

const cellNum = v => {
  if (v === '' || v == null) return null;
  const n = Number(String(v).replace(/[₹,\s]/g, '').replace(/^rs\.?/i, ''));
  return Number.isFinite(n) ? n : NaN;
};

// Shared row reader: returns [{ rowNo, raw fields }] for non-blank rows
function sheetRecords(rows) {
  const { headerRow, map } = mapHeaders(rows);
  const get = (r, f) => (map[f] != null ? String(r[map[f]] ?? '').trim() : '');
  const out = [];
  for (let i = headerRow + 1; i < rows.length; i++) {
    const r = rows[i] || [];
    if (!r.some(c => String(c ?? '').trim())) continue;
    const rec = { rowNo: i + 1 };
    for (const f of Object.keys(IMPORT_HEADERS)) rec[f] = get(r, f);
    // totals rows at the bottom of a sheet
    if (!rec.product && !rec.barcode && /total/i.test(r.join(' '))) continue;
    out.push(rec);
    if (out.length > IMPORT_MAX_ROWS) throw Object.assign(new Error(`Too many rows — ${IMPORT_MAX_ROWS} max per file`), { status: 400 });
  }
  return { records: out, columns: Object.keys(map) };
}

// Templates list the customer's own bottles (the ones switched on for that
// outlet), sorted by category and name, so they can find a bottle (Ctrl+F) and
// just type the numbers. No barcode column — name and size are enough to match.
// Rows left blank are skipped on import.
async function templateProducts(userId, outletId) {
  const list = await UserProduct.find({ userId, active: { $ne: false } });
  return list
    .filter(p => !(p.outletIds || []).length || p.outletIds.some(id => String(id) === String(outletId)))
    .sort((a, b) => String(a.category || '').localeCompare(String(b.category || '')) || String(a.name).localeCompare(String(b.name)));
}
const fileSafe = s => String(s || '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 40) || 'Outlet';

function importTemplate(kind, { products = [], outlet = null } = {}) {
  if (kind === 'opening') {
    const head = ['Bar', 'Product', 'Size (ML)', 'Category', 'Full Bottles', 'Open ML', 'Landing Price'];
    if (!products.length || !outlet) return [
      [...head, 'Selling Price'],
      ['Stock Room', 'Jose Cuervo Silver', 1000, 'Tequila', 12, 0, 1450, 2200],
      ['Main Bar', 'Jose Cuervo Silver', 1000, 'Tequila', 2, 640, 1450, 2200],
    ];
    // every bottle at every location of the outlet, Stock Room first
    const locs = [...outlet.bars].sort((a, b) => (a.type === 'stockroom' ? -1 : 0) - (b.type === 'stockroom' ? -1 : 0));
    const rows = [head];
    for (const l of locs) for (const p of products)
      rows.push([l.name, p.name, Number(p.bottleSizeMl) || '', p.category || '', '', '', landingCostAt(p, outlet._id) ?? '']);
    return rows;
  }
  const head = ['Product', 'Size (ML)', 'Category', 'Quantity', 'Landing Price'];
  if (!products.length) return [head, ['Jose Cuervo Silver', 1000, 'Tequila', 12, 1450], ['Absolut Citron', 750, 'Vodka', 6, 980]];
  // landing price starts at the last purchase price at this outlet, if any
  const last = p => (p.landingCosts || []).find(l => outlet && String(l.outletId) === String(outlet._id))?.lastCost ?? '';
  return [head, ...products.map(p => [p.name, Number(p.bottleSizeMl) || '', p.category || '', '', last(p)])];
}

// ── Admin: opening stock for one outlet ─────────────────────────────────────
// Preview (commit:false) checks every row and changes nothing. Commit sets each
// location's stock to the numbers in the sheet — uploading the same file again
// gives the same result. Rows with errors are skipped.
app.get('/api/admin/stock-import/template.xlsx', adminMiddleware, async (req, res) => {
  try {
    const { userId, outletId } = req.query;
    const outlet = userId && outletId ? await Outlet.findOne({ _id: outletId, userId }).catch(() => null) : null;
    const products = outlet ? await templateProducts(userId, outlet._id) : [];
    sendXlsx(res, `SIROO_Opening_Stock_${fileSafe(outlet?.name || 'Template')}.xlsx`, importTemplate('opening', { products, outlet }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/stock-import', adminMiddleware, async (req, res) => {
  try {
    const { userId, outletId, file, fileName, commit } = req.body;
    const user = await User.findById(userId).catch(() => null);
    if (!user) return res.status(400).json({ error: 'Select a user' });
    const outlet = await Outlet.findOne({ _id: outletId, userId: user._id }).catch(() => null);
    if (!outlet) return res.status(400).json({ error: 'Select an outlet of this user' });
    const { rows } = readSpreadsheet(file, fileName);
    const sheet = sheetRecords(rows);
    const columns = sheet.columns;
    // the template lists every bottle — rows with no numbers are just skipped
    const records = sheet.records.filter(r => !(cellNum(r.fullBottles) == null && cellNum(r.openMl) == null));
    const skipped = sheet.records.length - records.length;
    if (!records.length) return res.status(400).json({ error: sheet.records.length
      ? 'No numbers filled in — type the Full Bottles (and Open ML) next to the bottles you have'
      : 'No stock rows found under the header row' });

    const products = await UserProduct.find({ userId: user._id });
    const matchProduct = productMatcher(products);
    const matchMaster  = productMatcher(await MasterBottle.find({}).select('-image'));
    const stockRoom = outlet.bars.find(b => b.type === 'stockroom');
    const barByName = new Map(outlet.bars.map(b => [normName(b.name), b]));
    barByName.set('stockroom', stockRoom); barByName.set('stock', stockRoom); barByName.set('store room', stockRoom); barByName.set('storeroom', stockRoom);

    const seen = new Set();
    const result = records.map(rec => {
      const out = { row: rec.rowNo, product: rec.product || rec.barcode, location: rec.location || stockRoom.name, status: 'ok', messages: [] };
      const err = m => { out.status = 'error'; out.messages.push(m); };
      const loc = rec.location ? barByName.get(normName(rec.location)) : stockRoom;
      if (!loc) err(`Bar "${rec.location}" is not in ${outlet.name}`);
      else out.location = loc.name;

      const sheetSize = cellSize(rec.size);
      if (sheetSize > 0) out.sheetSize = sheetSize;
      else if (Number.isNaN(sheetSize)) out.messages.push(`Size "${rec.size}" not understood — matched by name only`);
      let m = matchProduct({ barcode: rec.barcode, name: rec.product, size: sheetSize });
      let createFrom = null;
      if (!m.item) {
        const mm = matchMaster({ barcode: rec.barcode, name: rec.product, size: sheetSize });
        if (mm.item && mm.close) out.messages.push(mm.note);
        if (mm.item) {
          const sp = cellNum(rec.sellingPrice);
          if (!(sp > 0)) err(`${mm.item.name} is not in this user's product list — add a Selling Price column to add it automatically`);
          else if (!(Number(mm.item.avgFullWeightG) > 0)) err(`${mm.item.name} is not in this user's product list and has no average bottle weight — set it in Master Bottles first`);
          else { createFrom = mm.item; out.messages.push('Will be added to the product list'); }
        } else { err(m.error); out.unknownBottle = m.unknown; }
      }
      const item = m.item || createFrom;
      if (m.item && m.close) out.messages.push(m.note);
      if (item) { out.product = item.name; out.bottleSizeMl = item.bottleSizeMl; out.sheetName = rec.product || ''; }

      const full = cellNum(rec.fullBottles), open = cellNum(rec.openMl);
      if (Number.isNaN(full) || (full != null && (full < 0 || !Number.isInteger(full)))) err('Full bottles must be a whole number');
      if (Number.isNaN(open) || (open != null && open < 0)) err('Open ML must be zero or more');
      if (item && open > Number(item.bottleSizeMl)) err(`Open ML is more than the bottle size (${item.bottleSizeMl} ML)`);
      if (full == null && open == null) err('Full bottles and open ML are both blank');
      out.fullBottles = full || 0; out.openMl = Math.round(open || 0);

      const lp = cellNum(rec.landingPrice);
      if (Number.isNaN(lp) || (lp != null && lp <= 0)) err('Landing price must be a number above zero');
      else if (lp) out.landingPrice = round2(lp);
      else if (out.status === 'ok') out.messages.push('No landing price — stock value stays at the current landing cost');
      const sp = cellNum(rec.sellingPrice);
      if (sp > 0) out.sellingPrice = round2(sp);

      if (item && loc) {
        out._key = `${item._id}|${loc._id}`;
        out._item = item; out._loc = loc; out._create = Boolean(createFrom);
      }
      if (out.status === 'ok' && out.messages.length) out.status = 'warning';
      return out;
    });
    // a bottle listed twice for one place: neither row is imported (no guessing which one is right)
    const byKey = new Map();
    for (const r of result) if (r._key) byKey.set(r._key, [...(byKey.get(r._key) || []), r]);
    for (const list of byKey.values()) if (list.length > 1)
      for (const r of list) { r.status = 'error'; r.messages.push(`${r.product} at ${r.location} is listed ${list.length} times (rows ${list.map(x => x.row).join(', ')}) — keep one row`); }

    const valid = result.filter(r => r.status !== 'error');
    const summary = { rows: result.length, valid: valid.length, errors: result.length - valid.length,
                      newProducts: valid.filter(r => r._create).length, skipped, columns };
    const clean = rs => rs.map(({ _item, _loc, _create, _key, ...r }) => r);
    if (!commit) return res.json({ preview: true, outlet: outlet.name, user: user.brandName, summary, rows: clean(result) });
    if (!valid.length) return res.status(400).json({ error: 'There are no valid rows to import', summary, rows: clean(result) });

    // 1. Products that are new to this user
    const created = new Map();
    for (const r of valid.filter(x => x._create)) {
      const key = String(r._item._id);
      if (created.has(key)) { r._item = created.get(key); continue; }
      const master = r._item;
      const { density } = await densityInfo({ category: master.category, masterBottleId: master._id });
      const empty = Math.round(Number(master.avgFullWeightG) - master.bottleSizeMl * density);
      const p = await UserProduct.create({
        userId: user._id, masterBottleId: master._id, outletIds: [outlet._id],
        name: master.name, category: master.category, bottleSizeMl: master.bottleSizeMl,
        fullBottleWeightG: Number(master.avgFullWeightG), fullWeightSource: 'admin',
        outletPrices:  [{ outletId: outlet._id, price: r.sellingPrice }],
        outletWeights: [{ outletId: outlet._id, fullBottleWeightG: Number(master.avgFullWeightG), source: 'admin' }],
        emptyBottleWeightG: empty > 0 ? empty : (master.emptyBottleWeightG || 0),
        barcode: master.barcode, cost: r.sellingPrice, active: true,
      });
      await addHistory(user._id, 'ADD_USER_PRODUCT', { productName: p.name, cost: p.cost });
      created.set(key, p); r._item = p;
    }

    // 2. Set each line to the sheet's numbers
    for (const r of valid) {
      const p = r._item, loc = r._loc, locId = String(loc._id);
      const line = await getOrCreateStock(user._id, outlet._id, locId, p._id);
      const size = Math.max(1, Number(p.bottleSizeMl || 1));
      const prevFull = line.fullBottles, prevOpen = Math.round(line.openMl);
      const deltaMl = (r.openMl + r.fullBottles * size) - (prevOpen + prevFull * size);
      line.fullBottles = r.fullBottles; line.openMl = r.openMl;
      await line.save();
      await mirrorShiftMl(user._id, outlet._id, locId, p, deltaMl).catch(() => {});
      await InventoryLog.create({
        userId: user._id, outletId: outlet._id, outletName: outlet.name,
        locationId: locId, locationName: loc.name,
        productId: p._id, productName: p.name, category: p.category, bottleSizeMl: p.bottleSizeMl,
        type: 'opening',
        openingFullBottles: prevFull, openingOpenMl: prevOpen,
        closingFullBottles: r.fullBottles, closingOpenMl: r.openMl,
        emptyBottles: 0, remainingMl: r.openMl,
        consumedMl: 0, consumedBottles: 0, totalSell: 0,
        adjustmentMl: deltaMl, adjustmentBottles: r.fullBottles - prevFull,
        note: 'Opening stock',
        at: new Date(),
      });
      if ((p.outletIds || []).length && !p.outletIds.some(id => String(id) === String(outlet._id)))
        await UserProduct.updateOne({ _id: p._id }, { $addToSet: { outletIds: outlet._id } });
      await addHistory(user._id, 'OPENING_STOCK', { outletId: outlet._id, outletName: outlet.name, locationId: locId, locationName: loc.name,
        productId: p._id, productName: p.name, quantity: r.fullBottles, qty: r.fullBottles, landingPrice: r.landingPrice,
        reason: 'Opening stock' });
    }

    // 3. Landing cost per product for this outlet — bottle-weighted across its rows
    const byProduct = new Map();
    for (const r of valid) {
      if (!r.landingPrice) continue;
      const g = byProduct.get(String(r._item._id)) || { p: r._item, value: 0, bottles: 0, last: r.landingPrice };
      const b = r.fullBottles + r.openMl / Math.max(1, Number(r._item.bottleSizeMl || 1));
      g.value += b * r.landingPrice; g.bottles += b; g.last = r.landingPrice;
      byProduct.set(String(r._item._id), g);
    }
    for (const g of byProduct.values()) {
      const p = await UserProduct.findById(g.p._id);
      setLandingCost(p, outlet._id, g.bottles > 0 ? g.value / g.bottles : g.last, g.last);
      await p.save();
    }

    if (created.size) scheduleAutoMap(user._id, 3000);
    res.json({ ok: true, outlet: outlet.name, user: user.brandName, summary: { ...summary, imported: valid.length }, rows: clean(result) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// ── Admin: a customer's product list from Excel ──────────────────────────────
// One row per bottle: Product, Size (ML), Category, Full Bottle Weight (g),
// then one "Price - <outlet>" column per outlet. A price switches the bottle on
// at that outlet at that selling price; a blank price leaves that outlet as it
// is. Bottles must be in Master Bottles (others are flagged, not added).
// Rows with no price at all are skipped. Uploading again just updates prices.
const priceColOutlet = (h, outlets) => {
  const raw = String(h || '').trim();
  const m = raw.match(/^(?:selling\s*)?price\s*(?:[-–—:(]\s*|\s+at\s+|\s+)(.+?)\)?$/i);
  const name = normName(m ? m[1] : raw);
  return outlets.find(o => normName(o.name) === name) || null;
};
const PRODUCT_IMPORT_HEADERS = {
  product: ['product', 'productname', 'bottle', 'bottlename', 'brand', 'brandname', 'name', 'item', 'itemname'],
  barcode: ['barcode', 'ean', 'eancode'],
  size:    ['size', 'sizeml', 'bottlesize', 'bottlesizeml', 'ml'],
  weight:  ['fullbottleweight', 'fullbottleweightg', 'fullweight', 'weight', 'weightg', 'bottleweight'],
};

app.get('/api/admin/product-import/template.xlsx', adminMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.query.userId).lean().catch(() => null);
    if (!user) return res.status(400).json({ error: 'Select a customer' });
    const outlets = (await Outlet.find({ userId: user._id, active: { $ne: false } }).sort({ createdAt: 1 }).lean());
    const [masters, mine] = await Promise.all([
      MasterBottle.find({}).select('name category bottleSizeMl barcode avgFullWeightG').lean(),
      UserProduct.find({ userId: user._id }).select('masterBottleId outletIds outletPrices cost').lean(),
    ]);
    const byMaster = new Map(mine.map(p => [String(p.masterBottleId), p]));
    masters.sort((a, b) => String(a.category || '').localeCompare(String(b.category || '')) || String(a.name).localeCompare(String(b.name)) || a.bottleSizeMl - b.bottleSizeMl);
    const head = ['Product', 'Size (ML)', 'Category', 'Full Bottle Weight (g)', ...outlets.map(o => `Price - ${o.name}`)];
    const rows = [head];
    for (const m of masters) {
      const p = byMaster.get(String(m._id));
      const priceAt = o => {
        if (!p) return '';
        const on = !(p.outletIds || []).length || p.outletIds.some(id => String(id) === String(o._id));
        if (!on) return '';
        const op = (p.outletPrices || []).find(x => String(x.outletId) === String(o._id));
        return op?.price || p.cost || '';
      };
      rows.push([m.name, Number(m.bottleSizeMl) || '', m.category || '', '', ...outlets.map(priceAt)]);
    }
    sendXlsx(res, `SIROO_Products_${fileSafe(user.brandName)}.xlsx`, rows);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.post('/api/admin/product-import', adminMiddleware, async (req, res) => {
  try {
    const { userId, file, fileName, commit } = req.body;
    const user = await User.findById(userId).lean().catch(() => null);
    if (!user) return res.status(400).json({ error: 'Select a customer' });
    const outlets = await Outlet.find({ userId: user._id }).sort({ createdAt: 1 }).lean();
    if (!outlets.length) return res.status(400).json({ error: 'This customer has no outlets yet — create an outlet first' });
    const { rows } = readSpreadsheet(file, fileName);

    // header row: a product column and at least one price column
    let headerRow = -1, map = {}, priceCols = [];
    for (let i = 0; i < Math.min(rows.length, 15) && headerRow < 0; i++) {
      const m = {}, pc = [];
      (rows[i] || []).forEach((h, col) => {
        const n = normHeader(h);
        if (!n) return;
        for (const [f, names] of Object.entries(PRODUCT_IMPORT_HEADERS)) if (m[f] == null && names.includes(n)) { m[f] = col; return; }
        const o = /price/i.test(String(h)) || outlets.some(x => normName(x.name) === normName(h)) ? priceColOutlet(h, outlets) : null;
        if (o && !pc.some(x => String(x.outlet._id) === String(o._id))) pc.push({ col, outlet: o });
      });
      if ((m.product != null || m.barcode != null) && pc.length) { headerRow = i; map = m; priceCols = pc; }
    }
    if (headerRow < 0) return res.status(400).json({ error: `Could not find the header row. The sheet needs a "Product" column and a "Price - <outlet>" column for each outlet (outlets: ${outlets.map(o => o.name).join(', ')}) — download the template to see the layout` });

    const masters = await MasterBottle.find({}).select('-image').lean();
    const matchMaster = productMatcher(masters);
    const mine = await UserProduct.find({ userId: user._id });
    const byMaster = new Map(mine.map(p => [String(p.masterBottleId), p]));
    const get = (r, f) => (map[f] != null ? String(r[map[f]] ?? '').trim() : '');

    let skipped = 0;
    const seen = new Set(), result = [];
    for (let i = headerRow + 1; i < rows.length; i++) {
      const r = rows[i] || [];
      if (!r.some(c => String(c ?? '').trim())) continue;
      const name = get(r, 'product'), barcode = get(r, 'barcode');
      if (!name && !barcode && /total/i.test(r.join(' '))) continue;
      const prices = [];
      const out = { row: i + 1, product: name || barcode, status: 'ok', messages: [], prices: {} };
      const err = m => { out.status = 'error'; out.messages.push(m); };
      for (const { col, outlet } of priceCols) {
        const v = cellNum(r[col]);
        if (v == null || v === 0) continue;
        if (Number.isNaN(v) || v < 0) { err(`Price for ${outlet.name} must be a number above zero`); continue; }
        prices.push({ outlet, price: round2(v) }); out.prices[outlet.name] = round2(v);
      }
      if (!prices.length && out.status === 'ok') { skipped++; continue; }
      const sheetSize = cellSize(get(r, 'size'));
      if (sheetSize > 0) out.sheetSize = sheetSize;
      else if (Number.isNaN(sheetSize)) out.messages.push(`Size "${get(r, 'size')}" not understood — matched by name only`);
      const m = matchMaster({ barcode, name, size: sheetSize });
      if (!m.item) { err(`${m.error} in Master Bottles — add it there first, then upload again`); out.unknownBottle = m.unknown; }
      else {
        const k = String(m.item._id);
        out._k = k;
        if (m.close) { out.messages.push(m.note); out.sheetName = name; }
        out.product = m.item.name; out.bottleSizeMl = m.item.bottleSizeMl; out.category = m.item.category;
        out._master = m.item; out._prices = prices; out._existing = byMaster.get(k) || null;
        out.isNew = !out._existing;
        const w = cellNum(get(r, 'weight'));
        if (w != null && (Number.isNaN(w) || w <= 0)) err('Full Bottle Weight must be grams above zero (or blank for the admin average)');
        else if (w) out._weight = w;
        if (!out._existing && !out._weight && !(Number(m.item.avgFullWeightG) > 0))
          err('No admin average weight for this bottle — fill in "Full Bottle Weight (g)" or set the average in Master Bottles');
        const off = outlets.filter(o => o.active === false && prices.some(p => String(p.outlet._id) === String(o._id)));
        if (off.length) out.messages.push(`${off.map(o => o.name).join(', ')} is inactive`);
      }
      if (out.status === 'ok' && out.messages.length) out.status = 'warning';
      result.push(out);
      if (result.length > IMPORT_MAX_ROWS) return res.status(400).json({ error: `Too many rows — ${IMPORT_MAX_ROWS} max per file` });
    }
    // a bottle listed twice: neither row is imported (no guessing which price is right)
    const byK = new Map();
    for (const r of result) if (r._k) byK.set(r._k, [...(byK.get(r._k) || []), r]);
    for (const list of byK.values()) if (list.length > 1)
      for (const r of list) { r.status = 'error'; r.messages.push(`${r.product} (${r.bottleSizeMl} ML) is listed ${list.length} times (rows ${list.map(x => x.row).join(', ')}) — keep one row`); }
    const valid = result.filter(r => r.status !== 'error');
    const summary = { rows: result.length, valid: valid.length, errors: result.length - valid.length, skipped,
      newProducts: valid.filter(r => r.isNew).length, updated: valid.filter(r => !r.isNew).length,
      outlets: priceCols.map(p => p.outlet.name) };
    const clean = rs => rs.map(({ _master, _prices, _existing, _weight, _k, ...x }) => x);
    if (!result.length) return res.status(400).json({ error: 'No prices filled in — type a selling price under an outlet for each bottle to add' });
    if (!commit) return res.json({ preview: true, user: user.brandName, summary, rows: clean(result) });
    if (!valid.length) return res.status(400).json({ error: 'There are no valid rows to import', summary, rows: clean(result) });

    let added = 0, updated = 0;
    const failed = [];
    for (const r of valid) {
      const master = r._master;
      try {
        const { density } = await densityInfo({ category: master.category, masterBottleId: master._id });
        const opts = { adminAvg: Number(master.avgFullWeightG || 0), sizeMl: master.bottleSizeMl, density, outlets };
        const sheet = r._prices.map(({ outlet, price }) => ({ outletId: String(outlet._id), price,
          ...(r._weight ? { fullBottleWeightG: r._weight } : (r._existing ? { fullBottleWeightG: '' } : { useAdminWeight: true })) }));
        if (r._existing) {
          const p = r._existing;
          // outlets the bottle is already on keep their price and weight
          const onNow = (p.outletIds || []).length ? p.outletIds.map(String) : outlets.map(o => String(o._id));
          const keep = onNow.filter(id => !sheet.some(s => s.outletId === id)).map(id => ({ outletId: id, price: '', fullBottleWeightG: '' }));
          const clean = await cleanOutletSettings(user._id, p, [...sheet, ...keep], opts);
          Object.assign(p, outletFields(clean, p.barPrices || []));
          if (p.active === false) p.active = true;
          await p.save();
          updated++;
        } else {
          const clean = await cleanOutletSettings(user._id, null, sheet, opts);
          const fields = outletFields(clean, []);
          const p = await UserProduct.create({
            userId: user._id, masterBottleId: master._id, name: master.name, category: master.category,
            bottleSizeMl: master.bottleSizeMl, barcode: master.barcode, active: true,
            emptyBottleWeightG: Math.round(fields.fullBottleWeightG - master.bottleSizeMl * density), ...fields,
          });
          await addHistory(user._id, 'ADD_USER_PRODUCT', { productName: p.name, cost: p.cost });
          added++;
        }
      } catch (e) { failed.push({ row: r.row, product: r.product, error: e.message }); }
    }
    if (added) scheduleAutoMap(user._id, 3000);
    res.json({ ok: true, user: user.brandName, summary: { ...summary, added, updatedDone: updated, failed: failed.length }, failed, rows: clean(result) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// ── User: Stock Room purchases from Excel ───────────────────────────────────
// Every row is a purchase: the bottles are ADDED to the Stock Room and the
// landing price goes into the weighted average. Uploading the same file twice
// would add it twice, so that needs an explicit confirmation.
app.get('/api/stock/import/template.xlsx', authMiddleware, subscriptionCheck, requireSection('addstock'), guardOutlet, async (req, res) => {
  try {
    const outlet = req.query.outletId ? await Outlet.findOne({ _id: req.query.outletId, userId: req.auth.userId }).catch(() => null) : null;
    const products = outlet ? await templateProducts(req.auth.userId, outlet._id) : [];
    sendXlsx(res, `SIROO_Purchase_${fileSafe(outlet?.name || 'Template')}.xlsx`, importTemplate('purchase', { products, outlet }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/stock/import', authMiddleware, subscriptionCheck, requireSection('addstock'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, file, fileName, commit, allowDuplicateFile } = req.body;
    const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId });
    const loc = outlet?.bars.find(b => String(b._id) === String(locationId));
    if (!loc || loc.type !== 'stockroom') return res.status(400).json({ error: 'Stock can only be imported into a Stock Room' });
    const { rows, hash } = readSpreadsheet(file, fileName);
    const sheet = sheetRecords(rows);
    const columns = sheet.columns;
    // the template lists every bottle — rows with no quantity (blank or 0) are skipped
    const records = sheet.records.filter(r => { const q = cellNum(r.fullBottles); return !(q == null || q === 0); });
    const skipped = sheet.records.length - records.length;
    if (!records.length) return res.status(400).json({ error: sheet.records.length
      ? 'No quantities filled in — type the number of bottles next to the bottles you bought'
      : 'No rows found under the header row' });
    if (!columns.includes('landingPrice')) return res.status(400).json({ error: 'The sheet needs a "Landing Price" column (price per bottle)' });

    const matchProduct = productMatcher(await UserProduct.find({ userId: req.auth.userId }));
    const result = records.map(rec => {
      const out = { row: rec.rowNo, product: rec.product || rec.barcode, status: 'ok', messages: [] };
      const err = m => { out.status = 'error'; out.messages.push(m); };
      const m = matchProduct({ barcode: rec.barcode, name: rec.product, size: cellSize(rec.size) });
      if (!m.item) { err(`${m.error} in your product list — add it under Products first`); out.unknownBottle = m.unknown; }
      else {
        out.product = m.item.name; out.bottleSizeMl = m.item.bottleSizeMl; out._item = m.item;
        if (m.close) out.messages.push(m.note);
        if ((m.item.outletIds || []).length && !m.item.outletIds.some(id => String(id) === String(outlet._id)))
          out.messages.push(`Not ticked for ${outlet.name} yet — it will be switched on there`);
      }
      const qty = cellNum(rec.fullBottles);
      if (qty == null || Number.isNaN(qty) || qty <= 0 || !Number.isInteger(qty)) err('Quantity must be a whole number of bottles above zero');
      else out.quantity = qty;
      const lp = cellNum(rec.landingPrice);
      if (lp == null || Number.isNaN(lp) || lp <= 0) err('Landing price per bottle is missing');
      else { out.landingPrice = round2(lp); out.landingValue = round2(lp * (out.quantity || 0)); }
      if (out.status === 'ok' && out.messages.length) out.status = 'warning';
      return out;
    });

    const valid = result.filter(r => r.status !== 'error');
    const dup = await History.findOne({ userId: req.auth.userId, action: 'STOCK_IMPORT', fileHash: hash, outletId: outlet._id }).sort({ at: -1 });
    const summary = { rows: result.length, valid: valid.length, errors: result.length - valid.length,
                      bottles: valid.reduce((a, r) => a + r.quantity, 0),
                      landingValue: round2(valid.reduce((a, r) => a + r.landingValue, 0)),
                      skipped, duplicateOf: dup ? dup.at : null };
    const clean = rs => rs.map(({ _item, ...r }) => r);
    if (!commit) return res.json({ preview: true, summary, rows: clean(result) });
    if (!valid.length) return res.status(400).json({ error: 'There are no valid rows to import', summary, rows: clean(result) });
    if (dup && !allowDuplicateFile)
      return res.status(409).json({ error: `This same file was already imported on ${dup.at.toLocaleDateString('en-IN')}. Importing it again adds the bottles again.`, summary, rows: clean(result) });

    for (const r of valid) {
      const p = await UserProduct.findById(r._item._id);       // fresh, so averages chain row by row
      if ((p.outletIds || []).length && !p.outletIds.some(id => String(id) === String(outlet._id))) p.outletIds.push(outlet._id);
      await applyPurchaseCost(req.auth.userId, p, outlet._id, r.quantity, r.landingPrice);
      const line = await getOrCreateStock(req.auth.userId, outlet._id, String(loc._id), p._id);
      line.fullBottles += r.quantity;
      await line.save();
      await addHistory(req.auth.userId, 'ADD_STOCK', { outletId: outlet._id, locationId: String(loc._id), productId: p._id, productName: p.name,
        qty: r.quantity, outletName: outlet.name, locationName: loc.name,
        landingPrice: r.landingPrice, landingValue: r.landingValue });
    }
    await addHistory(req.auth.userId, 'STOCK_IMPORT', { outletId: outlet._id, outletName: outlet.name, locationId: String(loc._id), locationName: loc.name,
      quantity: summary.bottles, landingValue: summary.landingValue, fileHash: hash,
      reason: `${valid.length} row(s) from ${String(fileName || 'file').slice(0, 80)}` });

    res.json({ ok: true, summary: { ...summary, imported: valid.length }, rows: clean(result),
      stock: await enrichStock(req.auth.userId, outlet._id, String(loc._id)) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// ── Inventory ───────────────────────────────────────────────────────────────
app.post('/api/inventory/closing', authMiddleware, subscriptionCheck, requireSection('inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, productId, emptyBottles, type = 'closing', closingFullBottles: closingFullInput } = req.body;
    let { remainingMl, countMethod = 'empty' } = req.body;
    const product = await UserProduct.findOne({ _id: productId, userId: req.auth.userId });
    if (!product) return res.status(400).json({ error: 'Product not found' });
    const beer = isBottleBeer(product.category);            // bottled beer: counted in bottles only
    if (beer) { countMethod = 'full'; remainingMl = 0; }
    if (!['empty','full'].includes(countMethod)) return res.status(400).json({ error: 'Invalid count method' });
    const outlet = await Outlet.findById(outletId);
    const loc = outlet?.bars?.find(b => b._id?.toString() === locationId);
    const line = await getOrCreateStock(req.auth.userId, outletId, locationId, productId);
    const openingFullBottles = line.fullBottles;
    const openingOpenMl      = Math.round(line.openMl);

    if (countMethod === 'full') {
      const cf = Number(closingFullInput);
      if (closingFullInput === undefined || closingFullInput === null || closingFullInput === '' || isNaN(cf))
        return res.status(400).json({ error: 'Enter the remaining full bottle count' });
      if (cf < 0) return res.status(400).json({ error: 'Full bottle count cannot be negative' });
      if (cf > openingFullBottles)
        return res.status(400).json({ error: `Remaining full bottles (${cf}) cannot exceed the opening count of ${openingFullBottles}` });
    }
    const size = Math.max(1, Number(product.bottleSizeMl || 1));
    // Open bottles weighed one after another (up to 5) are added into ONE figure:
    // whatever goes past a bottle's size becomes full bottles. Nothing is kept per
    // bottle — the count is saved as one entry like any other.
    let openList = null, carry = 0;
    if (!beer && Array.isArray(req.body.openBottlesMl)) {
      openList = req.body.openBottlesMl.map(Number).filter(n => Number.isFinite(n) && n > 0);
      if (openList.length > 5) return res.status(400).json({ error: 'At most 5 open bottles can be counted together' });
      if (openList.some(n => n > size + FULL_BOTTLE_TOLERANCE_ML))
        return res.status(400).json({ error: `An open bottle reading is more than the bottle size of ${size} ML` });
      openList = openList.map(n => Math.min(size, snapFullBottle(n, size)));
      if (countMethod === 'full' && Number(closingFullInput) + openList.length > openingFullBottles + (openingOpenMl > 0 ? 1 : 0))
        return res.status(400).json({ error: `${Number(closingFullInput)} full + ${openList.length} open bottle(s) is more bottles than the opening stock (${openingFullBottles} full${openingOpenMl > 0 ? ' + 1 open' : ''})` });
      const total = openList.reduce((a, n) => a + n, 0);
      carry = Math.floor(total / size);
      remainingMl = Math.round(total - carry * size);
    } else {
      // Within ±10 ML of the bottle size counts as a full bottle (746 of 750 → 750)
      remainingMl = snapFullBottle(remainingMl, product.bottleSizeMl);
      if (Number(remainingMl || 0) > product.bottleSizeMl)
        return res.status(400).json({ error: `Remaining ML cannot exceed the bottle size of ${product.bottleSizeMl} ML` });
    }

    // Consumption calc — passes opening state and the selected count method
    const calc = openList
      ? calculateConsumption({
          openingFullBottles, openingOpenMl, remainingMl, bottleSizeMl: size, cost: priceAt(product, locationId, outletId),
          countMethod: 'full',
          // sealed bottles (typed, or opening − empties − bottles now open) + what the open bottles add up to
          closingFullBottles: (countMethod === 'full'
            ? Number(closingFullInput)
            : Math.max(0, openingFullBottles - Number(emptyBottles || 0) - openList.length)) + carry,
        })
      : calculateConsumption({
          openingFullBottles,
          openingOpenMl,
          emptyBottles,
          remainingMl,
          bottleSizeMl: product.bottleSizeMl,
          cost: priceAt(product, locationId, outletId),
          countMethod,
          closingFullBottles: closingFullInput,
        });

    const closingOpenMl = Math.max(0, Number(remainingMl || 0));
    line.fullBottles    = calc.closingFullBottles;
    line.openMl         = closingOpenMl;
    await line.save();

    const log = await InventoryLog.create({
      userId: req.auth.userId,
      outletId, outletName: outlet?.name || '',
      locationId, locationName: loc?.name || '',
      productId, productName: product.name,
      category: product.category,
      bottleSizeMl: product.bottleSizeMl,
      type,
      countMethod,
      openingFullBottles, openingOpenMl,
      // In full-count mode the emptied bottles are derived from the difference
      emptyBottles:     countMethod === 'full' ? calc.consumedBottles : Number(emptyBottles || 0),
      remainingMl:      Math.round(Number(remainingMl || 0)),
      closingFullBottles: calc.closingFullBottles,
      closingOpenMl,
      consumedMl:      calc.consumedMl,
      consumedBottles: calc.consumedBottles,
      totalSell:       calc.totalSell,
      at: new Date(),
    });
    // The count is the anchor: bank the variance for the period just ended and
    // reset the mirror to what was actually measured.
    // The settlement is linked to this count and its figures are copied onto it
    // (POS sold, NC, variance for bills since the previous count).
    const settlement = await settleMirror({
      userId: req.auth.userId, outletId, locationId, productId,
      actualFullBottles: calc.closingFullBottles,
      actualOpenMl: closingOpenMl,
      physicalConsumedMl: calc.consumedMl,
      reason: 'count',
      inventoryLogId: log._id,
      product,
    }).catch(err => { console.error('[POS] settle failed', err); return null; });

    const [, fresh] = await Promise.all([
      addHistory(req.auth.userId, 'INVENTORY_CLOSING', { outletId, outletName: outlet?.name, locationId, locationName: loc?.name, productId: product._id, productName: product.name, consumedMl: calc.consumedMl, totalSell: calc.totalSell }),
      settlement ? InventoryLog.findById(log._id) : null,
    ]);
    res.json(fresh || log);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Active POS / sales-upload connections whose bills land at this bar
async function barSalesConfigs(userId, outletId, locationId) {
  const list = await PosConfig.find({ userId, siRooOutletId: outletId, active: true }).select('posName locationId lastEventAt label').lean();
  return list.filter(c => !c.locationId || String(c.locationId) === String(locationId));
}

// Live variance on the count screen: what was billed for this bottle at this bar
// since its last count (the same window the count will be compared on). One
// small read per bottle picked — the variance itself is worked out in the app
// as the count is typed.
app.get('/api/inventory/pos-preview', authMiddleware, subscriptionCheck, requireSection('inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, productId } = req.query;
    const userId = req.auth.userId;
    if (!outletId || !locationId || !productId) return res.status(400).json({ error: 'outletId, locationId and productId are needed' });
    const bar = await isBar(outletId, locationId);
    if (!bar) return res.json({ atBar: false, message: 'Variance is worked out at bars — the Stock Room is not billed' });
    const [cfgs, m] = await Promise.all([
      barSalesConfigs(userId, outletId, locationId),
      PosStock.findOne({ userId, outletId, locationId, productId }).select('anchoredAt posConsumedMl posQty posLines ncMl ncQty').lean(),
    ]);
    const lastCount = m?.anchoredAt ? null : await InventoryLog.findOne({ userId, outletId, locationId, productId, type: 'closing' }).sort({ at: -1 }).select('at').lean();
    const since = m?.anchoredAt || lastCount?.at || null;
    if (!cfgs.length) return res.json({ atBar: true, source: null, salesUpdated: false, since,
      message: 'Sales are not updated — this bar has no POS connection or sales upload' });
    const pos = cfgs.filter(c => c.posName !== 'upload'), upload = cfgs.filter(c => c.posName === 'upload');
    // POS: the connection's last bill time says whether bills are coming in; an
    // upload bar: any uploaded sale since the last count
    const lastBill = pos.map(c => c.lastEventAt).filter(Boolean).sort((a, b) => new Date(b) - new Date(a))[0] || null;
    const [lastUpload, unmapped] = await Promise.all([
      upload.length ? PosSale.findOne({ posConfigId: { $in: upload.map(c => c._id) }, ...(since ? { soldAt: { $gt: since } } : {}) }).select('soldAt').lean() : null,
      pos.length ? PosUnmapped.find({ posConfigId: { $in: pos.map(c => c._id) }, ignored: { $ne: true }, ...(since ? { lastSeenAt: { $gt: since } } : {}) })
        .select('posItemName posCategory posGroup').limit(500).lean()
        .then(list => list.filter(u => posItemKind({ group: u.posGroup, category: u.posCategory, name: u.posItemName }) !== 'food').length) : 0,
    ]);
    const billsSince = Boolean(lastBill) && (!since || new Date(lastBill) > new Date(since));
    const salesUpdated = billsSince || Boolean(lastUpload) || (m?.posLines > 0);
    const lastSale = { soldAt: [lastBill, lastUpload?.soldAt].filter(Boolean).sort((a, b) => new Date(b) - new Date(a))[0] || null };
    const source = pos.length && upload.length ? 'both' : pos.length ? 'pos' : 'upload';
    res.json({
      atBar: true, source, salesUpdated, since, lastSaleAt: lastSale?.soldAt || null,
      soldMl: Math.round(m?.posConsumedMl || 0), soldQty: m?.posQty || 0, lines: m?.posLines || 0,
      ncMl: Math.round(m?.ncMl || 0), ncQty: m?.ncQty || 0, unmappedItems: unmapped,
      message: salesUpdated ? '' : (upload.length && !pos.length
        ? 'Sales are not updated — upload the sales for this bar first'
        : 'Sales are not updated — no bills from the POS since the last count'),
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Delete a saved count (Recent Inventory ⋯ Delete Record) so it can be taken
// again. Only the latest entry for that bottle at that place. Stock goes back to
// what it was before the count, and the POS comparison that count closed is
// re-opened (its bills count towards the next count instead).
app.delete('/api/inventory/logs/:id', authMiddleware, subscriptionCheck, requireSection('inventory'), async (req, res) => {
  try {
    if (!canEdit(req)) return res.status(403).json({ error: 'Your login cannot delete saved entries' });
    const userId = req.auth.userId;
    const log = await InventoryLog.findOne({ _id: req.params.id, userId });
    if (!log) return res.status(404).json({ error: 'Count not found' });
    if (log.type !== 'closing') return res.status(400).json({ error: 'Only inventory counts can be deleted here' });
    if (!canUseOutlet(req, log.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
    const key = { userId, outletId: log.outletId, locationId: log.locationId, productId: log.productId };
    const later = await InventoryLog.findOne({ ...key, _id: { $ne: log._id }, at: { $gte: log.at } }).select('at type').lean();
    if (later) return res.status(409).json({ error: `Only the latest entry can be deleted — ${log.productName} has a newer ${later.type === 'closing' ? 'count' : later.type} (${new Date(later.at).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })})` });
    const product = await UserProduct.findOne({ _id: log.productId, userId }).select('bottleSizeMl').lean();
    const size = Math.max(1, Number(log.bottleSizeMl || product?.bottleSizeMl || 750));
    // what the count took away (or added) — put back
    const backMl = (Number(log.openingFullBottles || 0) - Number(log.closingFullBottles || 0)) * size
                 + (Math.round(Number(log.openingOpenMl || 0)) - Math.round(Number(log.closingOpenMl || 0)));
    const line = await Stock.findOne(key);
    if (line && backMl) {
      const total = Math.max(0, Number(line.fullBottles || 0) * size + Number(line.openMl || 0) + backMl);
      line.fullBottles = Math.floor(total / size);
      line.openMl = Math.round(total - line.fullBottles * size);
      await line.save();
    }
    // re-open the POS comparison this count closed
    const st = log.settlementId ? await PosSettlement.findById(log.settlementId) : await PosSettlement.findOne({ inventoryLogId: log._id });
    if (st) {
      const m = await PosStock.findOne(key);
      if (m) {
        m.posConsumedMl = Number(m.posConsumedMl || 0) + Number(st.posConsumedMl || 0);
        m.ncMl          = Number(m.ncMl || 0) + Number(st.ncMl || 0);
        m.posQty        = Number(m.posQty || 0) + Number(st.posQty || 0);
        m.ncQty         = Number(m.ncQty || 0) + Number(st.ncQty || 0);
        m.posLines      = Number(m.posLines || 0) + Number(st.posLines || 0);
        m.posSalesValue = Number(m.posSalesValue || 0) + Number(st.posSalesValue || 0);
        if (st.periodFrom) m.anchoredAt = st.periodFrom;
        if (st.mirrorBeforeMl != null && st.actualAfterMl != null) {
          const total = m.fullBottles * size + m.openMl + (Number(st.mirrorBeforeMl) - Number(st.actualAfterMl));
          m.fullBottles = Math.floor(total / size);
          m.openMl = Math.round(total - m.fullBottles * size);
        }
        await m.save();
      }
      await PosSettlement.deleteOne({ _id: st._id });
    }
    // the count's own line in History goes too; a "count deleted" line records it
    await History.deleteOne({ userId, action: 'INVENTORY_CLOSING', productId: log.productId, locationId: log.locationId,
      at: { $gte: new Date(log.at.getTime() - 15000), $lte: new Date(log.at.getTime() + 15000) } }).catch(() => {});
    await InventoryLog.deleteOne({ _id: log._id });
    await addHistory(userId, 'INVENTORY_DELETE', { outletId: log.outletId, outletName: log.outletName, locationId: log.locationId, locationName: log.locationName,
      productId: log.productId, productName: log.productName,
      reason: `Count of ${new Date(log.at).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })} deleted — stock back to ${log.openingFullBottles} full + ${Math.round(log.openingOpenMl || 0)} ML` });
    res.json({ ok: true, productName: log.productName, openingFullBottles: log.openingFullBottles, openingOpenMl: Math.round(log.openingOpenMl || 0) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Change a saved count (Recent Inventory ⋯ Edit). Only the latest entry for that
// bottle at that place, so later counts never go out of step. Stock, the POS
// mirror and the count's variance move by the difference.
app.put('/api/inventory/logs/:id', authMiddleware, subscriptionCheck, requireSection('inventory'), async (req, res) => {
  try {
    if (!canEdit(req)) return res.status(403).json({ error: 'Your login cannot change saved entries' });
    const userId = req.auth.userId;
    const log = await InventoryLog.findOne({ _id: req.params.id, userId });
    if (!log) return res.status(404).json({ error: 'Count not found' });
    if (log.type !== 'closing') return res.status(400).json({ error: 'Only inventory counts can be changed here' });
    if (!canUseOutlet(req, log.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
    const key = { userId, outletId: log.outletId, locationId: log.locationId, productId: log.productId };
    const later = await InventoryLog.findOne({ ...key, _id: { $ne: log._id }, at: { $gte: log.at } }).select('at type').lean();
    if (later) return res.status(409).json({ error: `Only the latest entry can be changed — ${log.productName} has a newer ${later.type === 'closing' ? 'count' : later.type} (${new Date(later.at).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })})` });
    const product = await UserProduct.findOne({ _id: log.productId, userId });
    if (!product) return res.status(400).json({ error: 'This bottle is no longer in the product list' });
    const size = Math.max(1, Number(log.bottleSizeMl || product.bottleSizeMl || 1));
    const countMethod = req.body.countMethod || log.countMethod || 'empty';
    if (!['empty', 'full'].includes(countMethod)) return res.status(400).json({ error: 'Invalid count method' });
    const { closingFullBottles: cfIn, emptyBottles } = req.body;
    const openFull = Number(log.openingFullBottles || 0);
    if (countMethod === 'full') {
      const cf = Number(cfIn);
      if (cfIn === undefined || cfIn === null || cfIn === '' || isNaN(cf)) return res.status(400).json({ error: 'Enter the remaining full bottle count' });
      if (cf < 0 || !Number.isInteger(cf)) return res.status(400).json({ error: 'Full bottles must be a whole number' });
      if (cf > openFull) return res.status(400).json({ error: `Remaining full bottles (${cf}) cannot exceed the opening count of ${openFull}` });
    } else if (emptyBottles === undefined || emptyBottles === '' || isNaN(Number(emptyBottles)) || Number(emptyBottles) < 0) {
      return res.status(400).json({ error: 'Enter the empty bottle count' });
    }
    const remainingMl = snapFullBottle(req.body.remainingMl, size);
    if (remainingMl > size) return res.status(400).json({ error: `Remaining ML cannot exceed the bottle size of ${size} ML` });
    const calc = calculateConsumption({ openingFullBottles: openFull, openingOpenMl: log.openingOpenMl, emptyBottles, remainingMl,
      bottleSizeMl: size, cost: priceAt(product, log.locationId, log.outletId), countMethod, closingFullBottles: cfIn });
    const newOpen = Math.round(Math.max(0, Number(remainingMl || 0)));
    const dFull = calc.closingFullBottles - Number(log.closingFullBottles || 0);
    const dOpen = newOpen - Math.round(Number(log.closingOpenMl || 0));
    const before = { consumedMl: log.consumedMl, closingFullBottles: log.closingFullBottles, closingOpenMl: log.closingOpenMl };

    if (dFull || dOpen) {
      const line = await Stock.findOne(key);
      if (line) {
        line.fullBottles = Math.max(0, Number(line.fullBottles || 0) + dFull);
        line.openMl = Math.min(size, Math.max(0, Math.round(Number(line.openMl || 0) + dOpen)));
        await line.save();
      }
      const mirror = await PosStock.findOne(key);
      if (mirror) {
        const total = mirror.fullBottles * size + mirror.openMl + dFull * size + dOpen;
        mirror.fullBottles = Math.floor(total / size);
        mirror.openMl = Math.round(total - mirror.fullBottles * size);
        await mirror.save();
      }
    }
    const st = log.settlementId ? await PosSettlement.findById(log.settlementId) : await PosSettlement.findOne({ inventoryLogId: log._id });
    if (st) {
      st.physicalConsumedMl = calc.consumedMl;
      st.actualAfterMl = calc.closingFullBottles * size + newOpen;
      st.varianceMl = Math.round(calc.consumedMl - (st.posConsumedMl || 0) - (st.ncMl || 0));
      st.varianceValue = Math.round(st.varianceMl * (priceAt(product, log.locationId, log.outletId) / size));
      await st.save();
    }
    Object.assign(log, {
      countMethod,
      emptyBottles: countMethod === 'full' ? calc.consumedBottles : Number(emptyBottles || 0),
      remainingMl: newOpen, closingFullBottles: calc.closingFullBottles, closingOpenMl: newOpen,
      consumedMl: calc.consumedMl, consumedBottles: calc.consumedBottles, totalSell: calc.totalSell,
      ...(stealth() ? {} : { editedAt: new Date(), editedBy: req.auth.name || req.auth.email || '' }),
    });
    await log.save();
    if (st) await stampLogFromSettlement(st);
    await addHistory(userId, 'INVENTORY_EDIT', { outletId: log.outletId, outletName: log.outletName, locationId: log.locationId, locationName: log.locationName,
      productId: log.productId, productName: log.productName, consumedMl: calc.consumedMl, totalSell: calc.totalSell,
      reason: `Count changed — consumption ${before.consumedMl} → ${calc.consumedMl} ML (closing ${before.closingFullBottles} full + ${Math.round(before.closingOpenMl || 0)} ML → ${calc.closingFullBottles} full + ${newOpen} ML)` }, req);
    res.json(await InventoryLog.findById(log._id).lean());
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/inventory/no-inventory', authMiddleware, subscriptionCheck, async (req, res) => {
  await addHistory(req.auth.userId, 'NO_INVENTORY_TAKEN', req.body);
  res.json({ ok: true });
});

app.get('/api/inventory/recent', authMiddleware, subscriptionCheck, requireSection('inventory'), async (req, res) => {
  // Counts only — stock corrections and opening-stock imports are not inventory entries.
  // Optional: dates (6 AM trading days), a search on bottle / place, an outlet and place.
  const { from, to, q, outletId, locationId } = req.query;
  const f = { userId: req.auth.userId, type: { $nin: NOT_CONSUMPTION } };
  const at = (from || to) ? dayRange(from, to) : null; if (at) f.at = at;
  const allowed = allowedOutlets(req);
  if (outletId) f.outletId = outletId; else if (allowed) f.outletId = { $in: allowed };
  if (locationId) f.locationId = String(locationId);
  const term = String(q || '').trim().slice(0, 60);
  if (term) { const re = new RegExp(term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '.*'), 'i'); f.$or = [{ productName: re }, { locationName: re }, { category: re }]; }
  const logs = await InventoryLog.find(f).sort({ at: -1 }).limit(at || term ? 500 : 25).lean();
  // a count can be changed while it is the latest one for that bottle at that place
  // (worked out from this list — no extra read; saving re-checks everything)
  const k = l => `${l.outletId}|${l.locationId}|${l.productId}`;
  const seenKey = new Set();
  const upToNow = !to || (ymdOf(to) || '') >= tradingDay();     // a list that stops before today may miss the latest count
  res.json(logs.map(l => { const first = !seenKey.has(k(l)); seenKey.add(k(l)); return { ...l, editable: l.type === 'closing' && first && upToNow }; }));
});

// ── Reports & History ───────────────────────────────────────────────────────
// Current stock on hand for an outlet / location — powers the "Stock Check" report
// Inventory log types that change stock without anything being poured
const NOT_CONSUMPTION = ['adjustment', 'opening', 'wastage'];   // wastage moves the level but is not a sale

// ── Variance Report (Update 24.6) ─────────────────────────────────────────────
// Every bottle at each place of the outlet: counted ones first (latest count on
// top) with consumed vs POS sold + NC over the dates; bottles not counted in the
// dates at the bottom, with when they were last counted. Variance > 0 = short.
app.get('/api/reports/variance', authMiddleware, subscriptionCheck, requireSection('reports'), guardOutlet, async (req, res) => {
  try {
    const { from, to } = req.query;
    const start = dayFrom(from), end = dayTo(to);
    if (!start || !end) return res.status(400).json({ error: 'Choose a date range' });
    if (end - start > 186 * 86400000) return res.status(400).json({ error: 'Choose up to 6 months at a time' });
    const userId = req.auth.userId, pick = await reportPick(req), allowed = allowedOutlets(req);
    const ids = pick.outlets.length ? pick.outlets : allowed;
    const outlets = await Outlet.find({ userId, active: { $ne: false }, ...(ids ? { _id: { $in: ids } } : {}) }).sort({ name: 1 }).lean();
    if (!outlets.length) return res.status(404).json({ error: 'Outlet not found' });
    const prodIn = pick.products.length ? { productId: { $in: pick.products } } : {};
    const out = [];
    for (const outlet of outlets) {
    const outletId = String(outlet._id);
    const places = (outlet.bars || []).filter(b => b.active !== false && (pick.locations.length ? pick.has(pick.locations, b._id) : b.type !== 'stockroom'));
    if (!places.length) continue;
    const placeIds = places.map(b => String(b._id));
    const [stock, logs] = await Promise.all([
      Stock.find({ userId, outletId, locationId: { $in: placeIds }, ...prodIn }).select('productId locationId fullBottles openMl').lean(),
      InventoryLog.find({ userId, outletId, locationId: { $in: placeIds }, ...prodIn, type: { $in: ['closing', 'INVENTORY_CLOSING'] }, at: { $gte: start, $lte: end } })
        .select('productId locationId at consumedMl posSoldMl ncMl varianceMl posComparedAt').sort({ at: -1 }).lean(),
    ]);
    const key = (p, l) => `${p}|${l}`;
    const counted = new Map();
    for (const l of logs) {
      const k = key(l.productId, l.locationId);
      const g = counted.get(k) || { lastAt: l.at, counts: 0, consumedMl: 0, posSoldMl: 0, ncMl: 0, varianceMl: 0, compared: 0 };
      g.counts++; g.consumedMl += Number(l.consumedMl || 0);
      if (l.posComparedAt || l.varianceMl != null) { g.compared++; g.posSoldMl += Number(l.posSoldMl || 0); g.ncMl += Number(l.ncMl || 0); g.varianceMl += Number(l.varianceMl || 0); }
      counted.set(k, g);
    }
    const keys = new Set([...stock.map(x => key(x.productId, x.locationId)), ...counted.keys()]);
    const prodIds = [...new Set([...keys].map(k => k.split('|')[0]))];
    const prods = await productsById(prodIds);
    // not counted in these dates: when they were last counted before
    const missing = [...keys].filter(k => !counted.has(k));
    const before = new Map();
    if (missing.length) {
      const ids = [...new Set(missing.map(k => k.split('|')[0]))].map(id => new mongoose.Types.ObjectId(id));
      const rows = await InventoryLog.aggregate([
        { $match: { userId: new mongoose.Types.ObjectId(String(userId)), outletId: new mongoose.Types.ObjectId(String(outletId)), productId: { $in: ids },
                    locationId: { $in: placeIds }, type: { $in: ['closing', 'INVENTORY_CLOSING'] }, at: { $lt: start } } },
        { $sort: { at: -1 } }, { $group: { _id: { p: '$productId', l: '$locationId' }, at: { $first: '$at' } } }]);
      for (const r of rows) before.set(key(r._id.p, r._id.l), r.at);
    }
    const stockOf = new Map(stock.map(x => [key(x.productId, x.locationId), x]));
    for (const k of keys) {
      const [pid, lid] = k.split('|'), p = prods.get(pid), b = places.find(x => String(x._id) === lid);
      if (!p || !b || p.active === false) continue;
      const g = counted.get(k), st = stockOf.get(k), size = Math.max(1, Number(p.bottleSizeMl || 750));
      // a bottle never at this place (no stock, no count) is left out
      if (!g && !(st && (st.fullBottles > 0 || st.openMl > 0)) && !before.has(k)) continue;
      const perMl = priceAt(p, lid, outletId) / size;
      out.push({ productId: pid, productName: p.name, category: p.category || '', bottleSizeMl: size, outletId, outletName: outlet.name, locationId: lid, locationName: b.name,
        counted: !!g, counts: g?.counts || 0, lastCountAt: g?.lastAt || before.get(k) || null,
        consumedMl: g ? Math.round(g.consumedMl) : null, posCompared: !!g?.compared,
        posSoldMl: g?.compared ? Math.round(g.posSoldMl) : null, ncMl: g?.compared ? Math.round(g.ncMl) : null,
        varianceMl: g?.compared ? Math.round(g.varianceMl) : null, varianceValue: g?.compared ? Math.round(g.varianceMl * perMl) : null,
        stockFull: st?.fullBottles || 0, stockOpenMl: Math.round(st?.openMl || 0),
        note: g ? (g.compared ? '' : 'Counted — no POS sales to compare') : before.has(k) ? 'Not counted in these dates' : 'Never counted' });
    }
    }
    out.sort((a, b) => (b.counted - a.counted) || (a.counted ? new Date(b.lastCountAt) - new Date(a.lastCountAt) : a.productName.localeCompare(b.productName)));
    const done = out.filter(r => r.varianceMl != null);
    res.json({ from, to, rows: out, summary: { bottles: out.length, counted: out.filter(r => r.counted).length, notCounted: out.filter(r => !r.counted).length,
      shortMl: done.filter(r => r.varianceMl > 0).reduce((a, r) => a + r.varianceMl, 0), excessMl: done.filter(r => r.varianceMl < 0).reduce((a, r) => a - r.varianceMl, 0),
      totalVarianceValue: done.reduce((a, r) => a + r.varianceValue, 0) } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/reports/stock-check', authMiddleware, subscriptionCheck, requireSection('reports'), guardOutlet, async (req, res) => {
  try {
    const pick = await reportPick(req), allowed = allowedOutlets(req);
    const filter = { userId: req.auth.userId };
    if (allowed) filter.outletId = { $in: allowed };
    if (pick.outlets.length)   filter.outletId   = qIn(pick.outlets);
    if (pick.locations.length) filter.locationId = qIn(pick.locations);
    if (pick.products.length)  filter.productId  = qIn(pick.products);

    const lines   = await Stock.find(filter);
    const outlets = await Outlet.find({ userId: req.auth.userId });
    const outletById = new Map(outlets.map(o => [String(o._id), o]));
    const prodById = await productsById(lines.map(l => l.productId));

    const rows = [];
    let totalStockValue = 0, totalFullBottles = 0, totalOpenMl = 0;

    for (const line of lines) {
      const p = prodById.get(String(line.productId));
      if (!p) continue;
      const outlet = outletById.get(String(line.outletId));
      const loc    = outlet?.bars?.find(b => String(b._id) === String(line.locationId));
      const size   = Number(p.bottleSizeMl || 0) || 1;
      const totalMl     = line.fullBottles * size + line.openMl;
      const price       = priceAt(p, line.locationId, line.outletId);
      const landingCost = landingCostAt(p, line.outletId);
      const stockValue  = Math.round(stockValueOf(p, line));

      totalStockValue  += stockValue;
      totalFullBottles += line.fullBottles;
      totalOpenMl      += line.openMl;

      rows.push({
        _id: line._id,
        outletId: line.outletId,   outletName:   outlet?.name || '',
        locationId: line.locationId, locationName: loc?.name || '',
        locationType: loc?.type || '',
        productId: line.productId, productName: p.name,
        category: p.category, bottleSizeMl: p.bottleSizeMl, cost: price, landingCost,
        fullBottles: line.fullBottles,
        openMl: Math.round(line.openMl),
        totalMl: Math.round(totalMl),
        equivalentBottles: Math.round((totalMl / size) * 100) / 100,
        stockValue,
      });
    }

    rows.sort((a, b) =>
      (a.outletName || '').localeCompare(b.outletName || '') ||
      (a.locationName || '').localeCompare(b.locationName || '') ||
      (a.productName || '').localeCompare(b.productName || '')
    );

    res.json({
      rows,
      summary: {
        lines: rows.length,
        totalFullBottles,
        totalOpenMl: Math.round(totalOpenMl),
        totalStockValue,
        outOfStock: rows.filter(r => r.totalMl <= 0).length,
        // lines holding stock that has no landing cost yet (valued at 0)
        noLandingCost: rows.filter(r => !r.landingCost && r.totalMl > 0).length,
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/reports', authMiddleware, subscriptionCheck, requireSection('reports'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, productId, type, dateFrom, dateTo } = req.query;
    const filter = { userId: req.auth.userId };
    if (outletId)   filter.outletId   = outletId;
    if (locationId) filter.locationId = locationId;
    if (productId)  filter.productId  = productId;
    if (type)       filter.type       = type;
    const at = dayRange(dateFrom, dateTo); if (at) filter.at = at;

    // Merge inventory logs + history rows (add stock, assign, transfer)
    const [invLogs, histRows] = await Promise.all([
      InventoryLog.find(filter).sort({ at: -1 }).limit(500).lean(),
      History.find({
        userId: req.auth.userId,
        action: { $in: ['ADD_STOCK','ASSIGN','TRANSFER'] },
        ...(outletId ? { outletId } : {}),
        ...(dateFrom || dateTo ? { at: filter.at } : {}),
      }).sort({ at: -1 }).limit(500).lean(),
    ]);

    // Enrich inv logs (fill product details if missing from old records).
    // All products and outlets are fetched in one trip each, up front.
    const [stockLines, myOutlets] = await Promise.all([
      Stock.find({ userId: req.auth.userId }).select('productId outletId locationId fullBottles openMl').lean(),
      Outlet.find({ userId: req.auth.userId }).lean(),
    ]);
    const productCache = await productsById([...invLogs.map(l => l.productId), ...histRows.map(h => h.productId), ...stockLines.map(l => l.productId)]);
    const outletCache = new Map(myOutlets.map(o => [String(o._id), o]));
    async function productFor(id) { return id ? (productCache.get(String(id)) || null) : null; }

    const enriched = await Promise.all(invLogs.map(async (l) => {
      let row = { ...l };
      const p = await productFor(l.productId);
      if (!row.category || !row.bottleSizeMl) {
        if (p) { row.category = p.category; row.bottleSizeMl = p.bottleSizeMl; }
      }
      // Cost per bottle — never stored on the log, always resolved from the product
      if (row.cost == null || row.cost === '') row.cost = p ? priceAt(p, row.locationId, row.outletId) : '';
      // Corrections and opening stock are not consumption. Older correction
      // logs stored the drop as consumedMl — shown as an adjustment instead.
      if (NOT_CONSUMPTION.includes(row.type)) {
        if (row.adjustmentMl == null) {
          const size = Math.max(1, Number(row.bottleSizeMl || 1));
          row.adjustmentMl = Math.round((Number(row.closingOpenMl || 0) + Number(row.closingFullBottles || 0) * size)
                                      - (Number(row.openingOpenMl || 0) + Number(row.openingFullBottles || 0) * size));
        }
        row.consumedMl = null; row.consumedBottles = null; row.totalSell = 0;
      }
      if (!row.outletName) {
        const o = outletCache.get(String(l.outletId)) || null;
        if (o) {
          row.outletName = o.name;
          row.locationName = o.bars?.find(b => b._id?.toString() === l.locationId)?.name || '';
        }
      }
      return row;
    }));

    // Build history rows into same shape
    const histEnriched = await Promise.all(histRows.map(async h => {
      const p = await productFor(h.productId);
      return {
        _id: h._id, at: h.at,
        outletId: h.outletId, locationId: h.locationId || h.fromLocationId,
        productId: h.productId,
        outletName: h.outletName || '', locationName: h.locationName || h.fromLocationName || '',
        productName: h.productName || p?.name || '',
        category: p?.category || '', bottleSizeMl: p?.bottleSizeMl || '',
        cost: h.cost ?? (p ? priceAt(p, h.locationId || h.fromLocationId, h.outletId) : ''),
        type: h.action, openingFullBottles: '', openingOpenMl: '',
        closingFullBottles: '', closingOpenMl: '',
        consumedMl: h.consumedMl || '', totalSell: h.totalSell || '',
        quantity: h.quantity || h.qty || '',
        landingPrice: h.landingPrice ?? null, landingValue: h.landingValue ?? null,
        toLocationName: h.toLocationName || '',
      };
    }));

    const allRows = [...enriched, ...histEnriched].sort((a,b) => new Date(b.at) - new Date(a.at));

    const totalConsumption = enriched.reduce((a,l) => a + (NOT_CONSUMPTION.includes(l.type) ? 0 : (l.consumedMl || 0)), 0);
    const totalSell        = enriched.reduce((a,l) => a + (NOT_CONSUMPTION.includes(l.type) ? 0 : (l.totalSell  || 0)), 0);

    let stockValue = 0;
    for (const line of stockLines) {
      const p = productCache.get(String(line.productId));
      if (p) stockValue += stockValueOf(p, line);
    }

    res.json({ totalConsumption, totalSell, stockValue: Math.round(stockValue), rows: allRows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/history', authMiddleware, subscriptionCheck, requireSection('history'), async (req, res) => {
  const history = await History.find({ userId: req.auth.userId, action: { $ne: 'STOCK_IMPORT' }, hidden: { $ne: true } }).sort({ at: -1 }).limit(200).lean();
  // older records: no "imported from Excel" wording
  for (const h of history) if (typeof h.reason === 'string' && /excel import|opening stock import/i.test(h.reason)) h.reason = /opening/i.test(h.reason) ? 'Opening stock' : undefined;
  res.json(history);
});

// ── Sub-Users ───────────────────────────────────────────────────────────────
// ── Sub-Users ────────────────────────────────────────────────────────────────
// Owners manage their own staff. A sub-user can never reach these routes.
const ownerOnly = (req, res, next) =>
  isSub(req) ? res.status(403).json({ error: 'Only the account owner can manage sub-users' }) : next();

// The section catalogue the access step is built from
app.get('/api/sections', authMiddleware, (_, res) => res.json(SECTIONS));

// What the signed-in account is allowed to do — the client uses this to build the sidebar
app.get('/api/me/access', authMiddleware, subscriptionCheck, async (req, res) => {
  if (!isSub(req)) {
    return res.json({ isSubUser: false, sections: SECTION_KEYS, outletAccess: [], financialAccess: true, varianceAccess: true, editAccess: true, designation: null });
  }
  const sub = await SubUser.findById(req.auth.subUserId);
  if (!sub || sub.status !== 'Active') return res.status(403).json({ error: 'This account has been disabled.' });
  res.json({
    isSubUser: true, name: sub.name, designation: sub.designation,
    sections: sub.sections || [],
    outletAccess: (sub.outletAccess || []).map(String),
    financialAccess: Boolean(sub.financialAccess),
    varianceAccess: Boolean(sub.varianceAccess),
    editAccess: Boolean(sub.editAccess),
  });
});

app.get('/api/sub-users', authMiddleware, subscriptionCheck, ownerOnly, async (req, res) => {
  const subs = await SubUser.find({ userId: req.auth.userId }).select('-passwordHash').sort({ createdAt: -1 });
  res.json(subs);
});

// Creation, edit and delete now live on the admin side only.
app.post('/api/sub-users', authMiddleware, subscriptionCheck, (req, res) =>
  res.status(403).json({ error: 'Sub-users are set up by SIROO. Contact support to add a user.' }));
app.post('/api/sub-users/_disabled', authMiddleware, subscriptionCheck, ownerOnly, async (req, res) => {
  try {
    const { username, password, name, phone, email, designation,
            outletAccess = [], barAccess = [], sections = [], financialAccess } = req.body;

    if (!username || !String(username).trim()) return res.status(400).json({ error: 'Login ID is required' });
    if (!password || String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
    if (!name || !String(name).trim())           return res.status(400).json({ error: 'Name is required' });

    const uname = String(username).trim();
    const clash = await SubUser.findOne({ username: exactCi(uname) });
    if (clash) return res.status(409).json({ error: `Login ID "${uname}" is already taken` });
    if (await User.findOne({ email: uname.toLowerCase() }))
      return res.status(409).json({ error: 'That login ID collides with an owner account' });

    // Only outlets the owner actually has
    const owned = await Outlet.find({ userId: req.auth.userId }).select('_id');
    const ownedIds = owned.map(o => String(o._id));
    const outlets = (outletAccess || []).map(String).filter(id => ownedIds.includes(id));

    const sub = await SubUser.create({
      userId: req.auth.userId,
      username: uname,
      passwordHash: await bcrypt.hash(String(password), 12),
      name: String(name).trim(), phone, email, designation,
      outletAccess: outlets, barAccess,
      sections: (sections || []).filter(s => SECTION_KEYS.includes(s)),
      financialAccess: Boolean(financialAccess),
      status: 'Active', lastActive: 'New',
    });
    const out = sub.toObject(); delete out.passwordHash;
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/sub-users/:id', authMiddleware, subscriptionCheck, (req, res) =>
  res.status(403).json({ error: 'Sub-users are managed by SIROO. Contact support to make changes.' }));
app.put('/api/sub-users/_disabled/:id', authMiddleware, subscriptionCheck, ownerOnly, async (req, res) => {
  try {
    const sub = await SubUser.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!sub) return res.status(404).json({ error: 'Sub-user not found' });

    const { username, password, name, phone, email, designation,
            outletAccess, barAccess, sections, financialAccess, status } = req.body;

    if (username && String(username).trim() !== sub.username) {
      const uname = String(username).trim();
      const clash = await SubUser.findOne({ username: exactCi(uname), _id: { $ne: sub._id } });
      if (clash) return res.status(409).json({ error: `Login ID "${uname}" is already taken` });
      sub.username = uname;
    }
    if (password) {
      if (String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
      sub.passwordHash = await bcrypt.hash(String(password), 12);
      sub.tokensValidAfter = new Date();          // signs this staff member out everywhere
    }
    if (name !== undefined)        sub.name = name;
    if (phone !== undefined)       sub.phone = phone;
    if (email !== undefined)       sub.email = email;
    if (designation !== undefined) sub.designation = designation;
    if (barAccess !== undefined)   sub.barAccess = barAccess;
    if (status !== undefined)      sub.status = status;
    if (financialAccess !== undefined) sub.financialAccess = Boolean(financialAccess);
    if (sections !== undefined)    sub.sections = (sections || []).filter(s => SECTION_KEYS.includes(s));
    if (outletAccess !== undefined) {
      const owned = await Outlet.find({ userId: req.auth.userId }).select('_id');
      const ownedIds = owned.map(o => String(o._id));
      sub.outletAccess = (outletAccess || []).map(String).filter(id => ownedIds.includes(id));
    }
    await sub.save();
    const out = sub.toObject(); delete out.passwordHash;
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/sub-users/:id', authMiddleware, subscriptionCheck, (req, res) =>
  res.status(403).json({ error: 'Sub-users are managed by SIROO. Contact support to remove a user.' }));

// ── Scale Bridge Proxy ──────────────────────────────────────────────────────
app.get('/api/scale/status', async (_, res) => {
  const url = process.env.SCALE_BRIDGE_URL || 'http://127.0.0.1:5055';
  try { const r = await fetch(`${url}/status`); res.json(await r.json()); }
  catch { res.json({ connected: false, bridge: false, message: 'Scale bridge not running' }); }
});

app.post('/api/scale/connect', async (_, res) => {
  const url = process.env.SCALE_BRIDGE_URL || 'http://127.0.0.1:5055';
  try { const r = await fetch(`${url}/connect`, { method: 'POST' }); res.json(await r.json()); }
  catch { res.json({ connected: false, bridge: false, message: 'Scale bridge not running' }); }
});

// Scale reading → remaining ML for a bottle. The bottle's empty weight and the
// spirit's gram:ML ratio stay on the server; the scale only supplies grams.
async function scaleToRemaining(userId, productId, data, outletId) {
  const product = productId
    ? await UserProduct.findOne({ _id: productId, userId }).catch(() => null)
    : null;
  // Brand density (bar calibration → master bottle → category ratio)
  const dens = product ? await densityInfo(product) : { density: 1.0, source: 'default', needsBrandDensity: false };
  const gramToMlRatio = dens.density;
  const bottleSizeMl = product?.bottleSizeMl || 750;
  let remainingMl;
  if (data.weightG !== undefined && data.weightG !== null && data.weightG !== '') {
    // the empty glass weight of this bottle at this outlet
    const emptyG = product ? emptyWeightFor(productAtOutlet(product, outletId), gramToMlRatio) : 0;
    const liquidWeightG = Math.max(0, Number(data.weightG) - emptyG);
    remainingMl = Math.round(liquidWeightG / gramToMlRatio);
  } else {
    remainingMl = Number(data.remainingMl || 0);
  }
  remainingMl = Math.max(0, Math.min(bottleSizeMl, snapFullBottle(remainingMl, bottleSizeMl)));
  return { remainingMl, isFullBottle: remainingMl === bottleSizeMl, gramToMlRatio: round3(gramToMlRatio),
           densitySource: dens.source, needsBrandDensity: dens.needsBrandDensity };
}

// The browser reads the scale itself (the bridge runs on the bar's PC, which a
// live server can't reach) and sends the weight here to be turned into ML.
app.post('/api/scale/convert', authMiddleware, subscriptionCheck, requireSection('scale','inventory'), async (req, res) => {
  try {
    const { productId, weightG, remainingMl, outletId } = req.body;
    if ((weightG === undefined || weightG === null || weightG === '') && remainingMl === undefined)
      return res.status(400).json({ error: 'No scale reading received' });
    if (weightG !== undefined && weightG !== null && weightG !== '' && !(Number(weightG) >= 0 && Number(weightG) < 100000))
      return res.status(400).json({ error: 'Scale reading looks wrong — place the bottle and read again' });
    res.json({ connected: true, ...(await scaleToRemaining(req.auth.userId, productId, { weightG, remainingMl }, outletId)) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Local development only: the server asks a bridge on the same machine.
app.post('/api/scale/read', authMiddleware, requireSection('scale','inventory'), async (req, res) => {
  const url = process.env.SCALE_BRIDGE_URL || 'http://127.0.0.1:5055';
  const { productId, readAgain, outletId } = req.body;
  const product = await UserProduct.findOne({ _id: productId, userId: req.auth.userId }).catch(() => null);
  const atOutlet = product ? productAtOutlet(product, outletId) : null;

  try {
    const r = await fetch(`${url}/read`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        bottleSizeMl:       product?.bottleSizeMl || 750,
        emptyBottleWeightG: product ? emptyWeightFor(atOutlet, (await densityInfo(product)).density) : 0,
        samples:            readAgain ? 1 : 2,
      }),
    });
    const data = await r.json();
    return res.json({ ...data, ...(await scaleToRemaining(req.auth.userId, productId, data, outletId)) });
  } catch {
    res.json({ connected: false, simulated: true, remainingMl: 0, message: 'Scale bridge not running. Please start the scale bridge and connect the device.' });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// PRE-BATCH MODULE ROUTES
// ══════════════════════════════════════════════════════════════════════════════

function generateBatchNo(recipeName) {
  const prefix = (recipeName||'BATCH').replace(/[^A-Z0-9]/gi,'').toUpperCase().slice(0,4);
  const ts     = Date.now().toString(36).toUpperCase();
  return `PB-${prefix}-${ts}`;
}

function calcAvgDensity(ingredients) {
  const totalMl     = ingredients.reduce((s,i) => s + Number(i.quantityMl||0), 0);
  if (!totalMl) return 1.00;
  const weightedSum = ingredients.reduce((s,i) => s + Number(i.quantityMl||0) * Number(i.density||1), 0);
  return Math.round((weightedSum / totalMl) * 10000) / 10000;
}

// ── Ingredients (non-alcoholic) ───────────────────────────────────────────────
// Standard list + this customer's own ingredients (theirs replace a standard one of the same name)
const STANDARD_INGREDIENT_NAMES = new Set();
const sharedOrMine = userId => ({ $or: [{ userId: { $exists: false } }, { userId: null }, { userId }] });
app.get('/api/pb/ingredients', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  const q = req.query.q;
  const filter = { ...sharedOrMine(req.auth.userId), ...(q ? { name: containsCi(q) } : {}) };
  const list = await PbIngredient.find(filter).sort({ name: 1 }).lean();
  const mine = new Set(list.filter(i => i.userId).map(i => i.name.toLowerCase()));
  res.json(list.filter(i => i.userId || !mine.has(i.name.toLowerCase()))
    .map(i => ({ ...i, standard: !i.userId && STANDARD_INGREDIENT_NAMES.has(i.name) })));
});

app.post('/api/pb/ingredients', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const { name, density, unit, description } = req.body;
    if (!name) return res.status(400).json({ error: 'Name is required' });
    const d = Number(density || 1.00);
    if (!(d >= 0.5 && d <= 2.5)) return res.status(400).json({ error: 'Density must be between 0.5 and 2.5 g per ML' });
    // always the customer's own ingredient — never changes the shared list
    const ing = await PbIngredient.findOneAndUpdate(
      { userId: req.auth.userId, name: exactCi(name) },
      { userId: req.auth.userId, name: String(name).trim(), density: d, unit: unit || 'ml', description, isCustom: true },
      { upsert: true, new: true }
    );
    res.json(ing);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Only the customer's own ingredients (or old ones added before ingredients had
// an owner) can be changed. The standard list is shared — a customer who needs a
// different density adds their own ingredient under that name instead.
async function ownIngredient(req) {
  const ing = await PbIngredient.findById(req.params.id);
  if (!ing) throw httpErr(404, 'Ingredient not found');
  if (ing.userId && String(ing.userId) !== String(req.auth.userId)) throw httpErr(404, 'Ingredient not found');
  if (!ing.userId && STANDARD_INGREDIENT_NAMES.has(ing.name))
    throw httpErr(403, `"${ing.name}" is a standard ingredient shared by everyone — add your own with your density instead`);
  return ing;
}
app.put('/api/pb/ingredients/:id', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const ing = await ownIngredient(req);
    const { name, density, unit, description } = req.body || {};
    if (name !== undefined && String(name).trim()) ing.name = String(name).trim();
    if (density !== undefined) {
      const d = Number(density);
      if (!(d >= 0.5 && d <= 2.5)) return res.status(400).json({ error: 'Density must be between 0.5 and 2.5 g per ML' });
      ing.density = d;
    }
    if (unit !== undefined) ing.unit = unit || 'ml';
    if (description !== undefined) ing.description = description;
    await ing.save();
    res.json(ing);
  } catch(e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.delete('/api/pb/ingredients/:id', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const ing = await ownIngredient(req);
    const used = await PbRecipe.exists({ userId: req.auth.userId, 'ingredients.ingredientId': ing._id });
    if (used) return res.status(400).json({ error: 'Ingredient is used in a recipe. Remove from recipes first.' });
    if (!ing.userId && await PbRecipe.exists({ 'ingredients.ingredientId': ing._id }))
      return res.status(400).json({ error: 'Ingredient is used in a recipe. Remove from recipes first.' });
    await PbIngredient.deleteOne({ _id: ing._id });
    res.json({ ok: true });
  } catch(e) { res.status(e.status || 500).json({ error: e.message }); }
});

// ── Recipe Master ──────────────────────────────────────────────────────────────
app.get('/api/pb/recipes', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  const { outletId } = req.query;
  const filter = { userId: req.auth.userId };
  if (outletId) filter.outletId = outletId;
  res.json(await PbRecipe.find(filter).sort({ name: 1 }));
});

app.post('/api/pb/recipes', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const { outletId, name, description, yieldMl, shelfLifeDays, ingredients } = req.body;
    if (!outletId || !name || !yieldMl || !ingredients?.length)
      return res.status(400).json({ error: 'Outlet, name, yield and at least one ingredient are required' });
    const avgDensity = calcAvgDensity(ingredients);
    const recipe = await PbRecipe.create({ userId: req.auth.userId, outletId, name, description, yieldMl: Number(yieldMl), shelfLifeDays: Number(shelfLifeDays||7), ingredients, avgDensity });
    res.json(recipe);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/pb/recipes/:id', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    if (req.body.ingredients) req.body.avgDensity = calcAvgDensity(req.body.ingredients);
    const recipe = await PbRecipe.findOneAndUpdate({ _id: req.params.id, userId: req.auth.userId }, req.body, { new: true });
    res.json(recipe);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/pb/recipes/:id', authMiddleware, subscriptionCheck, async (req, res) => {
  const hasBatches = await PbBatch.exists({ recipeId: req.params.id, status: 'active' });
  if (hasBatches) return res.status(400).json({ error: 'Recipe has active batches. Cannot delete.' });
  await PbRecipe.findOneAndDelete({ _id: req.params.id, userId: req.auth.userId });
  res.json({ ok: true });
});

// ── Produce Batch ──────────────────────────────────────────────────────────────
app.post('/api/pb/produce', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const { recipeId, outletId, locationId, multiplier = 1, notes } = req.body;
    const recipe = await PbRecipe.findOne({ _id: recipeId, userId: req.auth.userId });
    if (!recipe) return res.status(400).json({ error: 'Recipe not found' });
    const mult = Number(multiplier) || 1;

    for (const ing of recipe.ingredients) {
      if (ing.type !== 'spirit' || !ing.productId) continue;
      const qtyMl  = Number(ing.quantityMl) * mult;
      const line   = await Stock.findOne({ userId: req.auth.userId, outletId, locationId, productId: ing.productId });
      if (!line) return res.status(400).json({ error: `No stock found for ${ing.name} in this location` });
      const product    = await UserProduct.findById(ing.productId);
      const bottleSize = product?.bottleSizeMl || 750;
      const availableMl = line.fullBottles * bottleSize + line.openMl;
      if (availableMl < qtyMl) return res.status(400).json({ error: `Insufficient stock: ${ing.name} needs ${qtyMl}ml, only ${Math.round(availableMl)}ml available` });
      if (line.openMl >= qtyMl) {
        line.openMl -= qtyMl;
      } else {
        let remaining    = qtyMl - line.openMl;
        line.openMl      = 0;
        const bottlesNeeded = Math.ceil(remaining / bottleSize);
        line.fullBottles = Math.max(0, line.fullBottles - bottlesNeeded);
        line.openMl      = Math.max(0, bottlesNeeded * bottleSize - remaining);
      }
      await line.save();
      await addHistory(req.auth.userId, 'PREBATCH_DEDUCT', { outletId, locationId, productId: ing.productId, productName: ing.name, qty: qtyMl });
    }

    const yieldMl    = recipe.yieldMl * mult;
    const avgDensity = recipe.avgDensity || calcAvgDensity(recipe.ingredients);
    const expiresAt  = new Date(Date.now() + (recipe.shelfLifeDays || 7) * 86400000);
    const batchNo    = generateBatchNo(recipe.name);

    const batch = await PbBatch.create({
      userId: req.auth.userId, outletId, locationId,
      recipeId: recipe._id, recipeName: recipe.name,
      batchNo, yieldMl, avgDensity, remainingMl: yieldMl,
      producedAt: new Date(), expiresAt, status: 'active', notes,
    });

    await addHistory(req.auth.userId, 'PREBATCH_PRODUCE', { outletId, productName: recipe.name, qty: yieldMl });
    res.json(batch);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── Tare weight ────────────────────────────────────────────────────────────────
app.post('/api/pb/batches/:id/tare', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const batch     = await PbBatch.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!batch) return res.status(404).json({ error: 'Batch not found' });
    const filledWt  = Number(req.body.filledWeightG);
    const tareWt    = Math.round((filledWt - batch.yieldMl * batch.avgDensity) * 10) / 10;
    batch.filledWeightG = filledWt;
    batch.tareWeightG   = tareWt;
    await batch.save();
    res.json({ ...batch.toObject(), calculatedTareWeightG: tareWt });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── Weigh (daily inventory) ────────────────────────────────────────────────────
app.post('/api/pb/batches/:id/weigh', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const batch = await PbBatch.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!batch) return res.status(404).json({ error: 'Batch not found' });
    if (batch.tareWeightG == null) return res.status(400).json({ error: 'Tare weight not set yet.' });
    const liquidWt    = Math.max(0, Number(req.body.grossWeightG) - batch.tareWeightG);
    const remainingMl = Math.round(liquidWt / batch.avgDensity);
    batch.remainingMl = Math.min(remainingMl, batch.yieldMl);
    if (batch.remainingMl <= 0) batch.status = 'depleted';
    await batch.save();
    res.json({ remainingMl: batch.remainingMl, status: batch.status });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── Batch inventory & history ──────────────────────────────────────────────────
app.get('/api/pb/batches/history', authMiddleware, subscriptionCheck, async (req, res) => {
  const filter = { userId: req.auth.userId };
  if (req.query.outletId) filter.outletId = req.query.outletId;
  res.json(await PbBatch.find(filter).sort({ producedAt: -1 }).limit(200));
});

app.get('/api/pb/batches', authMiddleware, subscriptionCheck, async (req, res) => {
  const filter = { userId: req.auth.userId, status: { $in: ['active'] } };
  if (req.query.outletId) filter.outletId = req.query.outletId;
  await PbBatch.updateMany({ userId: req.auth.userId, status: 'active', expiresAt: { $lt: new Date() } }, { status: 'expired' });
  res.json(await PbBatch.find(filter).sort({ producedAt: -1 }));
});

// ── Wastage ────────────────────────────────────────────────────────────────────
app.post('/api/pb/wastage', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { batchId, wasteMl, reason } = req.body;
    const batch = await PbBatch.findOne({ _id: batchId, userId: req.auth.userId });
    if (!batch) return res.status(404).json({ error: 'Batch not found' });
    batch.remainingMl = Math.max(0, batch.remainingMl - Number(wasteMl||0));
    if (batch.remainingMl <= 0 || reason?.toLowerCase().includes('discard')) { batch.status = 'wasted'; batch.remainingMl = 0; }
    await batch.save();
    const w = await PbWastage.create({ userId: req.auth.userId, outletId: batch.outletId, batchId: batch._id, batchNo: batch.batchNo, recipeName: batch.recipeName, wasteMl: Number(wasteMl||0), reason });
    res.json(w);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/pb/wastage', authMiddleware, subscriptionCheck, async (req, res) => {
  const filter = { userId: req.auth.userId };
  if (req.query.outletId) filter.outletId = req.query.outletId;
  res.json(await PbWastage.find(filter).sort({ at: -1 }).limit(200));
});

// ── Seed non-alcoholic ingredients ────────────────────────────────────────────
async function seedPbIngredients() {
  const defaults = [
    { name:'Sugar Syrup', density:1.33 },{ name:'Simple Syrup', density:1.28 },
    { name:'Honey Syrup', density:1.40 },{ name:'Lime Juice', density:1.02 },
    { name:'Lemon Juice', density:1.02 },{ name:'Orange Juice', density:1.04 },
    { name:'Pineapple Juice', density:1.05 },{ name:'Cranberry Juice', density:1.06 },
    { name:'Coconut Cream', density:1.06 },{ name:'Grenadine', density:1.18 },
    { name:'Blue Curacao', density:1.10 },{ name:'Triple Sec', density:1.04 },
    { name:'Ginger Syrup', density:1.30 },{ name:'Rose Syrup', density:1.30 },
    { name:'Orgeat', density:1.25 },{ name:'Falernum', density:1.15 },
    { name:'Bitters (Aromatic)', density:0.98 },{ name:'Soda Water', density:1.00 },
    { name:'Water', density:1.00 },{ name:'Egg White', density:1.03 },
  ];
  for (const d of defaults) {
    STANDARD_INGREDIENT_NAMES.add(d.name);
    await PbIngredient.updateOne({ name: d.name, userId: { $exists: false } }, { $setOnInsert: { ...d, unit:'ml', isCustom:false } }, { upsert:true }).catch(()=>{});
  }
  console.log('Pre-batch ingredients seeded');
}


// ── Pre-Batch Bottle Routes ───────────────────────────────────────────────────

// Create bottles from a batch (called after produce)
app.post('/api/pb/batches/:id/bottles', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const batch = await PbBatch.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!batch) return res.status(404).json({ error: 'Batch not found' });

    const { bottles } = req.body; // array of { capacityMl, filledMl, grossWeightG, tag? }
    if (!bottles?.length) return res.status(400).json({ error: 'At least one bottle required' });

    const created = [];
    let tagCounter = 1;

    for (const b of bottles) {
      const filledMl    = Number(b.filledMl || b.capacityMl);
      const grossWt     = Number(b.grossWeightG);
      const avgDensity  = batch.avgDensity || 1.0;
      // Silent tare calculation — never shown to user
      const liquidWt    = filledMl * avgDensity;
      const tareWeightG = Math.round((grossWt - liquidWt) * 10) / 10;
      // Auto-generate tag: e.g. MOJI-001
      const prefix = (batch.recipeName||'BATCH').replace(/[^A-Z0-9]/gi,'').toUpperCase().slice(0,4);
      const tag    = b.tag || `${prefix}-${String(tagCounter).padStart(3,'0')}`;
      tagCounter++;

      const bottle = await PbBottle.create({
        userId:      req.auth.userId,
        batchId:     batch._id,
        batchNo:     batch.batchNo,
        recipeName:  batch.recipeName,
        outletId:    batch.outletId,
        locationId:  batch.locationId,
        tag,
        capacityMl:  Number(b.capacityMl),
        filledMl,
        grossWeightG: grossWt,
        tareWeightG,
        avgDensity,
        remainingMl: filledMl,
        status:      'stockroom',
      });
      created.push(bottle);
    }

    // Update batch remaining after bottling
    const totalBottled = created.reduce((s,b) => s + b.filledMl, 0);
    batch.remainingMl  = Math.max(0, (batch.remainingMl||batch.yieldMl) - totalBottled);
    if (batch.remainingMl <= 0) batch.status = 'depleted';
    await batch.save();

    res.json({ bottles: created, batch });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Get bottles (for stock room or bar)
app.get('/api/pb/bottles', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  const { outletId, locationId, status } = req.query;
  const filter = { userId: req.auth.userId };
  if (outletId)   filter.outletId   = outletId;
  if (locationId) filter.locationId = locationId;
  if (status)     filter.status     = status;
  else            filter.status     = { $in: ['stockroom','assigned'] };
  res.json(await PbBottle.find(filter).sort({ createdAt: -1 }));
});

// Assign bottle from stock room to bar
app.post('/api/pb/bottles/:id/assign', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { toBarId, toBarName } = req.body;
    const bottle = await PbBottle.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!bottle) return res.status(404).json({ error: 'Bottle not found' });
    if (bottle.status !== 'stockroom') return res.status(400).json({ error: 'Bottle is not in stock room' });

    bottle.locationId   = toBarId;
    bottle.locationName = toBarName;
    bottle.status       = 'assigned';
    bottle.assignedTo   = toBarName;
    bottle.assignedAt   = new Date();
    await bottle.save();

    await addHistory(req.auth.userId, 'PREBATCH_ASSIGN', {
      outletId: bottle.outletId, productName: bottle.recipeName,
      toLocationName: toBarName, notes: `Bottle ${bottle.tag}`,
    });

    res.json(bottle);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Count a pre-batch bottle (scale weight or typed ML) and compare with the POS.
// POS side = bills for this recipe at this bar since the previous count of the
// recipe there. With several open bottles of one recipe, weigh them together:
// the per-bottle split can look uneven, the recipe total is what is accurate.
async function countPbBottle(userId, bottle, { grossWeightG, remainingMl: typedMl }) {
  let remainingMl;
  if (typedMl !== undefined && typedMl !== null && typedMl !== '') remainingMl = Math.round(Number(typedMl));
  else {
    const liquidWt = Math.max(0, Number(grossWeightG) - (bottle.tareWeightG || 0));
    remainingMl = Math.round(liquidWt / (bottle.avgDensity || 1.0));
  }
  remainingMl = Math.max(0, Math.min(snapFullBottle(remainingMl, bottle.filledMl), bottle.filledMl || remainingMl));

  const openingMl  = Number(bottle.remainingMl ?? bottle.filledMl ?? 0);
  const consumedMl = Math.max(0, openingMl - remainingMl);
  bottle.remainingMl = remainingMl;
  if (bottle.remainingMl <= 0) bottle.status = 'depleted';
  await bottle.save();

  const batch    = await PbBatch.findById(bottle.batchId).catch(() => null);
  const recipeId = batch?.recipeId || null;

  // POS window — only for bottles sitting at a bar with a mapping for the recipe
  let pos = { posConnected: false, soldMl: 0, soldQty: 0, salesValue: 0, ncMl: 0, ncQty: 0, lines: 0 }, since = null, sales = [], drinkSales = [];
  if (recipeId && bottle.status !== 'stockroom' && bottle.locationId) {
    const cfgs = await PosConfig.find({ userId, siRooOutletId: bottle.outletId, active: true }).select('_id');
    const mappings = cfgs.length ? await MenuMapping.find({
      posConfigId: { $in: cfgs.map(c => c._id) }, targetType: 'prebatch',
      pbRecipeId: recipeId, locationId: String(bottle.locationId), active: { $ne: false },
    }) : [];
    // drinks whose SIROO cocktail recipe pours this pre-batch
    const viaDrink = await DrinkRecipe.exists({ userId, outletId: bottle.outletId, 'ingredients.pbRecipeId': recipeId });
    if (mappings.length || viaDrink) {
      const prev = await PbCountLog.findOne({ userId, recipeId, locationId: String(bottle.locationId) }).sort({ at: -1 });
      since = prev?.at || bottle.assignedAt || bottle.createdAt;
      sales = mappings.length ? await PosSale.find({
        userId, reversed: { $ne: true }, pbCountId: null,
        $or: mappings.map(m => ({ posConfigId: m.posConfigId, kind: m.kind, posItemId: m.posItemId })),
        locationId: String(bottle.locationId),
        createdAt: { $gt: since, $lte: new Date() },
      }) : [];
      // only the pre-batch's own ML of a cocktail counts here
      drinkSales = await PosSale.find({ userId, reversed: { $ne: true }, 'recipeParts.pbRecipeId': recipeId, pbCounted: { $ne: recipeId },
        locationId: String(bottle.locationId), createdAt: { $gt: since, $lte: new Date() } });
      const asParts = drinkSales.map(x => {
        const ml = (x.recipeParts || []).filter(p => String(p.pbRecipeId) === String(recipeId)).reduce((a, p) => a + (p.ml || 0), 0);
        return { servedMl: ml, isNc: x.isNc, quantity: x.quantity, lineTotal: x.servedMl > 0 ? (x.lineTotal || 0) * ml / x.servedMl : 0 };
      });
      pos = { posConnected: true, ...sumPosLines([...sales, ...asParts]) };
    }
  }

  const log = await PbCountLog.create({
    userId, outletId: bottle.outletId, locationId: bottle.locationId, locationName: bottle.locationName,
    bottleId: bottle._id, tag: bottle.tag, batchId: bottle.batchId, batchNo: bottle.batchNo,
    recipeId, recipeName: bottle.recipeName,
    openingMl, remainingMl, consumedMl,
    posConnected: pos.posConnected, posWindowFrom: since || undefined,
    posLines: pos.lines, posSoldQty: pos.soldQty, posSoldMl: pos.soldMl, posSalesValue: pos.salesValue,
    ncQty: pos.ncQty, ncMl: pos.ncMl,
    varianceMl: pos.posConnected ? Math.round(consumedMl - pos.soldMl - pos.ncMl) : undefined,
  });
  if (sales.length) await PosSale.updateMany({ _id: { $in: sales.map(x => x._id) } }, { $set: { pbCountId: log._id } });
  if (drinkSales.length) await PosSale.updateMany({ _id: { $in: drinkSales.map(x => x._id) } }, { $addToSet: { pbCounted: recipeId } });
  return log;
}

function pbCountResult(bottle, log) {
  // Only remaining ML and the comparison — no weights or density to frontend
  return {
    remainingMl: bottle.remainingMl, status: bottle.status, tag: bottle.tag,
    batchNo: bottle.batchNo, recipeName: bottle.recipeName,
    openingMl: log.openingMl, consumedMl: log.consumedMl,
    posConnected: log.posConnected, posWindowFrom: log.posWindowFrom,
    posLines: log.posLines, posSoldQty: log.posSoldQty, posSoldMl: log.posSoldMl,
    ncQty: log.ncQty, ncMl: log.ncMl, varianceMl: log.varianceMl,
  };
}

// Weigh bottle — update remaining ML (calculation hidden from user)
app.post('/api/pb/bottles/:id/weigh', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const bottle = await PbBottle.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!bottle) return res.status(404).json({ error: 'Bottle not found' });
    const log = await countPbBottle(req.auth.userId, bottle, { grossWeightG: req.body.grossWeightG, remainingMl: req.body.remainingMl });
    res.json(pbCountResult(bottle, log));
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Pre-batch bottles at a location, for the Inventory screen (search by batch
// number or bottle tag). Open to inventory users, not only pre-batch managers.
app.get('/api/inventory/pb-bottles', authMiddleware, subscriptionCheck, requireSection('inventory','prebatch'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, q } = req.query;
    if (!outletId || !locationId) return res.json([]);
    const filter = { userId: req.auth.userId, outletId, locationId: String(locationId), status: { $in: ['stockroom','assigned'] } };
    const term = String(q || '').trim();
    if (term) {
      const rx = new RegExp(term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
      filter.$or = [{ batchNo: rx }, { tag: rx }, { recipeName: rx }];
    }
    const rows = await PbBottle.find(filter).sort({ batchNo: 1, tag: 1 }).limit(30);
    res.json(rows.map(b => ({
      _id: b._id, tag: b.tag, batchNo: b.batchNo, recipeName: b.recipeName,
      capacityMl: b.capacityMl, filledMl: b.filledMl, remainingMl: b.remainingMl,
      status: b.status, locationName: b.locationName,
    })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Count a pre-batch bottle from the Inventory screen
// "Batch empty": the bar ran out of a pre-batch before the next count. Its bottles
// there are counted as 0 ML, so the next cocktails come off the spirits at once.
app.post('/api/pb/batch-empty', authMiddleware, subscriptionCheck, requireSection('inventory', 'prebatch'), guardOutlet, async (req, res) => {
  try {
    const { batchId, locationId } = req.body;          // a recipe, or any batch of it
    const recipeId = req.body.recipeId || (await PbBatch.findOne({ _id: batchId, userId: req.auth.userId }).select('recipeId').lean().catch(() => null))?.recipeId;
    const batches = recipeId ? await PbBatch.find({ userId: req.auth.userId, recipeId }).select('_id').lean().catch(() => []) : [];
    const bottles = batches.length ? await PbBottle.find({ userId: req.auth.userId, batchId: { $in: batches.map(b => b._id) }, locationId: String(locationId || ''), status: 'assigned', remainingMl: { $gt: 0 } }) : [];
    for (const bottle of bottles) {
      if (!canUseOutlet(req, bottle.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
      const log = await countPbBottle(req.auth.userId, bottle, { remainingMl: 0 });
      await addHistory(req.auth.userId, 'PREBATCH_COUNT', { outletId: bottle.outletId, locationId: bottle.locationId, locationName: bottle.locationName,
        productName: `${bottle.recipeName} (${bottle.tag})`, consumedMl: log.consumedMl, quantity: 0, notes: `Batch ${bottle.batchNo} — marked empty` }).catch(() => {});
    }
    res.json({ ok: true, bottles: bottles.length, message: bottles.length ? `${bottles.length} bottle(s) marked empty` : 'No open bottle of this batch at that bar' });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.post('/api/inventory/pb-bottles/:id/count', authMiddleware, subscriptionCheck, requireSection('inventory','prebatch'), async (req, res) => {
  try {
    const bottle = await PbBottle.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!bottle) return res.status(404).json({ error: 'Bottle not found' });
    if (!canUseOutlet(req, bottle.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
    const { grossWeightG, remainingMl } = req.body;
    if ((grossWeightG === undefined || grossWeightG === '' || grossWeightG === null) &&
        (remainingMl === undefined || remainingMl === '' || remainingMl === null))
      return res.status(400).json({ error: 'Read the scale or type the remaining ML' });
    if (remainingMl !== undefined && remainingMl !== '' && Number(remainingMl) > Number(bottle.filledMl || 0) + FULL_BOTTLE_TOLERANCE_ML)
      return res.status(400).json({ error: `Remaining ML cannot exceed the ${bottle.filledMl} ML poured into this bottle` });
    const log = await countPbBottle(req.auth.userId, bottle, { grossWeightG, remainingMl });
    await addHistory(req.auth.userId, 'PREBATCH_COUNT', {
      outletId: bottle.outletId, locationId: bottle.locationId, locationName: bottle.locationName,
      productName: `${bottle.recipeName} (${bottle.tag})`, consumedMl: log.consumedMl, quantity: bottle.remainingMl,
      notes: `Batch ${bottle.batchNo}`,
    }).catch(() => {});
    res.json(pbCountResult(bottle, log));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Wastage for a bottle
app.post('/api/pb/bottles/:id/wastage', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { wasteMl, reason } = req.body;
    const bottle = await PbBottle.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!bottle) return res.status(404).json({ error: 'Bottle not found' });
    bottle.remainingMl = Math.max(0, bottle.remainingMl - Number(wasteMl||0));
    if (bottle.remainingMl <= 0 || reason?.toLowerCase().includes('discard')) {
      bottle.status      = 'wasted';
      bottle.remainingMl = 0;
    }
    await bottle.save();
    await PbWastage.create({
      userId: req.auth.userId, outletId: bottle.outletId,
      batchId: bottle.batchId, batchNo: bottle.batchNo,
      recipeName: bottle.recipeName, wasteMl: Number(wasteMl||0), reason,
    });
    res.json(bottle);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Pre-batch report data
app.get('/api/pb/report', authMiddleware, subscriptionCheck, requireSection('prebatch','reports'), async (req, res) => {
  try {
    const { from, to } = req.query, outletId = qIn(qList(req.query.outletId));
    const filter = { userId: req.auth.userId };
    if (outletId) filter.outletId = outletId;
    const produced = dayRange(from, to); if (produced) filter.producedAt = produced;

    const [batches, bottles, wastage] = await Promise.all([
      PbBatch.find(filter).sort({ producedAt: -1 }),
      PbBottle.find({ userId: req.auth.userId, ...(outletId?{outletId}:{}) }).sort({ createdAt: -1 }),
      PbWastage.find({ userId: req.auth.userId, ...(outletId?{outletId}:{}) }).sort({ at: -1 }),
    ]);

    const totalProduced  = batches.reduce((s,b) => s + (b.yieldMl||0), 0);
    const totalWasted    = wastage.reduce((s,w) => s + (w.wasteMl||0), 0);
    const activeBottles  = bottles.filter(b => b.status==='assigned'||b.status==='stockroom');
    const totalRemaining = activeBottles.reduce((s,b) => s + (b.remainingMl||0), 0);

    res.json({ batches, bottles, wastage, summary: { totalProduced, totalWasted, totalRemaining, activeBatches: batches.filter(b=>b.status==='active').length } });
  } catch(e) { res.status(500).json({ error: e.message }); }
});


// ── Draft Beer Keg Routes ─────────────────────────────────────────────────────

const WASTAGE_REASONS = ['Spillage', 'Foam', 'Cleaning', 'Line Flush', 'Other'];

// Tare is derived, never entered: tare = full weight − (capacity × 1.01)
function calcTareWeight(fullWeightG, capacityMl, density = BEER_DENSITY) {
  const d = Number(density) > 0 ? Number(density) : BEER_DENSITY;
  return Math.round((Number(fullWeightG) - Number(capacityMl) * d) * 10) / 10;
}

// Remaining beer from a scale reading, clamped to the keg's capacity
function calcRemainingMl(currentWeightG, tareWeightG, capacityMl, density = BEER_DENSITY) {
  const d = Number(density) > 0 ? Number(density) : BEER_DENSITY;
  const liquidG = Number(currentWeightG) - Number(tareWeightG);
  const ml = Math.round(liquidG / d);
  return Math.max(0, Math.min(ml, Number(capacityMl)));
}

// A beer as seen at one outlet: that outlet's own prices when it has them
const beerAt = (beer, outletId) => beer && (() => {
  const b = beer.toObject ? beer.toObject() : { ...beer };
  const o = (b.outletPrices || []).find(p => String(p.outletId) === String(outletId));
  if (o) b.pricing = { glass: o.glass || 0, pitcher: o.pitcher || 0, tower: o.tower || 0 };
  delete b.outletPrices;
  return b;
})();
const beerOnly = (beer, outletId) => !outletId || !(beer.outletIds || []).length || beer.outletIds.some(id => String(id) === String(outletId));
// Convert serve counts into ml + revenue using the brand's own sizes and prices
function calcServingSales(beer, { glasses = 0, pitchers = 0, towers = 0 }) {
  const g = Math.max(0, Math.round(Number(glasses  || 0)));
  const p = Math.max(0, Math.round(Number(pitchers || 0)));
  const t = Math.max(0, Math.round(Number(towers   || 0)));
  const sz = beer?.servings || {};
  const pr = beer?.pricing  || {};
  const glassMl   = Number(sz.glassMl   ?? 330);
  const pitcherMl = Number(sz.pitcherMl ?? 1500);
  const towerMl   = Number(sz.towerMl   ?? 3000);
  return {
    glassesSold: g, pitchersSold: p, towersSold: t,
    soldMl:     g * glassMl + p * pitcherMl + t * towerMl,
    salesValue: Math.round(g * Number(pr.glass || 0) + p * Number(pr.pitcher || 0) + t * Number(pr.tower || 0)),
  };
}

function kegSellValue(keg, ml) {
  if (!keg.costPerKeg || !keg.capacityMl) return 0;
  return Math.round((Number(ml) / Number(keg.capacityMl)) * Number(keg.costPerKeg));
}

async function logKeg(keg, type, extra = {}) {
  return KegLog.create({
    userId:     keg.userId,
    kegId:      keg._id,
    kegTag:     keg.kegTag,
    beerName:   keg.beerName,
    outletId:   keg.outletId,
    outletName: keg.outletName,
    locationId: keg.locationId,
    locationName: keg.locationName,
    type,
    at: new Date(),
    ...extra,
  }).catch(() => {});
}

// Static reference data for the UI
app.get('/api/kegs/wastage-reasons', authMiddleware, (_, res) => res.json(WASTAGE_REASONS));

// ── Beers (draft beer brand list used by kegs) ──────────────────────────────
app.get('/api/draft-beers', authMiddleware, subscriptionCheck, requireSection('keg'), async (req, res) => {
  try {
    const { outletId, active } = req.query;
    const filter = { userId: req.auth.userId };
    if (outletId) filter.$or = [{ outletIds: outletId }, { outletIds: { $size: 0 } }];
    if (active === 'true') filter.active = true;
    const list = await DraftBeer.find(filter).sort({ name: 1 }).lean();
    res.json(outletId ? list.map(b => beerAt(b, outletId)) : list);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/draft-beers', authMiddleware, subscriptionCheck, requireSection('keg'), async (req, res) => {
  try {
    const { masterBottleId, name, category, outletIds, pricing, servings, notes } = req.body;

    let beerName = (name || '').trim();
    const beerCat = DRAUGHT;              // a keg beer is always Draught Beer
    let source   = 'craft';
    let masterId = null;

    if (masterBottleId) {
      const master = await MasterBottle.findById(masterBottleId);
      if (!master) return res.status(400).json({ error: 'Selected beer brand not found in the master list' });
      if (!isDraught(master.category) && !(await DraftBeer.exists({ userId: req.auth.userId, masterBottleId: master._id })))
        return res.status(400).json({ error: `${master.name} is not a Draught Beer — choose a beer from the Draught Beer list` });
      beerName = master.name;
      source   = 'master';
      masterId = master._id;
    }
    if (!beerName) return res.status(400).json({ error: 'Select a beer brand or enter a craft beer name' });

    const price = {
      glass:   Number(pricing?.glass   || 0),
      pitcher: Number(pricing?.pitcher || 0),
      tower:   Number(pricing?.tower   || 0),
    };
    // The same beer at another outlet of this user: add this outlet to it, with this outlet's own prices
    const want = (Array.isArray(outletIds) ? outletIds : []).map(String).filter(Boolean);
    const dup = await DraftBeer.findOne({ userId: req.auth.userId, name: new RegExp('^' + beerName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i') });
    if (dup) {
      const add = want.filter(id => !beerOnly(dup, id));
      if (!add.length) return res.status(409).json({ error: `"${dup.name}" is already in this outlet's Beers list` });
      // keep the outlets it already had on their current prices
      for (const id of dup.outletIds.map(String)) if (!dup.outletPrices.some(p => String(p.outletId) === id))
        dup.outletPrices.push({ outletId: id, glass: dup.pricing.glass, pitcher: dup.pricing.pitcher, tower: dup.pricing.tower });
      for (const id of add) { dup.outletIds.push(id); dup.outletPrices.push({ outletId: id, ...price }); }
      dup.active = true;
      await dup.save();
      await addHistory(req.auth.userId, 'ADD_DRAFT_BEER', { productName: dup.name, reason: 'Added to another outlet' });
      return res.json(beerAt(dup, add[0]));
    }

    const beer = await DraftBeer.create({
      userId: req.auth.userId,
      outletIds: Array.isArray(outletIds) ? outletIds : [],
      masterBottleId: masterId,
      name: beerName,
      category: beerCat,
      source,
      densityGPerMl: BEER_DENSITY,
      servings: {
        glassMl:   Number(servings?.glassMl   || 330),
        pitcherMl: Number(servings?.pitcherMl || 1500),
        towerMl:   Number(servings?.towerMl   || 3000),
      },
      pricing: price,
      notes,
    });
    await addHistory(req.auth.userId, 'ADD_DRAFT_BEER', { productName: beer.name });
    res.json(beer);
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ error: 'This beer is already in your Beers list' });
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/draft-beers/:id', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const beer = await DraftBeer.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!beer) return res.status(404).json({ error: 'Beer not found' });

    const { name, pricing, servings, outletIds, outletId, active, notes } = req.body;
    if (name?.trim() && beer.source === 'craft') beer.name = name.trim();
    // edited from one outlet: never take it off the user's other outlets
    if (Array.isArray(outletIds) && !outletId) beer.outletIds = outletIds;
    if (active !== undefined) beer.active = Boolean(active);
    if (notes !== undefined)  beer.notes  = notes;

    const own = outletId && (beer.outletPrices || []).find(p => String(p.outletId) === String(outletId));
    if (pricing && own) {
      for (const k of ['glass', 'pitcher', 'tower']) if (pricing[k] !== undefined) own[k] = Number(pricing[k] || 0);
      beer.markModified('outletPrices');
    } else if (pricing) {
      if (pricing.glass   !== undefined) beer.pricing.glass   = Number(pricing.glass   || 0);
      if (pricing.pitcher !== undefined) beer.pricing.pitcher = Number(pricing.pitcher || 0);
      if (pricing.tower   !== undefined) beer.pricing.tower   = Number(pricing.tower   || 0);
    }
    if (servings) {
      if (Number(servings.glassMl)   > 0) beer.servings.glassMl   = Number(servings.glassMl);
      if (Number(servings.pitcherMl) > 0) beer.servings.pitcherMl = Number(servings.pitcherMl);
      if (Number(servings.towerMl)   > 0) beer.servings.towerMl   = Number(servings.towerMl);
    }
    beer.densityGPerMl = BEER_DENSITY;

    await beer.save();
    await addHistory(req.auth.userId, 'EDIT_DRAFT_BEER', { productName: beer.name });
    res.json(outletId ? beerAt(beer, outletId) : beer);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/draft-beers/:id', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const beer = await DraftBeer.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!beer) return res.status(404).json({ error: 'Beer not found' });
    // shared with other outlets: only this outlet lets it go
    const outletId = req.query.outletId;
    if (outletId && beer.outletIds.length > 1 && beer.outletIds.some(id => String(id) === String(outletId))) {
      if (await Keg.findOne({ userId: req.auth.userId, draftBeerId: beer._id, outletId }))
        return res.status(400).json({ error: 'This beer is used by a keg at this outlet and cannot be removed. Mark it inactive instead.' });
      beer.outletIds = beer.outletIds.filter(id => String(id) !== String(outletId));
      beer.outletPrices = (beer.outletPrices || []).filter(p => String(p.outletId) !== String(outletId));
      await beer.save();
      await addHistory(req.auth.userId, 'DELETE_DRAFT_BEER', { productName: beer.name, reason: 'Removed from one outlet' });
      return res.json({ ok: true });
    }
    const used = await Keg.findOne({ userId: req.auth.userId, draftBeerId: beer._id });
    if (used) return res.status(400).json({ error: 'This beer is used by an existing keg and cannot be deleted. Mark it inactive instead.' });
    await DraftBeer.deleteOne({ _id: beer._id });
    await addHistory(req.auth.userId, 'DELETE_DRAFT_BEER', { productName: beer.name });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Report (declared before /:id routes) ──
app.get('/api/kegs/report', authMiddleware, subscriptionCheck, requireSection('keg','reports'), async (req, res) => {
  try {
    const { from, to } = req.query, outletId = qIn(qList(req.query.outletId)), locationId = qIn(qList(req.query.locationId));
    const base = { userId: req.auth.userId };
    if (outletId) base.outletId = outletId;

    const logFilter = { ...base };
    if (locationId) logFilter.locationId = locationId;
    const at = dayRange(from, to); if (at) logFilter.at = at;

    const [kegs, logs, wastage] = await Promise.all([
      Keg.find(base).sort({ createdAt: -1 }),
      KegLog.find(logFilter).sort({ at: -1 }),
      KegWastage.find({ ...base, ...(locationId ? { locationId } : {}) }).sort({ at: -1 }),
    ]);

    const inventoryLogs   = logs.filter(l => l.type === 'inventory' || l.type === 'closing');
    const totalCapacity   = kegs.reduce((s, k) => s + (k.capacityMl || 0), 0);
    const totalConsumed   = inventoryLogs.reduce((s, l) => s + (l.consumedMl || 0), 0);
    const totalWasted     = wastage.reduce((s, w) => s + (w.wasteMl || 0), 0);
    const totalNet        = inventoryLogs.reduce((s, l) => s + (l.netConsumedMl || 0), 0);
    const totalSell       = inventoryLogs.reduce((s, l) => s + (l.salesValue || l.totalSell || 0), 0);
    const totalGlasses    = inventoryLogs.reduce((s, l) => s + (l.glassesSold  || 0), 0);
    const totalPitchers   = inventoryLogs.reduce((s, l) => s + (l.pitchersSold || 0), 0);
    const totalTowers     = inventoryLogs.reduce((s, l) => s + (l.towersSold   || 0), 0);
    const totalSoldMl     = inventoryLogs.reduce((s, l) => s + (l.soldMl       || 0), 0);
    const activeKegs      = kegs.filter(k => k.status === 'active');
    const totalRemaining  = activeKegs.reduce((s, k) => s + (k.remainingMl || 0), 0);

    res.json({
      kegs, logs, wastage,
      summary: {
        totalKegs: kegs.length,
        activeKegs: activeKegs.length,
        closedKegs: kegs.filter(k => k.status === 'closed').length,
        stockroomKegs: kegs.filter(k => k.status === 'stockroom').length,
        totalCapacity, totalConsumed, totalWasted, totalNet, totalRemaining, totalSell,
        totalGlasses, totalPitchers, totalTowers, totalSoldMl,
        // Net poured that recorded sales don't account for
        varianceMl: totalNet - totalSoldMl,
        wastagePct: totalConsumed ? ((totalWasted / totalConsumed) * 100).toFixed(1) : '0.0',
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── List kegs ──
// locationId matches the keg's current location OR any bar it is assigned to
app.get('/api/kegs', authMiddleware, subscriptionCheck, requireSection('keg'), async (req, res) => {
  try {
    const { outletId, locationId, status } = req.query;
    const filter = { userId: req.auth.userId };
    if (outletId) filter.outletId = outletId;
    if (status)   filter.status   = status;
    if (locationId) {
      filter.$or = [{ locationId }, { 'assignments.barId': locationId }];
    }
    res.json(await Keg.find(filter).sort({ createdAt: -1 }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Register a new keg ──
app.post('/api/kegs', authMiddleware, subscriptionCheck, requireSection('keg'), async (req, res) => {
  try {
    const {
      outletId, locationId, draftBeerId, beerName,
      kegTag, capacityMl, fullWeightG, costPerKeg, notes,
    } = req.body;
    // several kegs of the same beer, capacity and weight in one go
    const count = Math.round(Number(req.body.count || 1));
    if (!(count >= 1 && count <= 50)) return res.status(400).json({ error: 'Number of kegs must be between 1 and 50' });

    if (!outletId)                  return res.status(400).json({ error: 'Select an outlet' });
    if (!kegTag?.trim())            return res.status(400).json({ error: 'Keg tag is required (e.g. Keg 1)' });
    if (!Number(capacityMl))        return res.status(400).json({ error: 'Enter keg capacity in millilitres' });
    if (!Number(fullWeightG))       return res.status(400).json({ error: 'Enter total weight of the full keg in grams' });

    const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId });
    if (!outlet) return res.status(400).json({ error: 'Outlet not found' });

    const loc = outlet.bars.find(b => b._id?.toString() === locationId || b.id === locationId);
    if (!loc || loc.type !== 'stockroom') return res.status(400).json({ error: 'Kegs can only be created in the Stock Room' });

    // Resolve the beer from the Beers list, or fall back to a typed-in name
    let beer = null, name = (beerName || '').trim();
    const category = DRAUGHT;
    if (draftBeerId) {
      beer = await DraftBeer.findOne({ _id: draftBeerId, userId: req.auth.userId });
      if (!beer) return res.status(400).json({ error: 'Selected beer not found in your Beers list' });
      name = beer.name;
    }
    if (!name) return res.status(400).json({ error: 'Select a beer from your Beers list, or enter the draft beer name' });

    // tags: "Keg 4" × 3 → Keg 4, Keg 5, Keg 6 (skipping tags already used in this outlet)
    const used = new Set((await Keg.find({ userId: req.auth.userId, outletId }).select('kegTag').lean()).map(k => k.kegTag.toLowerCase()));
    let tags = [kegTag.trim()];
    if (count === 1) { if (used.has(tags[0].toLowerCase())) return res.status(400).json({ error: `Keg tag "${tags[0]}" already exists in this outlet` }); }
    else {
      const m = kegTag.trim().match(/^(.*?)(\d+)$/), stem = m ? m[1] : `${kegTag.trim()} `;
      tags = [];
      for (let n = m ? Number(m[2]) : 1; tags.length < count && n < 100000; n++) if (!used.has(`${stem}${n}`.toLowerCase())) tags.push(`${stem}${n}`);
    }

    // Draft beer density is fixed at 1.01 g/ml — never asked for
    const density = BEER_DENSITY;
    const tareWeightG = calcTareWeight(fullWeightG, capacityMl, density);
    if (tareWeightG <= 0) return res.status(400).json({ error: 'Total weight must be greater than the beer quantity' });

    const made = [];
    for (const tag of tags) {
    const keg = await Keg.create({
      userId: req.auth.userId,
      outletId, outletName: outlet.name,
      draftBeerId: beer?._id || null,
      beerName: name, category,
      kegTag: tag,
      capacityMl:  Number(capacityMl),
      fullWeightG: Number(fullWeightG),
      tareWeightG,
      densityGPerMl: density,
      costPerKeg: Number(costPerKeg || 0),
      locationId, locationName: loc.name,
      currentWeightG: Number(fullWeightG),
      remainingMl: Number(capacityMl),
      status: 'stockroom',
      notes,
    });

    await logKeg(keg, 'register', {
      weightG: Number(fullWeightG), openingMl: 0,
      remainingMl: Number(capacityMl), consumedMl: 0, wastageMl: 0, netConsumedMl: 0,
      note: `Keg registered · capacity ${capacityMl} ML`,
    });
    await addHistory(req.auth.userId, 'KEG_REGISTER', {
      outletId, locationId, outletName: outlet.name, locationName: loc.name,
      productName: `${name} (${keg.kegTag})`, quantity: Number(capacityMl),
    });
    made.push(keg);
    }
    res.json(count === 1 ? made[0] : { kegs: made, count: made.length, tags: made.map(k => k.kegTag) });
  } catch (e) {
    if (e.code === 11000) return res.status(400).json({ error: 'A keg with this tag already exists in this outlet' });
    res.status(500).json({ error: e.message });
  }
});

// ── Edit keg (before it goes active) ──
app.put('/api/kegs/:id', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.status === 'closed') return res.status(400).json({ error: 'A closed keg cannot be edited' });

    const { beerName, kegTag, capacityMl, fullWeightG, costPerKeg, notes } = req.body;

    if (beerName?.trim()) keg.beerName = beerName.trim();
    if (kegTag?.trim())   keg.kegTag   = kegTag.trim();
    if (notes !== undefined) keg.notes = notes;
    if (costPerKeg !== undefined) keg.costPerKeg = Number(costPerKeg || 0);

    // Capacity / weight can only change while no inventory has been taken
    const touchesWeights = capacityMl !== undefined || fullWeightG !== undefined;
    if (touchesWeights) {
      if (keg.lastInventoryAt) return res.status(400).json({ error: 'Capacity and weight cannot be changed after inventory has started' });
      if (capacityMl  !== undefined) keg.capacityMl  = Number(capacityMl);
      if (fullWeightG !== undefined) keg.fullWeightG = Number(fullWeightG);
      keg.densityGPerMl = BEER_DENSITY;
      keg.tareWeightG   = calcTareWeight(keg.fullWeightG, keg.capacityMl, keg.densityGPerMl);
      if (keg.tareWeightG <= 0) return res.status(400).json({ error: 'Total weight must be greater than the beer quantity' });
      keg.remainingMl    = keg.capacityMl;
      keg.currentWeightG = keg.fullWeightG;
    }

    await keg.save();
    res.json(keg);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Delete keg (only while untouched) ──
app.delete('/api/kegs/:id', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.lastInventoryAt) return res.status(400).json({ error: 'This keg has inventory history and cannot be deleted' });
    await Keg.deleteOne({ _id: keg._id });
    await KegLog.deleteMany({ kegId: keg._id });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Assign keg from Stock Room to one or more bars ──
app.post('/api/kegs/:id/assign', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { bars } = req.body;   // [{ barId, barName }] or [barId]
    const quantity = Math.round(Number(req.body.quantity || 1));
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.status === 'closed') return res.status(400).json({ error: 'This keg is closed' });
    if (!bars?.length) return res.status(400).json({ error: 'Select at least one bar' });
    if (!(quantity >= 1)) return res.status(400).json({ error: 'Enter how many kegs to send' });
    // the other kegs sent with it: same beer and capacity, still in the Stock Room
    const more = quantity > 1 ? await Keg.find({ userId: req.auth.userId, outletId: keg.outletId, status: 'stockroom', _id: { $ne: keg._id },
      capacityMl: keg.capacityMl, ...kegBeerKey(keg) }).sort({ remainingMl: -1, createdAt: 1 }).limit(quantity - 1) : [];
    if (more.length < quantity - 1)
      return res.status(400).json({ error: `Only ${more.length + 1} keg(s) of ${keg.beerName} (${keg.capacityMl.toLocaleString('en-IN')} ML) are in the Stock Room` });

    const outlet = await Outlet.findOne({ _id: keg.outletId, userId: req.auth.userId });
    const resolved = [];
    for (const entry of bars) {
      const barId = typeof entry === 'string' ? entry : entry.barId;
      const bar = outlet?.bars.find(b => b._id?.toString() === barId || b.id === barId);
      if (!bar) return res.status(400).json({ error: 'Invalid bar selected' });
      if (bar.type !== 'bar') return res.status(400).json({ error: `${bar.name} is not a bar` });
      resolved.push({ barId, barName: bar.name, assignedAt: new Date() });
    }

    // Only one keg of a beer is connected at a bar at a time: the rest wait there
    let connected = await Keg.exists({ userId: req.auth.userId, outletId: keg.outletId, status: 'active', _id: { $nin: [keg._id, ...more.map(k => k._id)] },
      $or: [{ locationId: resolved[0].barId }, { 'assignments.barId': resolved[0].barId }], ...kegBeerKey(keg) });
    for (const k of [keg, ...more]) {
      // Keep any earlier assignments, add the new ones
      const existing = k.assignments.filter(a => !resolved.find(r => r.barId === a.barId));
      k.assignments  = [...existing, ...resolved];
      k.locationId   = resolved[0].barId;
      k.locationName = resolved.map(r => r.barName).join(', ');
      if (k.status === 'active' && String(k._id) === String(keg._id)) connected = true;
      else if (!connected) { k.status = 'active'; k.tappedAt = new Date(); connected = true; }
      else k.status = 'standby';
      await k.save();
      await logKeg(k, 'assign', {
        remainingMl: k.remainingMl,
        note: `Assigned to ${resolved.map(r => r.barName).join(', ')}${k.status === 'standby' ? ' — waiting, connects when the keg before it is empty' : ' — connected'}`,
      });
      await addHistory(req.auth.userId, 'KEG_ASSIGN', {
        outletId: k.outletId, outletName: k.outletName,
        toLocationName: resolved.map(r => r.barName).join(', '),
        productName: `${k.beerName} (${k.kegTag})`, quantity: k.remainingMl,
      });
    }

    res.json(quantity > 1 ? { keg, kegs: [keg, ...more], count: quantity } : keg);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Transfer keg between locations ──
app.post('/api/kegs/:id/transfer', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { toLocationId } = req.body;
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.status === 'closed') return res.status(400).json({ error: 'This keg is closed' });

    const outlet = await Outlet.findOne({ _id: keg.outletId, userId: req.auth.userId });
    const to = outlet?.bars.find(b => b._id?.toString() === toLocationId || b.id === toLocationId);
    if (!to) return res.status(400).json({ error: 'Invalid destination' });
    if (toLocationId === keg.locationId) return res.status(400).json({ error: 'Keg is already at this location' });

    const fromName = keg.locationName, fromId = keg.locationId;
    keg.locationId   = toLocationId;
    keg.locationName = to.name;
    if (to.type === 'bar') {
      if (!keg.assignments.find(a => a.barId === toLocationId)) {
        keg.assignments.push({ barId: toLocationId, barName: to.name, assignedAt: new Date() });
      }
      const busy = await Keg.exists({ userId: keg.userId, outletId: keg.outletId, status: 'active', _id: { $ne: keg._id },
        $or: [{ locationId: toLocationId }, { 'assignments.barId': toLocationId }], ...kegBeerKey(keg) });
      if (busy) keg.status = 'standby'; else { keg.status = 'active'; keg.tappedAt = new Date(); }
    } else {
      const wasOn = keg.status === 'active';
      keg.status = 'stockroom';
      keg.assignments = [];
      if (wasOn) { await keg.save(); await connectNextKeg({ ...keg.toObject(), locationId: fromId }, fromName); }
    }
    await keg.save();

    await logKeg(keg, 'transfer', { remainingMl: keg.remainingMl, note: `Transferred from ${fromName} to ${to.name}` });
    await addHistory(req.auth.userId, 'KEG_TRANSFER', {
      outletId: keg.outletId, outletName: keg.outletName,
      fromLocationName: fromName, toLocationName: to.name,
      productName: `${keg.beerName} (${keg.kegTag})`, quantity: keg.remainingMl,
    });

    res.json(keg);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Inventory cycle: user enters only the current weight ──
app.post('/api/kegs/:id/inventory', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { currentWeightG, wastageMl, wastageReason, locationId } = req.body;
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.status === 'closed') return res.status(400).json({ error: 'This keg is closed' });
    if (keg.status === 'standby') return res.status(400).json({ error: 'This keg is waiting at the bar — count the keg that is connected' });
    if (currentWeightG === undefined || currentWeightG === null || currentWeightG === '')
      return res.status(400).json({ error: 'Enter the current weight of the keg' });

    const weight = Number(currentWeightG);
    if (weight < keg.tareWeightG)
      return res.status(400).json({ error: 'Current weight is below the empty keg weight — please re-check the reading' });
    if (weight > keg.fullWeightG)
      return res.status(400).json({ error: 'Current weight is higher than the full keg weight — please re-check the reading' });

    const openingMl   = keg.remainingMl ?? keg.capacityMl;
    const remainingMl = calcRemainingMl(weight, keg.tareWeightG, keg.capacityMl, keg.densityGPerMl);
    const consumedMl  = Math.max(0, openingMl - remainingMl);

    // POS-driven keg: sales come from the bills, and whatever left the keg
    // beyond what was billed (sold + NC) is wastage. Only the reason is asked.
    const pos = await kegPosWindow(keg);
    let waste, netConsumedMl, sales, varianceMl;
    if (pos.posConnected) {
      const billedMl = pos.soldMl + pos.ncMl;
      waste = Math.max(0, consumedMl - billedMl);
      if (waste > 0 && !wastageReason)
        return res.status(400).json({ error: `${waste} ML is unaccounted for by the POS — choose a wastage reason` });
      netConsumedMl = Math.max(0, consumedMl - waste);
      sales = { glassesSold: 0, pitchersSold: 0, towersSold: 0, soldMl: pos.soldMl, salesValue: pos.salesValue };
      // negative only when the POS billed more than physically left the keg
      varianceMl = netConsumedMl - billedMl;
    } else {
      waste = Math.max(0, Number(wastageMl || 0));
      if (waste > consumedMl)
        return res.status(400).json({ error: `Wastage cannot exceed the ${consumedMl} ML consumed this cycle` });
      netConsumedMl = Math.max(0, consumedMl - waste);

      // No POS: what was poured (after wastage) is what was served — serve counts are not asked
      sales = { glassesSold: 0, pitchersSold: 0, towersSold: 0, soldMl: netConsumedMl, salesValue: 0 };
      varianceMl = 0;
    }

    keg.currentWeightG  = weight;
    keg.remainingMl     = remainingMl;
    keg.totalConsumedMl = (keg.totalConsumedMl || 0) + consumedMl;
    keg.totalWastageMl  = (keg.totalWastageMl  || 0) + waste;
    keg.totalGlasses    = (keg.totalGlasses    || 0) + sales.glassesSold;
    keg.totalPitchers   = (keg.totalPitchers   || 0) + sales.pitchersSold;
    keg.totalTowers     = (keg.totalTowers     || 0) + sales.towersSold;
    keg.totalSoldMl     = (keg.totalSoldMl     || 0) + sales.soldMl;
    keg.totalSalesValue = (keg.totalSalesValue || 0) + sales.salesValue;
    keg.lastInventoryAt = new Date();
    // Only move the keg if the count was taken at a bar it is actually assigned to.
    // Counting from the Stock Room must never pull an active keg back off its bar.
    if (locationId) {
      const assignedHere = keg.assignments?.some(a => String(a.barId) === String(locationId));
      if (assignedHere || !keg.assignments?.length) {
        keg.locationId = locationId;
      }
    }
    if (keg.status === 'stockroom' && consumedMl > 0) { keg.status = 'active'; keg.tappedAt = keg.tappedAt || new Date(); }
    await keg.save();

    const kegLog = await logKeg(keg, 'inventory', {
      weightG: weight, openingMl, remainingMl, consumedMl,
      wastageMl: waste, netConsumedMl, wastageReason: waste ? (wastageReason || 'Other') : undefined,
      glassesSold: sales.glassesSold, pitchersSold: sales.pitchersSold, towersSold: sales.towersSold,
      soldMl: sales.soldMl, salesValue: sales.salesValue, varianceMl,
      totalSell: sales.salesValue,
      ...(pos.posConnected ? { posMode: true, ncMl: pos.ncMl, posLines: pos.lines, posWindowFrom: pos.since } : {}),
    }).catch(() => null);
    // Each bill is used by one keg count only
    if (pos.posConnected && kegLog && pos.sales.length) {
      await PosSale.updateMany({ _id: { $in: pos.sales.map(x => x._id) } }, { $set: { kegLogId: kegLog._id } });
    }

    if (waste > 0) {
      await KegWastage.create({
        userId: req.auth.userId, kegId: keg._id, kegTag: keg.kegTag, beerName: keg.beerName,
        outletId: keg.outletId, locationId: keg.locationId, locationName: keg.locationName,
        wasteMl: waste, reason: wastageReason || 'Other',
      });
    }

    await addHistory(req.auth.userId, 'KEG_INVENTORY', {
      outletId: keg.outletId, outletName: keg.outletName, locationName: keg.locationName,
      productName: `${keg.beerName} (${keg.kegTag})`,
      consumedMl, totalSell: sales.salesValue, quantity: remainingMl,
    });

    res.json({
      keg,
      cycle: { openingMl, remainingMl, consumedMl, wastageMl: waste, netConsumedMl, ...sales, varianceMl,
               posMode: Boolean(pos.posConnected), ncMl: pos.ncMl || 0, posLines: pos.lines || 0 },
      isEmpty: remainingMl <= 0,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── One keg connected per beer per bar ──────────────────────────────────────
const kegBeerKey = k => k.draftBeerId ? { draftBeerId: k.draftBeerId } : { draftBeerId: null, beerName: k.beerName };
// The keg at this bar is finished / gone: connect the next one of the same beer waiting there
async function connectNextKeg(keg, barName) {
  if (!keg.locationId) return null;
  const at = { userId: keg.userId, outletId: keg.outletId, status: 'standby', ...kegBeerKey(keg), $or: [{ locationId: keg.locationId }, { 'assignments.barId': keg.locationId }] };
  if (await Keg.exists({ ...at, status: 'active', _id: { $ne: keg._id } })) return null;
  const next = await Keg.findOne(at).sort({ createdAt: 1 });
  if (!next) return null;
  next.status = 'active'; next.tappedAt = new Date();
  await next.save();
  await logKeg(next, 'connect', { remainingMl: next.remainingMl, note: `Connected at ${barName || next.locationName} after ${keg.kegTag}` });
  return next;
}
// POS bills for a keg's beer: when they add up to more than the connected keg holds,
// it is empty — close it and connect the next keg waiting at that bar (only if one is there).
// Checked a few seconds after the bills, so billing is never slowed.
const kegChecks = new Map();
function scheduleKegCheck(userId, outletId, barId, beerId) {
  const k = `${userId}|${barId}|${beerId || ''}`;
  if (kegChecks.has(k)) return;
  kegChecks.set(k, setTimeout(() => { kegChecks.delete(k); kegRoll(userId, outletId, barId, beerId).catch(e => console.error('[keg] roll', e.message)); }, 4000));
}
async function kegRoll(userId, outletId, barId, beerId) {
  const at = { userId, outletId, $or: [{ locationId: barId }, { 'assignments.barId': barId }] };
  const live = await Keg.find({ ...at, status: 'active', ...(beerId ? { draftBeerId: beerId } : {}) }).sort({ tappedAt: 1, createdAt: 1 });
  for (let keg of live) {
    for (let guard = 0; keg && guard < 5; guard++) {
      const next = await Keg.findOne({ ...at, status: 'standby', ...kegBeerKey(keg) }).sort({ createdAt: 1 });
      if (!next) break;
      const w = await kegPosWindow(keg);
      const left = keg.remainingMl ?? keg.capacityMl, poured = w.posConnected ? w.soldMl + w.ncMl : 0;
      if (!w.posConnected || poured < left) break;
      keg = await rollKeg(keg, next, w, poured - left);
    }
  }
}
async function rollKeg(old, next, w, overflow) {
  const openingMl = old.remainingMl ?? old.capacityMl;
  Object.assign(old, { totalConsumedMl: (old.totalConsumedMl || 0) + openingMl, totalSoldMl: (old.totalSoldMl || 0) + Math.min(openingMl, w.soldMl),
    totalSalesValue: (old.totalSalesValue || 0) + (w.salesValue || 0), remainingMl: 0, currentWeightG: old.tareWeightG, status: 'closed', closedAt: new Date() });
  await old.save();
  const log = await logKeg(old, 'closing', { weightG: old.tareWeightG, openingMl, remainingMl: 0, consumedMl: openingMl, wastageMl: 0, netConsumedMl: openingMl,
    soldMl: w.soldMl, ncMl: w.ncMl, posMode: true, posLines: w.lines, posWindowFrom: w.since, varianceMl: openingMl - w.soldMl - w.ncMl, totalSell: w.salesValue,
    note: `Empty by POS sales — ${next.kegTag} connected` });
  if (log && w.sales.length) await PosSale.updateMany({ _id: { $in: w.sales.map(x => x._id) } }, { $set: { kegLogId: log._id } });
  next.status = 'active'; next.tappedAt = new Date();
  next.remainingMl = Math.max(0, (next.remainingMl ?? next.capacityMl) - overflow);
  next.currentWeightG = Math.round(next.tareWeightG + next.remainingMl * (next.densityGPerMl || BEER_DENSITY));
  await next.save();
  await logKeg(next, 'connect', { remainingMl: next.remainingMl,
    note: `Connected after ${old.kegTag} ran empty on POS sales${overflow > 0 ? ` — ${overflow} ML of those bills poured from this keg` : ''}` });
  await addHistory(old.userId, 'KEG_CLOSED', { outletId: old.outletId, outletName: old.outletName, locationName: old.locationName,
    productName: `${old.beerName} (${old.kegTag})`, consumedMl: old.totalConsumedMl, quantity: 0, reason: `Empty by POS sales — ${next.kegTag} connected` });
  return next;
}

// ── Keg ↔ POS ────────────────────────────────────────────────────────────────
// Bills for this keg's beer at the bar(s) the keg feeds, received since the
// keg's previous count and not yet used by any keg count. If no mapping for the
// beer exists at those bars, the keg is not POS-driven and the manual flow stays.
async function kegPosWindow(keg) {
  const bars = [...new Set([...(keg.assignments || []).map(a => String(a.barId)), keg.locationId && String(keg.locationId)].filter(Boolean))];
  if (!bars.length) return { posConnected: false };
  const cfgs = await PosConfig.find({ userId: keg.userId, siRooOutletId: keg.outletId, active: true }).select('_id');
  if (!cfgs.length) return { posConnected: false };
  const mappings = await MenuMapping.find({
    posConfigId: { $in: cfgs.map(c => c._id) }, targetType: 'keg',
    // a mapping for this beer, or one left as "any active keg at that bar"
    kegBeerId: keg.draftBeerId ? { $in: [keg.draftBeerId, null] } : null,
    locationId: { $in: bars }, active: { $ne: false },
  });
  const viaRecipe = keg.draftBeerId && await PosRawMaterial.exists({ userId: keg.userId, kegBeerId: keg.draftBeerId });
  if (!mappings.length && !viaRecipe) return { posConnected: false };

  const lastAssign = (keg.assignments || []).map(a => a.assignedAt).filter(Boolean).sort((a, b) => a - b)[0];
  // from its last count, or from when it was connected at the bar (a keg that waited there poured nothing)
  const since = [keg.lastInventoryAt, keg.tappedAt].filter(Boolean).sort((a, b) => b - a)[0] || lastAssign || keg.connectedAt || keg.createdAt;
  const base = { userId: keg.userId, reversed: { $ne: true }, kegLogId: null, createdAt: { $gt: since, $lte: new Date() } };
  const [direct, poured] = await Promise.all([
    mappings.length ? PosSale.find({ ...base, $or: mappings.map(m => ({ posConfigId: m.posConfigId, kind: m.kind, posItemId: m.posItemId, locationId: String(m.locationId) })) }) : [],
    // lines poured from a recipe whose raw material is this beer's keg: only the keg's share counts
    viaRecipe ? PosSale.find({ ...base, locationId: { $in: bars }, 'recipeParts.kegBeerId': keg.draftBeerId }).lean() : [],
  ]);
  const sales = [...direct, ...poured.map(x => ({ ...x,
    servedMl: x.recipeParts.filter(p => String(p.kegBeerId) === String(keg.draftBeerId)).reduce((a, p) => a + p.ml, 0) }))];
  return { posConnected: true, since, sales, ...sumPosLines(sales) };
}

// Totals for a set of POS lines, NC kept apart
function sumPosLines(sales) {
  let soldMl = 0, soldQty = 0, value = 0, ncMl = 0, ncQty = 0;
  for (const x of sales) {
    const ml = saleMl(x);
    if (x.isNc) { ncMl += ml; ncQty += Number(x.quantity || 0); }
    else { soldMl += ml; soldQty += Number(x.quantity || 0); value += Number(x.lineTotal || 0); }
  }
  return { soldMl: Math.round(soldMl), soldQty, salesValue: Math.round(value), ncMl: Math.round(ncMl), ncQty, lines: sales.length };
}

// What the keg count screen needs before the count: is the POS driving this
// keg, and how much has it billed since the last count.
app.get('/api/kegs/:id/pos-preview', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    const w = await kegPosWindow(keg);
    if (!w.posConnected) return res.json({ posConnected: false });
    const { sales, ...rest } = w;
    res.json(rest);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Standalone wastage entry ──
app.post('/api/kegs/:id/wastage', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { wasteMl, reason } = req.body;
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.status === 'closed') return res.status(400).json({ error: 'This keg is closed' });

    const waste = Number(wasteMl || 0);
    if (waste <= 0) return res.status(400).json({ error: 'Enter a wastage quantity in ML' });
    if (waste > (keg.remainingMl || 0)) return res.status(400).json({ error: `Wastage cannot exceed the ${keg.remainingMl} ML remaining` });

    keg.remainingMl    = Math.max(0, (keg.remainingMl || 0) - waste);
    keg.totalWastageMl = (keg.totalWastageMl || 0) + waste;
    keg.totalConsumedMl = (keg.totalConsumedMl || 0) + waste;
    await keg.save();

    await KegWastage.create({
      userId: req.auth.userId, kegId: keg._id, kegTag: keg.kegTag, beerName: keg.beerName,
      outletId: keg.outletId, locationId: keg.locationId, locationName: keg.locationName,
      wasteMl: waste, reason: reason || 'Other',
    });
    await logKeg(keg, 'wastage', {
      openingMl: keg.remainingMl + waste, remainingMl: keg.remainingMl,
      consumedMl: waste, wastageMl: waste, netConsumedMl: 0,
      wastageReason: reason || 'Other',
    });
    await addHistory(req.auth.userId, 'KEG_WASTAGE', {
      outletId: keg.outletId, outletName: keg.outletName, locationName: keg.locationName,
      productName: `${keg.beerName} (${keg.kegTag})`, quantity: waste,
    });

    res.json(keg);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Declare keg empty — final wastage is mandatory before closing ──
app.post('/api/kegs/:id/declare-empty', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { finalWastageMl, reason } = req.body;
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    if (keg.status === 'closed') return res.status(400).json({ error: 'This keg is already closed' });

    if (finalWastageMl === undefined || finalWastageMl === null || finalWastageMl === '')
      return res.status(400).json({ error: 'Final wastage quantity is required before the keg can be closed', requiresWastage: true });

    const waste = Number(finalWastageMl);
    if (isNaN(waste) || waste < 0) return res.status(400).json({ error: 'Enter a valid final wastage quantity (0 if none)' });

    const openingMl = keg.remainingMl || 0;
    if (waste > openingMl) return res.status(400).json({ error: `Final wastage cannot exceed the ${openingMl} ML remaining` });

    // Everything left in the keg at closure is accounted for: waste + residual pour-out
    keg.totalWastageMl  = (keg.totalWastageMl  || 0) + waste;
    keg.totalConsumedMl = (keg.totalConsumedMl || 0) + openingMl;
    keg.remainingMl     = 0;
    keg.currentWeightG  = keg.tareWeightG;
    keg.status          = 'closed';
    keg.closedAt        = new Date();
    await keg.save();

    if (waste > 0) {
      await KegWastage.create({
        userId: req.auth.userId, kegId: keg._id, kegTag: keg.kegTag, beerName: keg.beerName,
        outletId: keg.outletId, locationId: keg.locationId, locationName: keg.locationName,
        wasteMl: waste, reason: reason || 'Final wastage on keg closure', isFinal: true,
      });
    }
    await logKeg(keg, 'closing', {
      weightG: keg.tareWeightG, openingMl, remainingMl: 0,
      consumedMl: openingMl, wastageMl: waste, netConsumedMl: Math.max(0, openingMl - waste),
      wastageReason: reason || 'Final wastage on keg closure',
      totalSell: kegSellValue(keg, Math.max(0, openingMl - waste)),
      note: 'Keg declared empty and closed',
    });
    await addHistory(req.auth.userId, 'KEG_CLOSED', {
      outletId: keg.outletId, outletName: keg.outletName, locationName: keg.locationName,
      productName: `${keg.beerName} (${keg.kegTag})`,
      consumedMl: keg.totalConsumedMl, quantity: waste,
    });
    const next = await connectNextKeg(keg);

    res.json({ ...keg.toObject(), nextKeg: next ? { _id: next._id, kegTag: next.kegTag } : null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Full lifecycle of a single keg ──
app.get('/api/kegs/:id/history', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const keg = await Keg.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!keg) return res.status(404).json({ error: 'Keg not found' });
    const [logs, wastage] = await Promise.all([
      KegLog.find({ kegId: keg._id }).sort({ at: -1 }),
      KegWastage.find({ kegId: keg._id }).sort({ at: -1 }),
    ]);
    res.json({ keg, logs, wastage });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── All logs / wastage for a location (list views) ──
app.get('/api/kegs-logs', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { outletId, locationId, type } = req.query;
    const filter = { userId: req.auth.userId };
    if (outletId)   filter.outletId   = outletId;
    if (locationId) filter.locationId = locationId;
    if (type)       filter.type       = type;
    res.json(await KegLog.find(filter).sort({ at: -1 }).limit(500));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/kegs-wastage', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const { outletId, locationId } = req.query;
    const filter = { userId: req.auth.userId };
    if (outletId)   filter.outletId   = outletId;
    if (locationId) filter.locationId = locationId;
    res.json(await KegWastage.find(filter).sort({ at: -1 }).limit(500));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════════
// POS ROUTES
//
// The POS module is user-scoped data (connections, mappings, sales) but it is
// administered by SIROO staff. Every handler below is written once against an
// explicit userId, then exposed twice:
//   /api/pos/*        — the operator's own token supplies the userId
//   /api/admin/pos/*  — an admin token passes ?userId= / body.userId
// ══════════════════════════════════════════════════════════════════════════════

function posErr(status, message) { const e = new Error(message); e.status = status; return e; }

const newWebhookKey = () => crypto.randomBytes(24).toString('hex');
function webhookUrlFor(req, cfg) {
  const base = process.env.PUBLIC_BASE_URL || `${req.protocol}://${req.get('host')}`;
  // The key makes the URL unguessable, so nobody else can push fake bills
  return `${base}/api/pos/webhook/${cfg._id}${cfg.webhookKey ? `?key=${cfg.webhookKey}` : ''}`;
}
// A POS push is accepted when it carries the URL key or the configured token
function webhookAuthorised(req, cfg, body) {
  const keyOk   = cfg.webhookKey && req.query?.key && safeEqual(String(req.query.key), cfg.webhookKey);
  const tokenOk = cfg.staticToken && safeEqual(String(readPayloadToken(body, req) ?? ''), String(cfg.staticToken));
  if (!cfg.webhookKey && !cfg.staticToken) return true;   // old connection, nothing configured yet
  return Boolean(keyOk || tokenOk);
}

// Wraps a shared handler so it can be mounted on either route tree.
// resolveUser tells us where the userId comes from for that tree.
function posRoute(handler, resolveUser) {
  return async (req, res) => {
    try {
      const userId = await resolveUser(req);
      res.json(await handler(userId, req));
    } catch (e) {
      res.status(e.status || 500).json({ error: e.message });
    }
  };
}
const fromToken = req => req.auth.userId;
const fromAdmin = async req => {
  const userId = req.query.userId || req.body?.userId;
  if (!userId) throw posErr(400, 'Select a customer first');
  const u = await User.findById(userId).catch(() => null);
  if (!u) throw posErr(404, 'Customer not found');
  return userId;
};

// ── Shared handlers ──────────────────────────────────────────────────────────

const newPosToken = () => 'spt_' + crypto.randomBytes(16).toString('hex');
const sharedWebhookUrl = req => `${process.env.PUBLIC_BASE_URL || `${req.protocol}://${req.get('host')}`}/api/pos/webhook`;

// Everything the mapping form needs for one customer, in a single call
async function posContext(userId) {
  const [outlets, products, recipes, beers, drinks] = await Promise.all([
    Outlet.find({ userId }).sort({ name: 1 }),
    UserProduct.find({ userId, active: { $ne: false } }).select('name category bottleSizeMl barcode outletIds').sort({ name: 1 }).lean(),
    PbRecipe.find({ userId }).sort({ name: 1 }),
    DraftBeer.find({ userId, active: { $ne: false } }).sort({ name: 1 }),
    DrinkRecipe.find({ userId, active: { $ne: false } }).select('name kind outletId').sort({ name: 1 }).lean(),
  ]);
  return {
    outlets: outlets.map(o => ({
      _id: o._id, name: o.name,
      bars: (o.bars || []).map(b => ({ _id: b._id, name: b.name, type: b.type })),
    })),
    products: products.map(p => ({ _id: p._id, name: p.name, category: p.category, bottleSizeMl: p.bottleSizeMl, barcode: p.barcode, outletIds: p.outletIds || [] })),
    recipes:  recipes.map(r => ({ _id: r._id, name: r.name, outletId: r.outletId, yieldMl: r.yieldMl })),
    beers:    beers.map(b => ({ _id: b._id, name: b.name })),
    drinks,                                  // cocktail / mocktail recipes a menu item can be linked to
  };
}

// Resolve a connection's bar scope ('' / null = whole outlet)
function barOfOutlet(outlet, locationId) {
  if (!locationId) return null;
  return outlet?.bars?.find(b => String(b._id) === String(locationId)) || null;
}
function scopeLabel(cfg, outlet) {
  const bar = barOfOutlet(outlet, cfg.locationId);
  return cfg.storeOnly ? 'Stock Room' : bar ? bar.name : 'Whole outlet';
}
// A connection as the admin panel reads it
const cfgOut = (req, c, outlet) => ({ ...c.toObject(), outletName: outlet?.name || '', scope: c.storeOnly ? 'store' : c.locationId ? 'bar' : 'outlet',
  locationName: scopeLabel(c, outlet), webhookUrl: webhookUrlFor(req, c), sharedWebhookUrl: sharedWebhookUrl(req), token: c.staticToken || '', petpoojaReady: petpoojaReady() });

async function posListConfigs(userId, req) {
  const cfgs = await PosConfig.find({ userId }).sort({ createdAt: -1 });
  const outlets = await Outlet.find({ userId });
  const outletOf = id => outlets.find(o => String(o._id) === String(id));
  const ownerOf = c => {
    if (!c.menuSharingCode || c.posName === 'upload') return null;
    const sib = cfgs.filter(x => x.active && x.sync?.enabled !== false && String(x.siRooOutletId) === String(c.siRooOutletId) && x.menuSharingCode === c.menuSharingCode)
      .sort((a, b) => a.createdAt - b.createdAt);
    const own = sib.find(x => !x.locationId) || sib[0];
    return own && String(own._id) !== String(c._id) ? own : null;
  };
  const held = await PosWebhookLog.countDocuments({ userId, held: true });
  // a connection that normally gets bills and has had none for 6 trading hours (noon – 1 am IST)
  const istHour = (new Date().getUTCHours() + 5.5 + (new Date().getUTCMinutes() / 60)) % 24;
  const trading = istHour >= 18 || istHour < 1;
  return cfgs.map(c => {
    const o = outletOf(c.siRooOutletId);
    const via = ownerOf(c);
    return { ...cfgOut(req, c, o), heldBills: held,
             quiet: Boolean(trading && c.active && !c.storeOnly && c.posName !== 'upload' && c.ordersReceived > 50 && c.lastEventAt && Date.now() - c.lastEventAt > 6 * 3600000),
             invViaId: via ? String(via._id) : null,
             invViaLabel: via ? `${via.label || via.posName} (${via.locationId ? via.locationName : 'whole outlet'})` : null,
           };
  });
}

// A bar-scoped connection: every mapping it has points at that bar
async function pinMappingsToBar(cfg) {
  if (!cfg.locationId) return;
  await MenuMapping.updateMany({ posConfigId: cfg._id },
    { $set: { locationId: String(cfg.locationId), locationName: cfg.locationName || '' } });
}

async function posCreateConfig(userId, req) {
  const { siRooOutletId, posName = 'petpooja', label, restID, staticToken, autoDeduct, menuSharingCode, petpoojaName } = req.body;
  const storeOnly = Boolean(req.body.storeOnly), locationId = storeOnly ? null : req.body.locationId;
  if (!siRooOutletId) throw posErr(400, 'Select the outlet this POS belongs to');
  const outlet = await Outlet.findOne({ _id: siRooOutletId, userId });
  if (!outlet) throw posErr(400, 'That outlet does not belong to this customer');
  const bar = barOfOutlet(outlet, locationId);
  if (locationId && !bar) throw posErr(400, 'That bar is not part of this outlet');
  // Each connection has its own token, so several bars of one Petpooja
  // restaurant can each have a connection (the token keeps them apart).
  const token = String(staticToken || '').trim() || newPosToken();
  if (await PosConfig.findOne({ staticToken: token })) throw posErr(409, 'That token is already used by another connection');
  const cfg = await PosConfig.create({
    userId, siRooOutletId, posName: String(posName).toLowerCase(),
    locationId: bar ? String(bar._id) : null, locationName: bar ? bar.name : undefined,
    label: label || (storeOnly ? `${outlet.name} — Stock Room` : bar ? `${outlet.name} — ${bar.name}` : outlet.name), syncMode: 'webhook',
    storeOnly, petpoojaName: String(petpoojaName || '').trim() || undefined,
    // a new billing connection starts in Setup: bills are kept, nothing is poured until Go live
    setup: !storeOnly && req.body.setup !== false,
    restID: restID ? String(restID).trim() : undefined,
    staticToken: token,
    webhookKey: newWebhookKey(),
    autoDeduct: autoDeduct !== false,
    menuSharingCode: String(menuSharingCode || '').trim() || undefined,
    sync: { enabled: true, purchasesFrom: new Date() },
  });
  return cfgOut(req, cfg, outlet);
}

async function posUpdateConfig(userId, req) {
  const cfg = await PosConfig.findOne({ _id: req.params.id, userId });
  if (!cfg) throw posErr(404, 'Connection not found');
  const { label, restID, staticToken, autoDeduct, active, siRooOutletId, locationId,
          menuSharingCode, areaMap, destMap, defaultLocationId, syncEnabled, wastageLocationId } = req.body;
  if (label !== undefined)       cfg.label       = label;
  if (req.body.petpoojaName !== undefined) cfg.petpoojaName = String(req.body.petpoojaName || '').trim() || undefined;
  if (Array.isArray(req.body.restIds)) cfg.restIds = [...new Set(req.body.restIds.map(x => String(x || '').trim()).filter(Boolean))];
  for (const k of ['pegMl', 'glassMl', 'tasterMl', 'acceptDays'])
    if (req.body[k] !== undefined) cfg[k] = Number(req.body[k]) > 0 ? Number(req.body[k]) : undefined;
  if (restID !== undefined)      cfg.restID      = String(restID || '').trim() || undefined;
  if (staticToken !== undefined && String(staticToken || '').trim()) {
    const t = String(staticToken).trim();
    if (await PosConfig.findOne({ staticToken: t, _id: { $ne: cfg._id } })) throw posErr(409, 'That token is already used by another connection');
    cfg.staticToken = t;
  }
  if (menuSharingCode !== undefined) cfg.menuSharingCode = String(menuSharingCode || '').trim() || undefined;
  if (syncEnabled !== undefined) cfg.set('sync.enabled', Boolean(syncEnabled));
  if (autoDeduct !== undefined)  cfg.autoDeduct  = Boolean(autoDeduct);
  if (active !== undefined)      cfg.active      = Boolean(active);
  if (siRooOutletId && String(siRooOutletId) !== String(cfg.siRooOutletId)) {
    const o = await Outlet.findOne({ _id: siRooOutletId, userId });
    if (!o) throw posErr(400, 'That outlet does not belong to this customer');
    cfg.siRooOutletId = siRooOutletId;
    if (locationId === undefined) { cfg.locationId = null; cfg.locationName = undefined; }   // old bar is not in the new outlet
  }
  const outlet = await Outlet.findOne({ _id: cfg.siRooOutletId, userId });
  if (locationId !== undefined) {
    const bar = barOfOutlet(outlet, locationId);
    if (locationId && !bar) throw posErr(400, 'That bar is not part of this outlet');
    cfg.locationId   = bar ? String(bar._id) : null;
    cfg.locationName = bar ? bar.name : undefined;
  }
  // Petpooja area → bar, and transfer destination → SIROO place
  const placeName = id => id === 'ignore' ? 'Not tracked' : (outlet?.bars?.find(b => String(b._id) === String(id))?.name);
  if (Array.isArray(areaMap)) {
    cfg.areaMap = areaMap.filter(a => a?.area && a.locationId && placeName(a.locationId))
      .map(a => ({ area: String(a.area).trim(), locationId: String(a.locationId), locationName: placeName(a.locationId) }));
  }
  if (Array.isArray(destMap)) {
    cfg.destMap = destMap.filter(d => d?.dest && d.locationId && placeName(d.locationId))
      .map(d => ({ dest: String(d.dest).trim(), locationId: String(d.locationId), locationName: placeName(d.locationId) }));
  }
  if (wastageLocationId !== undefined)
    cfg.wastageLocationId = wastageLocationId && placeName(wastageLocationId) ? String(wastageLocationId) : undefined;
  if (defaultLocationId !== undefined)
    cfg.defaultLocationId = defaultLocationId && placeName(defaultLocationId) && defaultLocationId !== 'ignore' ? String(defaultLocationId) : undefined;
  await cfg.save();
  await pinMappingsToBar(cfg);
  if (Array.isArray(areaMap) || Array.isArray(destMap) || defaultLocationId !== undefined || wastageLocationId !== undefined) await reapplyPending(cfg).catch(() => {});
  return cfgOut(req, cfg, outlet);
}

async function posNewToken(userId, req) {
  const cfg = await PosConfig.findOne({ _id: req.params.id, userId });
  if (!cfg) throw posErr(404, 'Connection not found');
  cfg.staticToken = newPosToken();
  await cfg.save();
  return { token: cfg.staticToken };
}

// Petpooja raw materials seen for this customer, with the bottle each is linked to
// ── Alcohol / Beverages / Food ──────────────────────────────────────────────
// Only the bar (alcohol, beverages) is counted; food is hidden in admin by
// default. Petpooja's group on the bill (Liquor / Beverages / Food) decides
// first, then the category, then the item name; a linked bottle is never food.
const KIND_ALC  = /\b(liquors?|alcohol(ic)?|spirits?|whisk(e)?y|whiskies|scotch|bourbon|malts?|vodka|rums?|gin|tequila|mezcal|beers?|draught|draft|pints?|lager|stout|ipa|wines?|champagne|prosecco|sangria|brandy|cognac|liqueurs?|cocktails?|shots?|shooters?|breezers?|cider|pitchers?|buckets?|jager\w*)\b/i;
const KIND_BEV  = /\b(beverages?|drinks?|mocktails?|juices?|soft|sodas?|waters?|coffee|tea|shakes?|smoothies?|colas?|coke|pepsi|sprite|fanta|thums ?up|red ?bull|energy|lassi|lemonade|coolers?|aerated|tonic|ginger ale|mixers?|syrups?|lemons?|limes?|mint|ice)\b/i;
const KIND_FOOD = /\b(food|kitchen|starters?|mains?|main course|desserts?|snacks?|veg|non[- ]?veg|chicken|mutton|lamb|pork|beef|paneer|fish|prawns?|seafood|eggs?|pizzas?|burgers?|pastas?|rice|biryani|noodles?|soups?|salads?|fries|tikka|kebabs?|naan|roti|breads?|curry|dal|sandwich(es)?|momos?|platters?|wings|cheese|butter|ghee|oil|flour|atta|maida|masala|spices?|salt|onions?|tomato(es)?|garlic|potato(es)?|vegetables?|sauces?|ketchup|mayo|ajwain|jeera|coriander|chilli|chillies)\b/i;
function posItemKind({ group, category, name }) {
  for (const t of [group, category]) {
    const x = String(t || '').trim();
    if (!x) continue;
    if (/food|kitchen/i.test(x) && !KIND_ALC.test(x)) return 'food';
    if (KIND_ALC.test(x)) return 'alcohol';
    if (KIND_BEV.test(x)) return 'beverage';
    if (KIND_FOOD.test(x)) return 'food';
  }
  const n = String(name || '');
  if (KIND_ALC.test(n)) return 'alcohol';
  if (KIND_BEV.test(n)) return 'beverage';
  if (KIND_FOOD.test(n)) return 'food';
  return (String(group || '').trim() || String(category || '').trim()) ? 'food' : 'alcohol';
}
const kindOfBottle = category => (KIND_BEV.test(category || '') && !KIND_ALC.test(category || '')) ? 'beverage' : 'alcohol';
async function productCategories(ids) {
  const list = [...new Set((ids || []).filter(Boolean).map(String))];
  if (!list.length) return new Map();
  return new Map((await UserProduct.find({ _id: { $in: list } }).select('category').lean()).map(p => [String(p._id), p.category || '']));
}

const posListRawMaterials = userId => rawRows(userId);
async function posSaveRawMaterial(userId, req) {
  const rm = await PosRawMaterial.findOne({ _id: req.params.id, userId }).select('_id').lean().catch(() => null);
  if (!rm) throw posErr(404, 'Raw material not found');
  const b = req.body;
  // { type: bottle | keg | prebatch | none | '', refId } — or the older { bottleId, ignored }
  const type = b.type !== undefined ? b.type : b.ignored ? 'none' : b.bottleId ? 'bottle' : '';
  const refId = b.refId || b.bottleId || null;
  const Model = { bottle: UserProduct, keg: DraftBeer, prebatch: PbRecipe }[type];
  if (Model && !(refId && await Model.exists({ _id: refId, userId }).catch(() => null))) throw posErr(400, 'That item is not in this customer\'s list');
  await linkRawMaterials(userId, [{ id: rm._id, type, refId }]);
  return (await rawRows(userId)).find(r => String(r._id) === String(rm._id));
}
async function posListRecipes(userId, req) {
  const filter = { userId };
  if (req.query.posConfigId) filter.posConfigId = req.query.posConfigId;
  const list = (await PosRecipe.find(filter).sort({ posItemName: 1 }).limit(2000).lean())
    .map(r => ({ ...r, itemKind: posItemKind({ group: r.posGroup, category: r.posCategory, name: r.posItemName }) }));
  // which ones are already in the Cocktail / Mocktail section
  const drinks = list.length ? await DrinkRecipe.find({ userId, posRecipeId: { $in: list.map(r => r._id) } }).select('posRecipeId name posVersion').lean() : [];
  const byId = new Map(drinks.map(d => [String(d.posRecipeId), d]));
  return list.map(r => { const d = byId.get(String(r._id));
    return { ...r, imported: d ? { name: d.name, upToDate: (d.posVersion || 0) >= (r.version || 0) } : null }; });
}
// Recipes of a connection: Petpooja's (they set the quantities) and SIROO's
// cocktails / mocktails of its outlet — each ingredient with what it is linked to.
// status: ok · missing (an ingredient is not linked) · empty (counts nothing)
async function posRecipeBook(userId, req) {
  const cfg = await ownCfg(userId, req.query.posConfigId);
  const [pp, drinks, menu, beers, pbs] = await Promise.all([
    PosRecipe.find({ posConfigId: cfg._id }).lean(),
    DrinkRecipe.find({ userId, outletId: cfg.siRooOutletId, active: { $ne: false } }).lean(),
    PosMenuItem.find({ posConfigId: cfg._id, kind: { $ne: 'addon' } }).select('posItemId name variation timesSold').lean(),
    DraftBeer.find({ userId }).select('name').lean(), PbRecipe.find({ userId, outletId: cfg.siRooOutletId }).select('name').lean()]);
  const ctx = { raw: new Map(), prod: new Map() };
  await ctxNeeds(cfg, ctx, pp.flatMap(r => r.ingredients.map(i => i.key)), drinks.flatMap(d => d.ingredients.map(i => i.productId)));
  const nameOf = new Map([...beers, ...pbs].map(x => [String(x._id), x.name])), item = new Map(menu.map(m => [m.posItemId, m]));
  const bottle = p => p ? `${p.name} · ${p.bottleSizeMl} ML` : '';
  const status = ings => { const t = ings.filter(i => !i.ignored); return !t.length ? 'empty' : t.some(i => !i.to) ? 'missing' : 'ok'; };
  const petpooja = pp.map(r => {
    const ings = r.ingredients.map(i => {
      const rm = ctx.raw.get(i.key), p = rm?.bottleId && ctx.prod.get(String(rm.bottleId));
      return { name: i.name, qty: i.qtyPerUnit, unit: i.unit, rawId: rm?._id, bottleId: p?._id, ignored: Boolean(rm?.ignored),
        to: p ? bottle(p) : rm?.kegBeerId ? `${nameOf.get(String(rm.kegBeerId)) || 'Keg'} (keg)` : rm?.pbRecipeId ? `${nameOf.get(String(rm.pbRecipeId)) || 'Pre-batch'} (pre-batch)` : '' };
    });
    const m = item.get(r.posItemId);
    return { _id: r._id, source: 'petpooja', name: r.posItemName || r.itemName || r.posItemId, category: r.posCategory || '',
      itemKind: posItemKind({ group: r.posGroup, category: r.posCategory, name: r.posItemName }), version: r.version || 1, learnedAt: r.learnedAt,
      status: status(ings), ingredients: ings, items: [m ? (m.variation ? `${m.name} · ${m.variation}` : m.name) : r.posItemName].filter(Boolean),
      timesSold: m?.timesSold || 0, changes: (r.changes || []).slice(-10).reverse() };
  });
  const siroo = drinks.map(d => {
    const ings = d.ingredients.map(i => {
      const p = i.productId && ctx.prod.get(String(i.productId));
      const to = i.type === 'bottle' ? bottle(p) : i.type === 'keg' ? `${nameOf.get(String(i.kegBeerId)) || 'Any keg at the bar'} (keg)`
        : i.type === 'prebatch' ? `${nameOf.get(String(i.pbRecipeId)) || 'Pre-batch'} (pre-batch)` : '';
      return { name: i.type === 'bottle' ? p?.name || i.name || 'Bottle' : i.name || to, qty: i.ml ?? i.qty, unit: i.ml != null ? 'ML' : i.unit || '', ignored: i.type === 'other', to };
    });
    const mine = (d.posItems || []).filter(x => String(x.posConfigId) === String(cfg._id));
    return { _id: d._id, source: 'siroo', fromPetpooja: d.source === 'petpooja', name: d.name, kind: d.kind, itemKind: d.kind === 'mocktail' ? 'beverage' : 'alcohol',
      status: d.batch?.pbRecipeId && status(ings) === 'empty' ? 'ok' : status(ings), ingredients: ings, items: mine.map(x => x.posItemName),
      batch: d.batch?.pbRecipeId ? { pbRecipeId: d.batch.pbRecipeId, ml: d.batch.ml, name: nameOf.get(String(d.batch.pbRecipeId)) || '' } : null,
      timesSold: mine.reduce((a, x) => a + (item.get(x.posItemId)?.timesSold || 0), 0) };
  });
  return { petpooja, siroo };
}

// Bottles moved in SIROO into (or out of) a connection's bar(s): Stock Room →
// bar assignments (also those made while adding stock) and bar-to-bar transfers.
// Each of them already moves the bar's POS stock; this lists them.
async function posListSirooMoves(userId, req) {
  const cfg = await PosConfig.findOne({ _id: req.query.posConfigId, userId }).lean();
  if (!cfg) throw posErr(404, 'Connection not found');
  const outlet = await Outlet.findById(cfg.siRooOutletId).select('bars').lean();
  const bars = cfg.locationId ? [String(cfg.locationId)]
    : (outlet?.bars || []).filter(b => b.type !== 'stockroom').map(b => String(b._id));
  const since = new Date(Date.now() - Math.min(365, Number(req.query.days) || 90) * 86400000);
  const rows = await History.find({ userId, outletId: cfg.siRooOutletId, action: { $in: ['ASSIGN', 'TRANSFER'] }, at: { $gte: since },
    $or: [{ toLocationId: { $in: bars } }, { fromLocationId: { $in: bars } }] }).sort({ at: -1 }).limit(500).lean();
  // moves Petpooja made are listed as Petpooja transfers already
  return rows.filter(h => !/^(Petpooja|POS) /.test(h.reason || '')).map(h => ({
    _id: h._id, at: h.at, action: h.action, productId: h.productId, productName: h.productName || '',
    quantity: Number(h.quantity ?? h.qty ?? 0), fromName: h.fromLocationName || '', toName: h.toLocationName || '',
    direction: bars.includes(String(h.toLocationId)) ? 'in' : 'out', reason: h.reason || '', itemKind: 'alcohol',
  }));
}
// Where a document takes stock from and to, in words, and what happened
function docRoute(doc, cfg, outlets) {
  const outlet = cfg && outlets.get(String(cfg.siRooOutletId));
  const bars = outlet?.bars || [], stockRoom = bars.find(b => b.type === 'stockroom');
  if (doc.kind === 'wastage') { const w = outlet && cfg ? wastagePlace(outlet, cfg) : {}; return { from: w.loc?.name || '', to: 'Wastage' }; }
  if (doc.fromOutletId || doc.toOutletId) {
    const cross = doc.fromOutletId && doc.toOutletId && String(doc.fromOutletId) !== String(doc.toOutletId);
    const at = (oid, lid) => { const o = outlets.get(String(oid)); const b = o?.bars?.find(x => String(x._id) === String(lid)) || (lid === 'stock' ? o?.bars?.find(x => x.type === 'stockroom') : null);
      return b ? (cross ? `${o.name} · ${b.name}` : b.name) : ''; };
    return { from: doc.fromLocationId ? at(doc.fromOutletId, doc.fromLocationId) : `${doc.party || 'Supplier'}`,
             to: doc.toLocationId ? at(doc.toOutletId, doc.toLocationId) : `${doc.dest || doc.party || 'Outside'} (not in SIROO)` };
  }
  const name = id => id === 'stock' ? stockRoom?.name || 'Stock Room' : bars.find(b => String(b._id) === String(id))?.name || '';
  if (doc.fromLocationId || doc.toLocationId) return { from: name(doc.fromLocationId) || doc.party || '', to: name(doc.toLocationId) || doc.party || '' };
  if (doc.kind === 'purchase') {
    // purchases applied before Update 24.3 kept no place: they all went into the Stock Room
    const at = (doc.lines || []).find(l => l.applied && l.locationId)?.locationId || ((doc.lines || []).some(l => l.applied && l.bottles > 0) ? 'stock' : null);
    return { from: doc.party || 'Supplier', to: at ? name(at) : outlet && cfg ? purchaseLoc(outlet, cfg)?.name || '' : '' };
  }
  const f = outlet && cfg ? placeOf(outlet, doc.from, cfg) : {}, t = outlet && cfg ? placeOf(outlet, doc.dest, cfg) : {};
  return { from: f.loc?.name || doc.from || '', to: t.ignored ? `${doc.dest} (not tracked)` : t.loc?.name || doc.dest || '' };
}
// What happened to the stock, in words — only what really moved
function docStory(doc, r) {
  const done = (doc.lines || []).filter(l => l.applied && l.bottleId);
  const btl = done.reduce((a, l) => a + (l.bottles || 0), 0), ml = done.reduce((a, l) => a + (l.ml || 0), 0);
  const n = x => `${Math.round(x * 100) / 100} bottle${x === 1 ? '' : 's'}`;
  const out = doc.kind === 'transfer' && doc.fromLocationId && !doc.toLocationId;
  const what = doc.kind === 'wastage' ? `${ml.toLocaleString('en-IN')} ML written off at ${r.from}`
    : doc.kind === 'purchase' && !doc.received ? `${n(btl)} added to ${r.to}`
    : out ? `${n(btl)} taken off ${r.from} (sent to ${r.to})` : `${n(btl)} moved ${r.from} → ${r.to}`;
  switch (doc.state) {
    case 'applied':
      if (doc.kind === 'transfer' && doc.accepted?.by === 'petpooja')
        return `Accepted by ${r.to} — the stock moved ${r.from} → ${r.to} with the accepted quantities${doc.accepted.differs ? ' (they differ from those sent)' : ''}`;
      return (btl || ml ? what : 'No stock changed') + (doc.accepted?.by === 'siroo' ? ' · accepted in SIROO' : '');
    case 'partial':  return `${what} · needs attention: ${doc.message || ''}`;
    case 'sent':     return `Sent ${r.from} → ${r.to} — nothing moves until ${r.to} accepts it in the POS`;
    case 'pending':  return `Nothing moved — ${doc.message || 'needs attention'}`;
    case 'ignored':  return doc.message || 'Not stock SIROO tracks — nothing changed';
    case 'reversed': return 'Cancelled in the POS — nothing moved (anything moved before was taken back)';
    case 'error':    return `Could not read this record — ${doc.message || 'something is missing'}`;
    default:         return doc.message || '';
  }
}
const fmtLineQty = (ml, size, bottles) => size ? fmtQty(ml, size) : `${bottles || 0} bottle(s)`;
async function withRoutes(userId, docs) {
  const cfgs = new Map((await PosConfig.find({ userId, _id: { $in: [...new Set(docs.map(d => String(d.posConfigId)))] } }).lean()).map(c => [String(c._id), c]));
  const outlets = new Map((await Outlet.find({ userId }).select('name bars').lean()).map(o => [String(o._id), o]));
  for (const d of docs) {
    const c = cfgs.get(String(d.posConfigId)), r = docRoute(d, c, outlets);
    Object.assign(d, { route: r, routeText: `${r.from || '?'} → ${r.to || '?'}`, story: docStory(d, r) });
    // each line: exactly what moved where, or why not
    for (const l of d.lines || []) {
      const s = l.size, legacy = l.ml == null && l.fromMl == null;
      l.text = !l.applied ? (d.accepted?.by === 'petpooja' ? 'Moved by the receiver\'s acceptance' : d.state === 'reversed' ? 'Not moved — cancelled in the POS' : d.state === 'sent' ? 'Moves when it is accepted' : d.state === 'error' ? 'Not moved — the record could not be read' : l.note || 'Not moved')
        : !l.bottleId ? l.note || 'Not tracked in SIROO'
        : d.kind === 'wastage' ? `${l.ml || 0} ML off ${r.from}${l.note ? ` — ${l.note}` : ''}`
        : legacy ? `${l.bottles || 0} bottle(s) ${d.kind === 'purchase' && !d.received ? `added to ${r.to}` : `moved ${r.from} → ${r.to}`}`
        : [l.fromMl ? `−${fmtLineQty(l.fromMl, s)} ${r.from}` : '', l.ml ? `+${fmtLineQty(l.ml, s)} ${r.to}` : ''].filter(Boolean).join(' · ') + (l.note ? ` — ${l.note}` : '');
    }
  }
  return docs;
}
// Go back through every purchase / transfer / wastage Petpooja recorded for an outlet
// from a date, with today's rules. It runs in the background; every change is
// journalled as it happens. Preview = done and held until Apply or Discard (or 20
// minutes); a server restart discards an unfinished one. Applied = can be undone.
// Documents before the date are left alone (a count already has them).
const rechecking = new Set();
const RECHECK_HOLD_MS = 20 * 60000, recheckTimers = new Map();
async function undoJournal(rec) {
  const levels = [...Object.values(rec.lv || {}), ...(rec.levels || [])];
  for (const d of levels) if (d.full || d.ml) await mongoose.model(d.model).updateOne({ _id: d.id }, { $inc: { fullBottles: -d.full, openMl: -d.ml } });
  for (const d of await PosRecheckDoc.find({ runId: rec._id }).lean())
    d.before ? await PosInvDoc.replaceOne({ _id: d.docId }, d.before) : await PosInvDoc.deleteOne({ _id: d.docId });
  for (const l of rec.logs || []) await mongoose.model(l.model).deleteOne({ _id: l.id });
}
async function recheckReport(userId, run) {
  const moved = [...run.levels.values()].filter(d => d.model === 'Stock' && (d.full || Math.round(d.ml)));
  const rows = await Stock.find({ _id: { $in: moved.map(d => d.id) } }).select('outletId locationId productId').lean();
  const prods = new Map((await UserProduct.find({ _id: { $in: rows.map(r => r.productId) } }).select('name').lean()).map(p => [String(p._id), p.name]));
  const outlet = rows.length ? await cachedOutlet(rows[0].outletId) : null;
  const place = id => outlet?.bars?.find(b => String(b._id) === String(id))?.name || 'Unknown place';
  const stock = rows.map(r => { const d = run.levels.get(`Stock|${r._id}`); return { place: place(r.locationId), product: prods.get(String(r.productId)) || 'Unknown', bottles: Math.round(d.full * 100) / 100, ml: Math.round(d.ml) }; })
    .filter(x => x.bottles || x.ml).sort((a, b) => a.place.localeCompare(b.place) || a.product.localeCompare(b.product));
  const snaps = await PosRecheckDoc.find({ runId: run.id }).lean();
  const ids = snaps.map(d => d.docId);
  const after = new Map((await withRoutes(userId, await PosInvDoc.find({ _id: { $in: ids } }).select('-raw').lean())).map(d => [String(d._id), d]));
  const before = new Map((await withRoutes(userId, snaps.filter(d => d.before).map(({ before: { raw, ...d } }) => d))).map(d => [String(d._id), d]));
  const sig = d => d ? `${d.state}|${d.routeText}|${d.story}` : '';          // what the person sees changes, not internal details
  const cfgs = new Map((await PosConfig.find({ _id: { $in: [...after.values(), ...before.values()].map(d => d.posConfigId) } }).select('label').lean()).map(c => [String(c._id), c.label]));
  const docs = ids.map(id => [before.get(id), after.get(id)]).filter(([b, a]) => sig(b) !== sig(a)).map(([b, a]) => {
    const d = a || b;
    return { label: `${d.kind === 'purchase' ? (d.received ? 'Transfer received' : 'Purchase') : d.kind === 'transfer' ? 'Transfer' : 'Wastage'} ${d.invoiceNo || d.docId}`,
      connection: cfgs.get(String(d.posConfigId)) || '', at: d.docDate || d.createdAt, before: b ? `${b.routeText} · ${b.story}` : 'Not in SIROO before', after: a ? `${a.routeText} · ${a.story}` : 'Removed' };
  }).sort((x, y) => new Date(x.at) - new Date(y.at));
  return { stock, docs, read: { purchases: run.stats.purchases, transfers: run.stats.transfers, wastage: run.stats.wastage } };
}
function releaseRecheck(rec, cfgIds) {
  rechecking.delete(String(rec.outletId)); (cfgIds || []).forEach(id => syncRunning.delete(String(id)));
  clearTimeout(recheckTimers.get(String(rec._id))); recheckTimers.delete(String(rec._id));
}
async function posRecheck(userId, req) {
  if (!req.body.legacy) throw posErr(400, 'Purchases, transfers and wastage are no longer read from the POS — there is nothing to re-check');
  const cfg = await ownCfg(userId, req.body.posConfigId);
  const v = String(req.body.from || '');
  const start = /^\d{4}-\d{2}-\d{2}$/.test(v) ? dayFrom(v) : v ? new Date(v) : null;
  if (!start || isNaN(start)) throw posErr(400, 'Choose the date to re-check from');
  if (start > new Date()) throw posErr(400, 'That date is in the future');
  if (Date.now() - start > 92 * 86400000) throw posErr(400, 'The POS gives at most 92 days back — choose a later date');
  if (!petpoojaReady()) throw posErr(400, 'POS API keys are not set on the server');
  const outletId = String(cfg.siRooOutletId);
  const all = await PosConfig.find({ userId, siRooOutletId: outletId, active: { $ne: false }, menuSharingCode: { $nin: [null, ''] } });
  const cfgs = [];
  for (const c of all) if (String((await invOwnerOf(c))._id) === String(c._id)) cfgs.push(c);
  if (!cfgs.length) throw posErr(400, 'No connection of this outlet reads POS purchases and transfers');
  if (rechecking.has(outletId) || cfgs.some(c => syncRunning.has(String(c._id)))) throw posErr(409, 'A sync or re-check is running for this outlet — wait for it, or open it from "Re-check from a date…"');
  rechecking.add(outletId); cfgs.forEach(c => syncRunning.add(String(c._id)));
  const outlet = await cachedOutlet(outletId);
  const rec = await PosRecheck.create({ userId, outletId, outletName: outlet?.name, from: start, status: 'running', progress: { step: 'Starting' } });
  const cfgIds = cfgs.map(c => c._id);
  const run = { id: rec._id, from: start, levels: new Map(), docs: new Map(), stats: { purchases: 0, transfers: 0, wastage: 0, edited: 0, items: new Set() },
    noteLevel: async (model, id, d) => {
      const k = `${model}|${id}`, m = run.levels.get(k) || { model, id, full: 0, ml: 0 };
      m.full += d.full; m.ml += d.ml; run.levels.set(k, m);
      await PosRecheck.updateOne({ _id: rec._id }, { $set: { [`lv.${model}_${id}`]: m } });
    },
    noteDoc: (docId, before) => PosRecheckDoc.create({ runId: rec._id, docId, before }),
    noteLog: (model, id) => PosRecheck.updateOne({ _id: rec._id }, { $push: { logs: { model, id } } }) };
  (async () => {
    const tick = setInterval(() => PosRecheck.updateOne({ _id: rec._id, status: 'running' }, { $set: { 'progress.read': { ...run.stats, items: undefined } } }).catch(() => {}), 4000);
    try {
      await recheckALS.run(run, async () => {
        // Stock Room connections first: the bars' purchases are then matched to the transfers they answer
        for (const c of [...cfgs].sort((a, b) => Number(Boolean(b.storeOnly)) - Number(Boolean(a.storeOnly))))
          for (const kind of ['purchase', 'transfer', 'wastage']) {
            await PosRecheck.updateOne({ _id: rec._id }, { $set: { 'progress.step': `Reading ${kind === 'purchase' ? 'purchases' : kind === 'transfer' ? 'transfers' : 'wastage'} of ${c.label || 'a connection'}` } });
            await syncDocs(c, kind, run.stats, start);
          }
      });
      clearInterval(tick);
      const report = await recheckReport(userId, run);
      await PosRecheck.updateOne({ _id: rec._id }, { $set: { status: 'ready', report, heldUntil: new Date(Date.now() + RECHECK_HOLD_MS), 'progress.step': 'Ready' } });
      recheckTimers.set(String(rec._id), setTimeout(() => finishRecheck(rec._id, 'discard', cfgIds).catch(e => console.error('[recheck] auto-discard', e.message)), RECHECK_HOLD_MS));
      recheckTimers.get(String(rec._id)).cfgIds = cfgIds;
    } catch (e) {
      clearInterval(tick);
      console.error('[recheck] failed', e.message);
      const fresh = await PosRecheck.findById(rec._id);
      await undoJournal(fresh).catch(x => console.error('[recheck] undo after failure', x.message));
      await PosRecheck.updateOne({ _id: rec._id }, { $set: { status: 'failed', error: `Nothing was kept — ${e.message}` } });
      releaseRecheck(rec, cfgIds);
    }
  })();
  return { id: rec._id, status: 'running' };
}
// apply = keep what the preview did; discard = take it back
async function finishRecheck(id, action, cfgIds) {
  const rec = await PosRecheck.findById(id);
  if (!rec || rec.status !== 'ready') return rec;
  if (action === 'apply') { rec.set({ status: 'applied', appliedAt: new Date() }); await rec.save(); }
  else { await undoJournal(rec); rec.set({ status: 'discarded' }); await rec.save(); }
  const ids = cfgIds || recheckTimers.get(String(rec._id))?.cfgIds ||
    (await PosConfig.find({ userId: rec.userId, siRooOutletId: rec.outletId }).select('_id').lean()).map(c => c._id);
  releaseRecheck(rec, ids);
  return rec;
}
async function posRecheckAction(userId, req) {
  const rec = await PosRecheck.findOne({ _id: req.params.id, userId });
  if (!rec) throw posErr(404, 'Re-check not found');
  const action = req.params.action;
  if (action === 'apply' || action === 'discard') {
    if (rec.status !== 'ready') throw posErr(400, rec.status === 'running' ? 'It is still running — wait until it is ready' : `This re-check is already ${rec.status}`);
    await finishRecheck(rec._id, action);
    return { ok: true, message: action === 'apply' ? 'Re-check applied — the corrected stock is kept' : 'Re-check discarded — stock and documents are as they were' };
  }
  if (action === 'undo') {
    if (rec.status !== 'applied') throw posErr(400, rec.status === 'undone' ? 'This re-check was already undone' : 'Only an applied re-check can be undone');
    const key = String(rec.outletId);
    if (rechecking.has(key)) throw posErr(409, 'A re-check is running for this outlet — try again when it has finished');
    rechecking.add(key);
    try { await undoJournal(rec); rec.set({ status: 'undone', undoneAt: new Date() }); await rec.save(); }
    finally { rechecking.delete(key); }
    return { ok: true, message: 'Re-check undone — stock and documents are as they were before it' };
  }
  throw posErr(400, 'Unknown action');
}
async function posGetRecheck(userId, req) {
  const r = await PosRecheck.findOne({ _id: req.params.id, userId }).select('-lv -levels -logs').lean();
  if (!r) throw posErr(404, 'Re-check not found');
  return r;
}
async function posListRechecks(userId, req) {
  const cfg = await ownCfg(userId, req.query.posConfigId);
  return PosRecheck.find({ userId, outletId: cfg.siRooOutletId }).select('from at status heldUntil appliedAt undoneAt error progress report.stock report.docs outletName').sort({ at: -1 }).limit(20).lean()
    .then(l => l.map(r => ({ _id: r._id, from: r.from, at: r.at, status: r.status || (r.undoneAt ? 'undone' : 'applied'), heldUntil: r.heldUntil, error: r.error, progress: r.progress,
      undoneAt: r.undoneAt, outletName: r.outletName, stock: r.report?.stock?.length || 0, docs: r.report?.docs?.length || 0 })));
}
// a re-check the server did not finish (restart / crash): take it back
async function recoverRechecks() {
  for (const rec of await PosRecheck.find({ status: { $in: ['running', 'ready'] } })) {
    await undoJournal(rec).catch(e => console.error('[recheck] recover', e.message));
    rec.set({ status: 'discarded', error: 'The server restarted before it was applied — nothing was kept' }); await rec.save();
    console.log('[recheck] unfinished re-check taken back:', String(rec._id));
  }
}

async function posListInvDocs(userId, req) {
  const filter = { userId };
  if (req.query.posConfigId) filter.posConfigId = req.query.posConfigId;
  if (req.query.kind) filter.kind = req.query.kind;
  if (req.query.id) return PosInvDoc.findOne({ _id: req.query.id, userId }).lean();     // one document, with what Petpooja sent
  const docs = await PosInvDoc.find(filter).select('-raw').sort({ docDate: -1, createdAt: -1 }).limit(300).lean();
  const days = new Map((await PosConfig.find({ userId }).select('acceptDays').lean()).map(c => [String(c._id), c.acceptDays || 3]));
  for (const d of docs) if (d.state === 'sent') d.overdue = Date.now() - new Date(d.createdAt) > days.get(String(d.posConfigId)) * 86400000;
  const cat = await productCategories(docs.flatMap(d => (d.lines || []).map(l => l.bottleId)));
  for (const d of docs) {
    for (const l of d.lines || []) l.itemKind = l.bottleId ? kindOfBottle(cat.get(String(l.bottleId))) : posItemKind({ name: l.name });
    d.itemKinds = [...new Set((d.lines || []).map(l => l.itemKind))];
  }
  return withRoutes(userId, docs);
}
async function posSyncNow(userId, req) {
  const cfg = await PosConfig.findOne({ _id: req.params.id, userId });
  if (!cfg) throw posErr(404, 'Connection not found');
  // from = pull purchases / transfers again from that day; days = read that many days of sales for recipes
  const from = dayFrom(req.body?.from);
  if (from) { cfg.set('sync.purchasesFrom', from); await cfg.save(); }
  return syncPetpooja(cfg, { from: from || undefined, days: req.body?.days });
}

async function posDeleteConfig(userId, req) {
  const cfg = await PosConfig.findOne({ _id: req.params.id, userId });
  if (!cfg) throw posErr(404, 'Connection not found');
  // purchases / transfers / wastage it took for its Petpooja outlet pass to the
  // next connection using that outlet, so they are not pulled in a second time
  const heir = (await invSiblings(cfg, { activeOnly: false })).find(c => String(c._id) !== String(cfg._id));
  if (heir) await PosInvDoc.updateMany({ posConfigId: cfg._id }, { $set: { posConfigId: heir._id } });
  await Promise.all([
    PosConfig.deleteOne({ _id: cfg._id }),
    MenuMapping.deleteMany({ posConfigId: cfg._id }),
    PosUnmapped.deleteMany({ posConfigId: cfg._id }),
    PosRecipe.deleteMany({ posConfigId: cfg._id }),
    PosMenuItem.deleteMany({ posConfigId: cfg._id }),
  ]);
  return { ok: true };
}

// One background pass per connection at a time; saves made meanwhile are
// picked up by one more pass when it ends.
const reapplyState = new Map();
function reapplySoon(cfg) {
  const k = String(cfg._id);
  const st = reapplyState.get(k);
  if (st) { st.again = true; return; }
  reapplyState.set(k, { again: false });
  const run = async () => {
    try { await reapplyPending(cfg); } catch (e) { console.error('[POS] reapply after mapping', e.message); }
    const cur = reapplyState.get(k);
    if (cur?.again) { cur.again = false; setTimeout(run, 500); } else reapplyState.delete(k);
  };
  setTimeout(run, 300);
}
// The bar a connection's items pour at when nobody picks one: its own bar, its
// default bar, or the outlet's only bar
async function autoBarId(cfg) {
  if (cfg.locationId || cfg.defaultLocationId) return String(cfg.locationId || cfg.defaultLocationId);
  const outlet = await cachedOutlet(cfg.siRooOutletId);
  const bars = (outlet?.bars || []).filter(b => b.type !== 'stockroom' && b.active !== false);
  return bars.length === 1 ? String(bars[0]._id) : '';
}

// Accept auto-mapping suggestions: one (id) or every one that knows its ML
async function posAutoMapNow(userId) {
  const r = await autoMapUser(userId);
  if (r.skipped) return { ok: false, message: 'Auto-mapping is already running — try again in a moment' };
  return { ok: true, ...r, message: `${r.rawLinked} POS raw material(s) linked, ${r.itemsMapped} menu item(s) mapped, ${r.suggestions} suggestion(s) to check` };
}

async function posListSales(userId, req) {
  const { posConfigId, from, to, mapped } = req.query;
  const filter = { userId };
  if (posConfigId)        filter.posConfigId = posConfigId;
  if (mapped === 'true')  filter.mapped = true;
  if (mapped === 'false') filter.mapped = false;
  if (req.query.nc === 'true')  filter.isNc = true;
  if (req.query.nc === 'false') filter.isNc = { $ne: true };
  const sold = dayRange(from, to); if (sold) filter.soldAt = sold;
  const sales  = (await PosSale.find(filter).sort({ soldAt: -1 }).limit(1000).lean()).map(s => ({ ...s }));
  const cat = await productCategories(sales.map(s => s.bottleId));
  for (const s of sales) s.itemKind = s.mapped && s.targetType === 'bottle' && s.bottleId ? kindOfBottle(cat.get(String(s.bottleId)))
    : s.mapped && ['recipe', 'keg'].includes(s.targetType) ? 'alcohol'
    : posItemKind({ group: s.posGroup, category: s.posCategory, name: s.posItemName });
  const active = sales.filter(s => !s.reversed);
  return {
    sales,
    summary: {
      lines: sales.length,
      mapped:    active.filter(s => s.mapped).length,
      unmapped:  active.filter(s => !s.mapped).length,
      cancelled: sales.filter(s => s.reversed).length,
      totalMl:   active.filter(s => s.mapped && !s.isNc).reduce((a, s) => a + saleMl(s), 0),   // ML the bills stand for
      deductedMl:active.reduce((a, s) => a + (s.totalMlDeducted || 0), 0),                     // taken off real stock (POS-tracked bottles)
      totalSell: active.reduce((a, s) => a + (s.lineTotal || 0), 0),
      ncLines:   active.filter(s => s.isNc).length,
      ncMl:      active.filter(s => s.mapped && s.isNc).reduce((a, s) => a + saleMl(s), 0),
      shortfalls:active.filter(s => (s.shortfallMl || 0) > 0).length,
    },
  };
}

// NC register — every non-chargeable line punched on the POS
async function posListNc(userId, req) {
  const { posConfigId, from, to, outletId, locationId } = req.query;
  const filter = { userId, isNc: true, reversed: { $ne: true } };
  if (posConfigId) filter.posConfigId = posConfigId;
  const allowed = req.auth ? allowedOutlets(req) : null;
  if (allowed) filter.siRooOutletId = { $in: allowed };
  const outs = qList(outletId), locs = qList(locationId);
  if (outs.length) {
    if (allowed && outs.some(id => !allowed.map(String).includes(id))) throw posErr(403, 'You do not have access to this outlet');
    filter.siRooOutletId = qIn(outs);
  }
  if (locs.length) filter.locationId = qIn(locs);
  const sold = dayRange(from, to); if (sold) filter.soldAt = sold;
  const rows = await PosSale.find(filter)
    .select('soldAt invoiceId posOrderId tableNo biller posItemName posCategory quantity mapped servedMl mlPerServe locationName unitPrice ncReason')
    .sort({ soldAt: -1 }).limit(2000).lean();
  const items = rows.map(r => ({
    _id: r._id, soldAt: r.soldAt, billNo: r.invoiceId || r.posOrderId, tableNo: r.tableNo,
    biller: r.biller, item: r.posItemName, category: r.posCategory, quantity: r.quantity,
    ml: r.mapped ? saleMl(r) : null, bar: r.locationName, mapped: r.mapped,
    menuValue: Math.round(Number(r.unitPrice || 0) * Number(r.quantity || 0)),
    reason: r.ncReason,
  }));
  return {
    items,
    summary: {
      lines: items.length,
      bills: new Set(rows.map(r => r.posOrderId)).size,
      quantity: items.reduce((a, r) => a + (r.quantity || 0), 0),
      ncMl: items.reduce((a, r) => a + (r.ml || 0), 0),
      menuValue: items.reduce((a, r) => a + r.menuValue, 0),
    },
  };
}

async function posListLogs(userId, req) {
  const q = req.query, filter = { userId };
  if (q.posConfigId) filter.$or = [{ posConfigId: q.posConfigId }, { held: true }];
  if (q.held === 'true') { delete filter.$or; filter.held = true; }
  if (q.id) return PosWebhookLog.findOne({ _id: q.id, userId }).lean();           // one bill, as Petpooja sent it
  const rows = await PosWebhookLog.find(filter).select('-payload').sort({ at: -1 }).limit(Math.min(500, Number(q.limit) || 100)).lean();
  for (const o of rows) o.canReplay = !o.ok && (o.held || REFUSED.test(o.message || ''));
  return rows;
}

// Day view built from the count settlements, so it follows the count windows:
// each count compares the bills since the previous count. "date" = count date.
async function posReconcile(userId, req) {
  const { posConfigId, date } = req.body;
  const cfg = await PosConfig.findOne({ _id: posConfigId, userId });
  if (!cfg) throw posErr(404, 'POS connection not found');

  const dayStart = dayFrom(date), dayEnd = dayTo(date);
  if (!dayStart) throw posErr(400, 'Choose the date');

  const settlements = await PosSettlement.find({
    userId, outletId: cfg.siRooOutletId, reason: 'count', periodTo: { $gte: dayStart, $lte: dayEnd },
    ...(cfg.locationId ? { locationId: String(cfg.locationId) } : {}),
  });

  // several counts of one bottle (or the same bottle in two bars) add up
  const byBottle = new Map();
  for (const st of settlements) {
    const k = String(st.productId);
    const g = byBottle.get(k) || { name: st.productName, size: st.bottleSizeMl, phys: 0, pos: 0, nc: 0, variance: 0, counts: 0 };
    g.phys += st.physicalConsumedMl || 0; g.pos += st.posConsumedMl || 0; g.nc += st.ncMl || 0;
    g.variance += st.varianceMl || 0; g.counts += 1;
    byBottle.set(k, g);
  }

  await Reconciliation.deleteMany({ userId, posConfigId: cfg._id, date: dayStart });
  const records = [];
  for (const [bottleId, g] of byBottle) {
    const tolerance = Math.max(30, (g.size || 750) * 0.05);
    const billed = g.pos + g.nc;
    records.push(await Reconciliation.create({
      userId, siRooOutletId: cfg.siRooOutletId, posConfigId: cfg._id,
      bottleId, bottleName: g.name, date: dayStart,
      physicalConsumedMl: g.phys, posSalesML: g.pos, ncMl: g.nc, counts: g.counts,
      variance: g.variance,
      variancePct: billed > 0 ? ((g.variance / billed) * 100).toFixed(1) + '%' : null,
      status: Math.abs(g.variance) <= tolerance ? 'OK' : g.variance > 0 ? 'SHRINKAGE' : 'SURPLUS',
    }));
  }

  // Bills sitting in the mirror since the last count — waiting for the next
  // count, not missing. Shown for information only.
  const open = await PosStock.find({ userId, outletId: cfg.siRooOutletId, ...(cfg.locationId ? { locationId: String(cfg.locationId) } : {}),
                                    $or: [{ posLines: { $gt: 0 } }, { ncMl: { $gt: 0 } }] });
  const names = new Map((await UserProduct.find({ _id: { $in: open.map(m => m.productId) } }).select('name'))
    .map(p => [String(p._id), p.name]));
  return {
    ok: true, date, records,
    awaitingCount: open.map(m => ({
      bottleId: m.productId, bottleName: names.get(String(m.productId)) || 'Unknown', locationId: m.locationId,
      since: m.anchoredAt, lines: m.posLines, ml: Math.round(m.posConsumedMl || 0), ncMl: Math.round(m.ncMl || 0),
    })),
  };
}

async function posReconciliation(userId, req) {
  const { posConfigId, from, to } = req.query;
  const filter = { userId };
  if (posConfigId) filter.posConfigId = posConfigId;
  const day = dayRange(from, to); if (day) filter.date = day;
  const records = await Reconciliation.find(filter).sort({ date: -1 }).limit(500);
  return {
    records,
    summary: {
      total: records.length,
      ok:           records.filter(r => r.status === 'OK').length,
      shrinkage:    records.filter(r => r.status === 'SHRINKAGE').length,
      surplus:      records.filter(r => r.status === 'SURPLUS').length,
      unreconciled: records.filter(r => r.status === 'UNRECONCILED').length,
      totalNcMl:    records.reduce((a, r) => a + (r.ncMl || 0), 0),
      totalVarianceMl: records.reduce((a, r) => a + (r.variance || 0), 0),
    },
  };
}

// ── Webhook — public and unauthenticated, per the Global API spec ────────────
// Petpooja's bill sends restID as its outlet code, which can be the menu sharing
// code (e.g. "q6yfgeu91n") rather than the number shown in Petpooja (e.g. 451240),
// so a bill matches the connection on either.
const sameRest = (a, b) => String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();
const restKnown = (cfg, rid) => [cfg.restID, cfg.menuSharingCode, ...(cfg.restIds || [])].some(x => x && sameRest(x, rid));
const billCfgs = { active: true, storeOnly: { $ne: true }, posName: { $ne: 'upload' } };

// Which connection a bill belongs to. The token (or a connection's own address)
// says whose bill it is; the Petpooja outlet ID inside the bill has the last
// word on which of that customer's connections gets it. A bill is never moved
// to another customer, and one that fits no connection is held, not refused.
async function routeBill(start, restID, restaurant) {
  if (!restID || restKnown(start, restID)) return { cfg: start };
  const sibs = (await PosConfig.find({ ...billCfgs, userId: start.userId, _id: { $ne: start._id } })).filter(c => restKnown(c, restID));
  if (sibs.length === 1) return { cfg: sibs[0], moved: true };
  if (sibs.length > 1) return { hold: `Held — ${sibs.length} connections use POS outlet "${restID}" and the bill's token is not one of theirs` };
  if (!start.restID && !(start.restIds || []).length) return { cfg: start };      // a new connection: its first bill tells its ID
  // the same outlet under its other ID (Petpooja uses a number and a code): the outlet's name on the bill says so
  if (restaurant && start.petpoojaName && normName(restaurant) === normName(start.petpoojaName)) return { cfg: start };
  return { hold: `Held — POS outlet "${restID}" is not linked to a connection yet` };
}
async function learnRest(cfg, restID, restaurant) {
  const set = {};
  // the number Petpooja shows for the outlet is kept as the main ID rather than a copy of the menu sharing code
  if (restID && (!cfg.restID || (sameRest(cfg.restID, cfg.menuSharingCode) && !sameRest(restID, cfg.menuSharingCode)))) set.restID = restID;
  if (restaurant && !cfg.petpoojaName) set.petpoojaName = restaurant;
  if (!restID || restKnown(cfg, restID)) { if (Object.keys(set).length) await PosConfig.updateOne({ _id: cfg._id }, { $set: set }).catch(() => {}); return; }
  await PosConfig.updateOne({ _id: cfg._id }, { $set: set, $addToSet: { restIds: restID } }).catch(() => {});
}
const billFacts = body => { const R = body?.properties?.Restaurant || {}, O = body?.properties?.Order || {};
  return { restID: String(R.restID || '').trim(), restaurant: String(R.res_name || '').trim().slice(0, 120), orderId: String(O.orderID ?? ''), orderStatus: String(O.status || '') }; };

async function handlePetpoojaWebhook(req, res, cfgFromPath) {
  const body = req.body || {};
  const { restID, restaurant, orderId, orderStatus } = billFacts(body);
  const token = String(readPayloadToken(body, req) || '').trim();
  const seen = { restID, restaurant, orderId, event: body.event, payload: body,
    contentType: String(req.headers['content-type'] || '').slice(0, 80), ip: req.ip, tokenSeen: token ? `…${token.slice(-6)}` : '' };
  const log = extra => PosWebhookLog.create({ ...seen, ...extra }).catch(() => {});
  const held = async (userId, message) => { await log({ userId, ok: false, held: true, message }); return res.json({ success: '1', message: 'Received' }); };
  let cfg = null;
  try {
    // 1. the token inside the bill  2. the connection's own address  3. the restaurant ID alone
    let start = token ? await PosConfig.findOne({ staticToken: token, active: true }) : null;
    if (!start && cfgFromPath) {
      if (!webhookAuthorised(req, cfgFromPath, body)) {
        console.warn(`[security] rejected POS push for ${cfgFromPath._id} from ${req.ip}`);
        await log({ posConfigId: cfgFromPath._id, userId: cfgFromPath.userId, ok: false, message: 'Rejected — wrong or missing webhook key / token' });
        return res.status(401).json({ success: '0', message: 'Invalid token' });
      }
      start = cfgFromPath;
    }
    if (!start && !token && restID) {
      const list = (await PosConfig.find({ ...billCfgs, $or: [{ restID: { $nin: [null, ''] } }, { menuSharingCode: { $nin: [null, ''] } }, { 'restIds.0': { $exists: true } }] }))
        .filter(c => restKnown(c, restID));
      if (list.length === 1) start = list[0];
      else if (list.length > 1 && list.every(c => String(c.userId) === String(list[0].userId)))
        return held(list[0].userId, `Held — no token in the bill and ${list.length} connections use POS outlet "${restID}"`);
      else if (list.length > 1) {
        await log({ ok: false, message: 'No token in the bill and several customers use this restaurant ID — the POS must send the token' });
        return res.status(401).json({ success: '0', message: 'Token required' });
      }
    }
    if (!start) {
      await log({ ok: false, message: !body?.properties ? 'The bill arrived empty or in a format SIROO could not read'
        : token ? `Unknown token (${seen.tokenSeen}) — check the token the POS has for this outlet`
        : `No token in the bill (restaurant ID ${restID || 'not sent'}) — ask the POS company to send the token, or link this restaurant ID to a connection` });
      return res.status(404).json({ success: '0', message: 'No POS connection matches this token / restaurant' });
    }
    if (body.event && body.event !== 'orderdetails') {
      await log({ posConfigId: start._id, userId: start.userId, ok: true, message: 'Ignored — unsupported event' });
      return res.json({ success: '1', message: 'Event ignored' });
    }
    const route = await routeBill(start, restID, restaurant);
    if (route.hold) return held(start.userId, route.hold);
    cfg = route.cfg;
    await learnRest(cfg, restID, restaurant);
    const result = await processPetpoojaOrder(cfg, body);
    // Petpooja has another connection's token / address for this outlet: counted here, and flagged
    if (route.moved) await PosConfig.updateOne({ _id: cfg._id }, { $set: { wrongRoute: { at: new Date(), via: start.label || String(start._id) } } }).catch(() => {});
    else if (cfg.wrongRoute?.at) await PosConfig.updateOne({ _id: cfg._id }, { $unset: { wrongRoute: 1 } }).catch(() => {});
    await log({ posConfigId: cfg._id, userId: cfg.userId, event: body.event || 'orderdetails', orderStatus, ok: result.ok,
      message: route.moved ? `${result.message} · arrived with the token / address of "${start.label || 'another connection'}"` : result.message,
      linesTotal: result.linesTotal || 0, linesMapped: result.linesMapped || 0, mlDeducted: result.mlDeducted || 0 });
    // Always 200 on a processed bill so Petpooja does not retry a good push
    return res.json({ success: result.ok ? '1' : '0', message: result.message });
  } catch (e) {
    await log({ posConfigId: cfg?._id, userId: cfg?.userId, ok: false, message: e.message });
    return res.status(500).json({ success: '0', message: e.message });
  }
}

// Bills SIROO kept but did not count (held, or refused before Update 24) are run
// again with the rules above. A bill already counted is never counted twice.
const REFUSED = /^Rejected — (token belongs to restaurant|the bill is from restaurant ID)/;
async function replayBills(userId, { force, logFilter } = {}) {
  const cfgs = await PosConfig.find({ userId });
  const ids = cfgs.map(c => c._id);
  const mine = { $or: [{ userId }, { posConfigId: { $in: ids } }] };
  const logs = (await PosWebhookLog.find(logFilter || { ok: false, ...mine }).sort({ at: 1 }).limit(5000))
    .filter(l => logFilter || l.held || REFUSED.test(l.message || ''));
  const byId = new Map(cfgs.map(c => [String(c._id), c]));
  let done = 0, heldN = 0, failed = 0;
  for (const l of logs) {
    const body = l.payload;
    if (!body?.properties || (body.event && body.event !== 'orderdetails')) continue;
    const { restID, restaurant, orderId, orderStatus } = billFacts(body);
    const token = String(readPayloadToken(body, { query: {}, headers: {} }) || '').trim();
    const start = force || cfgs.find(c => token && c.staticToken === token) || byId.get(String(l.posConfigId))
      || (list => list.length === 1 ? list[0] : null)(cfgs.filter(c => restID && restKnown(c, restID)));
    const route = !start ? { hold: 1 } : force ? { cfg: force } : await routeBill(start, restID, restaurant);
    if (route.hold) { heldN++; if (!l.held && start) { l.set({ held: true, userId, posConfigId: undefined, message: route.hold }); await l.save(); } continue; }
    try {
      await learnRest(route.cfg, restID, restaurant);
      if (!restKnown(route.cfg, restID)) (route.cfg.restIds ||= []).push(restID);
      const r = await processPetpoojaOrder(route.cfg, body, { late: true });
      l.set({ posConfigId: route.cfg._id, userId, ok: r.ok, held: false, orderId: l.orderId || orderId, orderStatus, restaurant: l.restaurant || restaurant,
        linesTotal: r.linesTotal, linesMapped: r.linesMapped, mlDeducted: r.mlDeducted, message: `Processed later — ${r.message}` });
      await l.save(); r.ok ? done++ : failed++;
    } catch (e) { failed++; }
  }
  return { ok: true, done, held: heldN, failed,
    message: done || failed || heldN ? `${done} bill(s) processed${failed ? `, ${failed} could not be` : ''}${heldN ? ` · ${heldN} still held (link their Petpooja outlet to a connection)` : ''}` : 'No held or refused bills' };
}
// Held bills of a customer, one row per Petpooja outlet
async function posListHeld(userId) {
  const rows = await PosWebhookLog.aggregate([{ $match: { userId: new mongoose.Types.ObjectId(String(userId)), held: true } },
    { $group: { _id: '$restID', restaurant: { $last: '$restaurant' }, bills: { $sum: 1 }, first: { $min: '$at' }, last: { $max: '$at' }, why: { $last: '$message' } } }, { $sort: { last: -1 } }]);
  return rows.map(r => ({ restID: r._id || '', restaurant: r.restaurant || '', bills: r.bills, first: r.first, last: r.last, why: r.why }));
}
// Link a Petpooja outlet ID to a connection, then run the bills that were waiting for it
async function posLinkRest(userId, req) {
  const cfg = await PosConfig.findOne({ _id: req.body.posConfigId, userId });
  if (!cfg) throw posErr(404, 'Connection not found');
  const restID = String(req.body.restID || '').trim();
  if (!restID) throw posErr(400, 'No POS outlet ID');
  const clash = (await PosConfig.find({ ...billCfgs, _id: { $ne: cfg._id } })).find(c => restKnown(c, restID) && String(c.userId) !== String(userId));
  if (clash) throw posErr(409, 'That POS outlet ID belongs to another customer');
  await PosConfig.updateOne({ _id: cfg._id }, { $addToSet: { restIds: restID } });
  // bills that matched no customer at all (no token) come along too
  await PosWebhookLog.updateMany({ restID, ok: false, userId: { $exists: false }, $or: [{ posConfigId: { $exists: false } }, { posConfigId: null }] }, { $set: { userId, held: true } });
  return replayBills(userId);
}

app.post('/api/pos/webhook/:configId', ...webhookParsers, async (req, res) => {
  const cfg = await PosConfig.findById(req.params.configId).catch(() => null);
  return handlePetpoojaWebhook(req, res, cfg);
});
app.post('/api/pos/webhook', ...webhookParsers, async (req, res) => handlePetpoojaWebhook(req, res, null));
// Petpooja (or anyone) opening the address to check it is there
// Admin: webhook calls that matched no connection (any customer) — why a bill didn't show up
app.get('/api/admin/pos/unmatched-calls', adminMiddleware, async (req, res) => {
  const rows = await PosWebhookLog.find({ held: { $ne: true }, ok: false, $or: [{ posConfigId: { $exists: false } }, { posConfigId: null }] }).sort({ at: -1 }).limit(100).lean();
  res.json(rows.map(r => ({ _id: r._id, at: r.at || r.createdAt, restID: r.restID, orderId: r.orderId || r.payload?.properties?.Order?.orderID || '',
    restaurant: r.payload?.properties?.Restaurant?.res_name || '', message: r.message, contentType: r.contentType, tokenSeen: r.tokenSeen,
    ...(req.query.withPayload === 'true' ? { payload: r.payload } : {}) })));
});
app.get('/api/pos/webhook', (req, res) => res.json({ success: '1', message: 'SIROO webhook is live — send POS orderdetails here with POST' }));

// Reachability check — lets staff confirm the URL before handing it to Petpooja
app.get('/api/pos/webhook/:configId', async (req, res) => {
  const cfg = await PosConfig.findById(req.params.configId).catch(() => null);
  // Without the right key, don't even confirm the connection exists
  if (!cfg || (cfg.webhookKey && !(req.query?.key && safeEqual(String(req.query.key), cfg.webhookKey))))
    return res.status(404).json({ ok: false, message: 'Unknown POS connection' });
  res.json({ ok: true, message: 'Webhook endpoint is live. The POS should POST order details here.', posName: cfg.posName, restID: cfg.restID || null });
});

// ── Admin tree — SIROO staff acting for a customer ───────────────────────────
const A = [adminMiddleware];
// ══════════════════════════════════════════════════════════════════════════════
// UPDATE 24 — setting a connection up before go-live
//   menu (upload + linking sheet + quick links), raw material report + linking
//   sheet, recipe sheet, readiness check, go-live.
// ══════════════════════════════════════════════════════════════════════════════
const compact = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));
async function ownCfg(userId, id) {
  const cfg = id ? await PosConfig.findOne({ _id: id, userId }).catch(() => null) : null;
  if (!cfg) throw posErr(404, 'Connection not found');
  return cfg;
}
// The bar a link is stored against; the bill's own area decides where it pours
async function linkBar(cfg) {
  const bars = ((await cachedOutlet(cfg.siRooOutletId))?.bars || []).filter(b => b.type !== 'stockroom');
  const id = await autoBarId(cfg);
  const bar = bars.find(b => String(b._id) === String(id)) || bars[0];
  if (!bar) throw posErr(400, 'This outlet has no bar yet');
  return bar;
}
// The first row of an uploaded sheet that has every wanted column
function sheetHeader(rows, wanted) {
  for (let i = 0; i < Math.min(rows.length, 25); i++) {
    const cells = (rows[i] || []).map(c => normName(c));
    if (wanted.every(w => cells.includes(w))) return { at: i, cells, col: name => cells.indexOf(normName(name)) };
  }
  return null;
}
const cellText = (r, i) => i >= 0 ? String(r[i] ?? '').trim() : '';

// ── The menu with what every item is linked to (same order a bill uses) ──────
async function menuRows(cfg, { all = false } = {}) {
  const [items, maps, recs, drinks, inbox, beers, pbs] = await Promise.all([
    PosMenuItem.find({ posConfigId: cfg._id }).sort({ category: 1, name: 1, variation: 1 }).lean(),
    MenuMapping.find({ posConfigId: cfg._id, active: { $ne: false } }).lean(),
    PosRecipe.find({ posConfigId: cfg._id }).select('posItemId ingredients version').lean(),
    DrinkRecipe.find({ userId: cfg.userId, outletId: cfg.siRooOutletId, active: { $ne: false }, 'posItems.posConfigId': cfg._id }).select('name kind posItems batch source ingredients').lean(),
    PosUnmapped.find({ posConfigId: cfg._id, ignored: { $ne: true } }).select('kind posItemId suggest qtySeen').lean(),
    DraftBeer.find({ userId: cfg.userId }).select('name').lean(),
    PbRecipe.find({ userId: cfg.userId, outletId: cfg.siRooOutletId }).select('name').lean(),
  ]);
  const ctx = { raw: new Map(), prod: new Map() };
  await ctxNeeds(cfg, ctx, recs.flatMap(r => r.ingredients.map(i => i.key)), [...maps.map(m => m.bottleId), ...drinks.flatMap(d => (d.ingredients || []).map(i => i.productId).filter(Boolean))]);
  const nameOf = new Map([...beers, ...pbs].map(x => [String(x._id), x.name]));
  const mapBy = new Map(maps.map(m => [`${m.kind}:${m.posItemId}`, m])), recBy = new Map(recs.map(r => [r.posItemId, r]));
  const inboxBy = new Map(inbox.map(u => [`${u.kind}:${u.posItemId}`, u])), drinkBy = new Map();
  for (const d of drinks) for (const it of d.posItems) if (String(it.posConfigId) === String(cfg._id)) drinkBy.set(it.posItemId, d);
  const rows = [];
  for (const it of items) {
    const isItem = it.kind !== 'addon', key = `${it.kind || 'item'}:${it.posItemId}`;
    const r = isItem && recBy.get(it.posItemId), m = mapBy.get(key), d = isItem && drinkBy.get(it.posItemId), wait = inboxBy.get(key);
    const recipe = r ? r.ingredients.map(i => {
      const rm = ctx.raw.get(i.key), p = rm?.bottleId && ctx.prod.get(String(rm.bottleId));
      return { name: i.name, qty: i.qtyPerUnit, unit: i.unit, rawId: rm?._id, ignored: Boolean(rm?.ignored), bottleId: p?._id,
        to: p ? p.name : rm?.kegBeerId ? `${nameOf.get(String(rm.kegBeerId)) || 'Keg'} (keg)` : rm?.pbRecipeId ? `${nameOf.get(String(rm.pbRecipeId)) || 'Pre-batch'} (pre-batch)` : '' };
    }) : null;
    const tracked = (recipe || []).filter(i => !i.ignored), mp = m && ctx.prod.get(String(m.bottleId));
    let status = 'needs', link = null;
    if (recipe && (tracked.some(i => i.to) || !tracked.length))
      link = { via: 'petpooja', missing: tracked.filter(i => !i.to).length, text: tracked.map(i => `${i.to || `${i.name} — not linked`} ${i.qty} ${i.unit}`).join(' + ') || 'Nothing SIROO tracks' };
    else if (m && (m.targetType !== 'bottle' || mp)) {
      const name = m.targetType === 'bottle' ? mp.name : nameOf.get(String(m.kegBeerId || m.pbRecipeId)) || (m.targetType === 'keg' ? 'Any keg at the bar' : 'Pre-batch');
      link = { via: 'link', type: m.targetType, name, bottleId: m.bottleId, kegBeerId: m.kegBeerId, pbRecipeId: m.pbRecipeId, ml: m.mlPerServe, sizeMl: mp?.bottleSizeMl, auto: Boolean(m.auto),
               text: `${name}${m.targetType === 'bottle' ? '' : ` (${m.targetType === 'keg' ? 'keg' : 'pre-batch'})`} · ${m.mlPerServe} ML` };
    } else if (d) {
      // a recipe whose ingredients are all "other" (or not linked) pours 0 ML: say so
      const empty = !d.batch?.pbRecipeId && !(d.ingredients || []).some(i => (i.type === 'bottle' && i.productId) || (i.type === 'prebatch' && i.pbRecipeId) || i.type === 'keg');
      link = { via: 'recipe', drinkId: d._id, name: d.name, kind: d.kind, empty, text: `${d.name} (${d.kind})${empty ? ' — counts nothing: no ingredient is a SIROO bottle' : ''}` };
    }
    else if (recipe) link = { via: 'petpooja', waiting: true, missing: tracked.length, text: `Link raw materials: ${tracked.map(i => i.name).join(', ')}` };
    if (link && !link.waiting) status = 'linked'; else if (it.ignored) status = 'ignored';
    const ws = wait?.suggest?.bottleId ? { kind: 'bottle', refId: wait.suggest.bottleId, name: wait.suggest.name, sizeMl: wait.suggest.sizeMl, ml: wait.suggest.ml, mlFrom: wait.suggest.mlFrom, why: wait.suggest.why } : null;
    const suggest = status === 'needs' ? (it.suggest?.kind ? it.suggest : ws) : undefined;
    let kind = posItemKind({ group: it.group, category: it.category, name: it.name });
    if (kind === 'food' && (status === 'linked' || suggest)) kind = 'alcohol';
    if (!all && kind === 'food' && status !== 'linked') continue;       // the kitchen's items are not listed
    rows.push({ _id: it._id, itemKind: it.kind || 'item', posItemId: it.posItemId, name: it.name, variation: it.variation || '', category: it.category || '', area: it.area || '',
      price: it.price, shortCode: it.shortCode || '', kind, status, link, recipe, suggest,
      drink: d ? { _id: d._id, name: d.name, kind: d.kind, source: d.source,
        batch: d.batch?.pbRecipeId ? { pbRecipeId: d.batch.pbRecipeId, ml: d.batch.ml, name: nameOf.get(String(d.batch.pbRecipeId)) || '' } : null } : null,
      waiting: wait?.qtySeen || 0, timesSold: it.timesSold || 0, lastSoldAt: it.lastSoldAt, billed: !it.posItemId.startsWith('n:'),
      // every name this item can be found by: its raw materials and the SIROO bottles they (or it) are linked to
      find: [link?.name, link?.text, ...(recipe || []).flatMap(i => [i.name, i.to]), ...(d?.ingredients || []).map(i => i.productId ? ctx.prod.get(String(i.productId))?.name : i.name),
        d?.batch?.pbRecipeId ? nameOf.get(String(d.batch.pbRecipeId)) : '', suggest?.name].filter(Boolean).join(' ') });
  }
  return rows;
}
// Menu of one connection. Users give their outlet (and bar's connection); admin the connection.
async function posListMenu(userId, req) {
  const q = req.query;
  // a bar without a POS has its sales-upload "connection": its items are linked here too
  const cfgs = await PosConfig.find({ userId, storeOnly: { $ne: true }, ...(q.outletId ? { siRooOutletId: q.outletId } : {}) }).sort({ posName: 1, createdAt: 1 });
  const cfg = cfgs.find(c => String(c._id) === String(q.posConfigId)) || (q.posConfigId ? null : cfgs.find(c => c.posName !== 'upload') || cfgs[0]);
  if (q.posConfigId && !cfg) throw posErr(404, 'Connection not found');
  if (cfg && req.auth?.role === 'subuser' && !canUseOutlet(req, cfg.siRooOutletId)) throw posErr(403, 'You do not have access to this outlet');
  const rows = cfg ? await menuRows(cfg, { all: q.all === 'true' }) : [];
  return { posConfigId: cfg?._id || null, rows,
    connections: cfgs.map(c => ({ _id: c._id, label: c.label || c.locationName || 'Connection', locationId: c.locationId || null, locationName: c.locationName || 'Whole outlet', setup: Boolean(c.setup) })) };
}

// Link menu items — one or hundreds at once.
//   type bottle | keg | prebatch (+ mlPerServe) · drink (a SIROO recipe) · none (not tracked) · clear
async function linkMenuItems(cfg, list) {
  const userId = cfg.userId;
  const items = new Map((await PosMenuItem.find({ posConfigId: cfg._id, _id: { $in: list.map(l => l.id).filter(Boolean) } }).lean().catch(() => [])).map(i => [String(i._id), i]));
  const ids = k => [...new Set(list.map(l => l[k]).filter(Boolean).map(String))];
  const find = (Model, k, extra = {}) => ids(k).length ? Model.find({ userId, _id: { $in: ids(k) }, ...extra }).select('_id').lean().catch(() => []) : [];
  const [prods, beers, pbs, drinks, bar] = await Promise.all([find(UserProduct, 'bottleId'), find(DraftBeer, 'kegBeerId'),
    find(PbRecipe, 'pbRecipeId', { outletId: cfg.siRooOutletId }), find(DrinkRecipe, 'drinkId', { outletId: cfg.siRooOutletId }), linkBar(cfg)]);
  const has = (arr, id) => arr.some(x => String(x._id) === String(id));
  const mapOps = [], dropMap = [], addDrink = new Map(), touched = [], ignore = [], unignore = [], errors = [];
  for (const l of list) {
    const it = items.get(String(l.id));
    if (!it) { errors.push({ id: l.id, error: 'Item not found on this connection' }); continue; }
    const kind = it.kind || 'item', label = it.variation ? `${it.name} · ${it.variation}` : it.name, ml = Number(l.mlPerServe);
    const fail = error => errors.push({ id: l.id, name: label, error });
    if (['bottle', 'keg', 'prebatch'].includes(l.type)) {
      if (!(ml > 0) || ml > 60000) { fail('Enter the ML one billed unit pours'); continue; }
      if (l.type === 'bottle' && !has(prods, l.bottleId)) { fail('Choose the bottle'); continue; }
      if (l.type === 'prebatch' && !has(pbs, l.pbRecipeId)) { fail('Choose the pre-batch'); continue; }
      if (l.type === 'keg' && l.kegBeerId && !has(beers, l.kegBeerId)) { fail('Choose the draught beer'); continue; }
      mapOps.push({ updateOne: { filter: { posConfigId: cfg._id, kind, posItemId: it.posItemId }, upsert: true, update: { $set: {
        userId, posItemName: label, posCategory: it.category, locationId: String(bar._id), locationName: bar.name, targetType: l.type,
        bottleId: l.type === 'bottle' ? l.bottleId : null, pbRecipeId: l.type === 'prebatch' ? l.pbRecipeId : null,
        kegBeerId: l.type === 'keg' ? (l.kegBeerId || null) : null, mlPerServe: ml, active: true, auto: false, notes: l.notes || '' } } } });
      unignore.push(it._id);
    } else if (l.type === 'drink' && kind === 'item') {
      if (!has(drinks, l.drinkId)) { fail('Choose the recipe'); continue; }
      addDrink.set(String(l.drinkId), [...(addDrink.get(String(l.drinkId)) || []), { posConfigId: cfg._id, posItemId: it.posItemId, posItemName: label }]);
      dropMap.push({ kind, posItemId: it.posItemId }); unignore.push(it._id);
    } else if (l.type === 'none' || l.type === 'clear') {
      dropMap.push({ kind, posItemId: it.posItemId }); (l.type === 'none' ? ignore : unignore).push(it._id);
    } else { fail('Choose what it is linked to'); continue; }
    touched.push({ kind, posItemId: it.posItemId });
  }
  if (!touched.length) return { ok: !errors.length, linked: 0, errors };
  const itemIds = touched.filter(t => t.kind === 'item').map(t => t.posItemId);
  // one menu item belongs to one recipe: it leaves any other first
  if (itemIds.length) await DrinkRecipe.updateMany({ userId, outletId: cfg.siRooOutletId, posItems: { $elemMatch: { posConfigId: cfg._id, posItemId: { $in: itemIds } } } },
    { $pull: { posItems: { posConfigId: cfg._id, posItemId: { $in: itemIds } } } });
  await Promise.all([
    mapOps.length && MenuMapping.bulkWrite(mapOps, { ordered: false }),
    dropMap.length && MenuMapping.deleteMany({ posConfigId: cfg._id, $or: dropMap }),
    ignore.length && PosMenuItem.updateMany({ _id: { $in: ignore } }, { $set: { ignored: true } }),
    unignore.length && PosMenuItem.updateMany({ _id: { $in: unignore } }, { $set: { ignored: false } }),
    PosUnmapped.deleteMany({ posConfigId: cfg._id, $or: touched }),
    ...[...addDrink].map(([id, its]) => DrinkRecipe.updateOne({ _id: id }, { $push: { posItems: { $each: its } } })),
  ]);
  reapplySoon(cfg);          // bills waiting for these items are poured in the background
  return { ok: !errors.length, linked: touched.length, errors,
    message: `${touched.length} item(s) saved${errors.length ? ` · ${errors.length} could not be: ${errors[0].name || ''} — ${errors[0].error}` : ''}` };
}
async function posLinkMenu(userId, req) {
  const cfg = await ownCfg(userId, req.body.posConfigId);
  if (req.auth?.role === 'subuser' && !canUseOutlet(req, cfg.siRooOutletId)) throw posErr(403, 'You do not have access to this outlet');
  const list = Array.isArray(req.body.links) ? req.body.links.slice(0, 5000) : [];
  if (!list.length) throw posErr(400, 'Nothing to link');
  const r = await linkMenuItems(cfg, list);
  if (list.length === 1 && r.errors.length) throw posErr(400, r.errors[0].error);
  return r;
}
// Accept every suggestion that is sure (clear name match and a known ML)
async function posAcceptMenu(userId, req) {
  const cfg = await ownCfg(userId, req.body.posConfigId);
  const links = (await menuRows(cfg)).filter(r => r.status === 'needs' && r.suggest?.sure && (r.suggest.kind === 'drink' || r.suggest.ml > 0)).map(r => ({ id: r._id,
    type: r.suggest.kind, bottleId: r.suggest.refId, kegBeerId: r.suggest.refId, drinkId: r.suggest.refId, mlPerServe: r.suggest.ml, notes: 'Suggestion accepted' }));
  if (!links.length) return { ok: true, linked: 0, message: 'No sure suggestions to accept' };
  return linkMenuItems(cfg, links);
}

// Suggestions for menu items: a SIROO recipe of the same name, a draught beer, else the closest bottle
async function menuSuggester(cfg) {
  const [products, beers, drinks, inStock] = await Promise.all([
    UserProduct.find({ userId: cfg.userId, active: { $ne: false } }).select('name category bottleSizeMl outletIds').lean(),
    DraftBeer.find({ userId: cfg.userId, active: { $ne: false } }).select('name servings').lean(),
    DrinkRecipe.find({ userId: cfg.userId, outletId: cfg.siRooOutletId, active: { $ne: false } }).select('name kind').lean(),
    autoBarId(cfg).then(id => stockedAt(cfg.userId, cfg.siRooOutletId, id)),
  ]);
  const index = nameIndex(products), beerIndex = nameIndex(beers), drinkBy = new Map(drinks.map(d => [normName(d.name), d]));
  return ({ name, variation, category }) => {
    const full = variation ? `${name} ${variation}` : name;
    const d = drinkBy.get(normName(variation ? `${name} · ${variation}` : name)) || drinkBy.get(normName(name));
    if (d) return { kind: 'drink', refId: d._id, name: d.name, sure: true };
    if (/draught|draft|craft|\bkegs?\b|on tap/i.test(category || '')) {
      const b = beers.length ? beerIndex(splitSize(name).base)[0] : null;
      // the ML in the name, else the beer's own glass / pitcher / tower size
      const sv = b?.item.servings || {}, own = /tower/i.test(full) ? sv.towerMl : /pitcher|jug/i.test(full) ? sv.pitcherMl : /glass|mug|pint/i.test(full) ? sv.glassMl : 0;
      const s = serveFromName(full, null, cfg) || (own > 0 ? { ml: own, from: 'the beer\'s serve size' } : null);
      if (b && b.score >= SUGGEST_MIN) return compact({ kind: 'keg', refId: b.item._id, name: b.item.name, ml: s?.ml, mlFrom: s?.from, sure: b.score >= AUTO_MIN && Boolean(s),
        why: b.score < AUTO_MIN ? 'name is close, not exact' : s ? '' : 'give the ML per bill quantity' });
    }
    const pick = pickBottle(index, name, { outletId: cfg.siRooOutletId, inStock });
    if (!pick || pick.score < SUGGEST_MIN) return null;
    const s = serveFromName(full, pick.item, cfg), sure = sureMatch(pick);
    return compact({ kind: 'bottle', refId: pick.item._id, name: pick.item.name, sizeMl: pick.item.bottleSizeMl, ml: s?.ml, mlFrom: s?.from, sure: Boolean(sure && s),
      why: !sure ? (pick.why || (pick.score < AUTO_MIN ? 'name is close, not exact' : 'two bottles are equally close')) : s ? '' : 'give the ML per bill quantity' });
  };
}
// Uploaded items waiting for their Petpooja id take it from what SIROO already knows by name
async function bindMenuIds(cfg) {
  const waiting = await PosMenuItem.find({ posConfigId: cfg._id, kind: { $ne: 'addon' }, posItemId: /^n:/ });
  if (!waiting.length) return 0;
  const [recs, inbox] = await Promise.all([
    PosRecipe.find({ posConfigId: cfg._id }).select('posItemId posItemName itemName variation').lean(),
    PosUnmapped.find({ posConfigId: cfg._id, kind: 'item' }).select('posItemId posItemName').lean(),
  ]);
  const idOf = new Map();
  for (const u of inbox) { const [n, v] = String(u.posItemName || '').split(' · '); idOf.set(menuKey(n, v), u.posItemId); }
  for (const r of recs) idOf.set(menuKey(r.itemName || r.posItemName, r.variation), r.posItemId);
  let n = 0;
  for (const row of waiting) { const id = idOf.get(row.nameKey); if (id) { await rekeyMenuItem(cfg, row, id).catch(() => {}); n++; } }
  return n;
}

// ── Petpooja's menu export (Name, Short_Code, Category, Price, Variation …) ──
async function posUploadMenu(userId, req) {
  const cfg = await ownCfg(userId, req.body.posConfigId);
  const { rows } = readSpreadsheet(req.body.file, req.body.fileName);
  const h = sheetHeader(rows, ['name', 'category']);
  if (!h) throw posErr(400, 'This does not look like a POS menu export — it needs "Name" and "Category" columns');
  const c = { name: h.col('name'), code: h.col('short code'), cat: h.col('category'), price: h.col('price') };
  const varCols = h.cells.map((x, i) => x === 'variation' ? i : -1).filter(i => i >= 0);
  const parsed = [];
  for (const r of rows.slice(h.at + 1)) {
    const name = cellText(r, c.name), category = cellText(r, c.cat);
    if (!name) continue;
    const base = { name, category, shortCode: cellText(r, c.code), area: (category.match(/\[([^\]]+)\]\s*$/) || [])[1] || '' };
    const vars = varCols.map(i => ({ variation: cellText(r, i), price: Number(r[i + 1]) || 0 })).filter(v => v.variation);
    if (vars.length) for (const v of vars) parsed.push({ ...base, ...v });
    else parsed.push({ ...base, variation: '', price: Number(r[c.price]) || 0 });
  }
  if (!parsed.length) throw posErr(400, 'No items found in the file');
  const [suggest, existing] = await Promise.all([menuSuggester(cfg), PosMenuItem.find({ posConfigId: cfg._id, kind: { $ne: 'addon' } }).select('nameKey').lean()]);
  const byKey = new Map(); for (const e of existing) byKey.set(e.nameKey, [...(byKey.get(e.nameKey) || []), e]);
  const used = new Map(), ops = [], fresh = [], sum = { total: parsed.length, added: 0, known: 0, bar: 0, food: 0, online: 0, suggested: 0, sure: 0 };
  for (const p of parsed) {
    const nameKey = menuKey(p.name, p.variation), n = used.get(nameKey) || 0; used.set(nameKey, n + 1);
    const online = /online/i.test(p.category), s = online ? null : suggest(p);
    const food = online || (!s && posItemKind({ category: p.category, name: p.name }) === 'food');
    online ? sum.online++ : food ? sum.food++ : sum.bar++;
    if (s) { sum.suggested++; if (s.sure) sum.sure++; }
    const was = (byKey.get(nameKey) || [])[n];
    was ? sum.known++ : sum.added++;
    const set = compact({ name: p.name, variation: p.variation, category: p.category, area: p.area, shortCode: p.shortCode, price: p.price, uploaded: true, suggest: s || undefined });
    if (was) ops.push({ updateOne: { filter: { _id: was._id }, update: { $set: set } } });
    else fresh.push({ ...set, userId, posConfigId: cfg._id, kind: 'item', posItemId: `n:${nameKey}${n ? `#${n + 1}` : ''}`, nameKey, ignored: food });
  }
  if (!req.body.commit) return { preview: true, summary: sum };
  await Promise.all([ops.length && PosMenuItem.bulkWrite(ops, { ordered: false }), fresh.length && PosMenuItem.insertMany(fresh, { ordered: false })]);
  const bound = await bindMenuIds(cfg);
  return { ok: true, summary: sum, message: `${sum.added} item(s) added, ${sum.known} already known · ${sum.bar} bar item(s) to link (${sum.sure} with a sure suggestion)${bound ? ` · ${bound} matched to items already billed` : ''}` };
}

// ── Menu linking sheet ───────────────────────────────────────────────────────
const SHEET_TYPE = { bottle: 'Straight', keg: 'Draught', prebatch: 'Pre-batch', cocktail: 'Cocktail', mocktail: 'Mocktail', drink: 'Cocktail' };
const TYPE_OF = { straight: 'bottle', bottle: 'bottle', draught: 'keg', draft: 'keg', keg: 'keg', 'pre batch': 'prebatch', prebatch: 'prebatch',
                  cocktail: 'drink', mocktail: 'drink', recipe: 'drink', 'not tracked': 'none' };
const MENU_SHEET = ['Item', 'Variation', 'Category', 'Price', 'Type', 'Link to (SIROO bottle / recipe / draught beer / pre-batch)', 'Size (ML)', 'ML per bill qty', 'Note', 'Ref'];
async function posMenuSheet(req, res) {
  try {
    const userId = await fromAdmin(req), cfg = await ownCfg(userId, req.query.posConfigId);
    const out = [MENU_SHEET];
    for (const r of await menuRows(cfg)) {
      if (req.query.only === 'unlinked' && r.status !== 'needs') continue;
      if (r.itemKind === 'addon' && r.status !== 'linked' && !r.waiting) continue;
      const l = r.link, s = r.suggest;
      const cells = l?.via === 'petpooja' && !l.waiting ? ['POS recipe', l.text, '', '', 'From the POS — nothing to fill in']
        : l?.via === 'link' ? [SHEET_TYPE[l.type], l.name, l.sizeMl || '', l.ml, l.auto ? 'Linked automatically — check' : '']
        : l?.via === 'recipe' ? [SHEET_TYPE[l.kind], l.name, '', '', '']
        : r.status === 'ignored' ? ['Not tracked', '', '', '', '']
        : s ? [SHEET_TYPE[s.kind], s.name, s.sizeMl || '', s.ml || '', s.sure ? 'Suggested — check' : `Suggested — ${s.why || 'check'}`]
        : ['', '', '', '', l?.waiting ? l.text : 'Fill in Type, Link to and ML'];
      out.push([r.name, r.variation, r.category, r.price || '', ...cells, String(r._id)]);
    }
    sendXlsx(res, `SIROO_Menu_Links_${fileSafe(cfg.label || 'connection')}.xlsx`, out);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
}
async function posUploadMenuSheet(userId, req) {
  const cfg = await ownCfg(userId, req.body.posConfigId);
  const { rows } = readSpreadsheet(req.body.file, req.body.fileName);
  const h = sheetHeader(rows, ['item', 'type', 'ref']);
  if (!h) throw posErr(400, 'This is not the menu linking sheet — download it from here, fill it in and upload it again');
  const c = { item: h.col('item'), variation: h.col('variation'), type: h.col('type'), link: h.cells.findIndex(x => x.startsWith('link to')),
              size: h.col('size ml'), ml: h.col('ml per bill qty'), ref: h.col('ref') };
  const [items, products, beers, pbs, drinks] = await Promise.all([
    PosMenuItem.find({ posConfigId: cfg._id }).select('nameKey name variation').lean(),
    UserProduct.find({ userId, active: { $ne: false } }).select('name bottleSizeMl barcode altBarcodes aliases').lean(),
    DraftBeer.find({ userId, active: { $ne: false } }).select('name').lean(),
    PbRecipe.find({ userId, outletId: cfg.siRooOutletId }).select('name').lean(),
    DrinkRecipe.find({ userId, outletId: cfg.siRooOutletId, active: { $ne: false } }).select('name').lean(),
  ]);
  const byId = new Map(items.map(i => [String(i._id), i])), byKey = new Map(items.map(i => [i.nameKey, i]));
  const named = list => { const m = new Map(list.map(x => [normName(x.name), x])); return n => m.get(normName(n)); };
  const product = productMatcher(products), beer = named(beers), pb = named(pbs), drink = named(drinks);
  const out = [], links = [], seen = new Map();
  rows.slice(h.at + 1).forEach((r, i) => {
    const item = cellText(r, c.item), variation = cellText(r, c.variation), typeText = normName(cellText(r, c.type)), linkTo = cellText(r, c.link);
    if (!item && !cellText(r, c.ref)) return;
    const row = { row: h.at + 2 + i, item: variation ? `${item} · ${variation}` : item, type: cellText(r, c.type), link: linkTo, status: 'ok', message: '' };
    out.push(row);
    const bad = m => { row.status = 'error'; row.message = m; };
    if (typeText === 'petpooja recipe' || typeText === 'pos recipe' || (!typeText && !linkTo)) { row.status = 'skip'; row.message = typeText ? 'From the POS' : 'Left as it is'; return; }
    const it = byId.get(cellText(r, c.ref)) || byKey.get(menuKey(item, variation));
    if (!it) return bad('This item is not on the connection\'s menu');
    const type = TYPE_OF[typeText];
    if (!type) return bad('Type must be Straight, Cocktail, Mocktail, Draught, Pre-batch or Not tracked');
    if (seen.has(String(it._id))) { bad('This item is listed twice'); const first = seen.get(String(it._id)); first.row.status = 'error'; first.row.message = 'This item is listed twice'; first.link.skip = true; return; }
    const link = { id: it._id, type, notes: 'From the linking sheet' };
    seen.set(String(it._id), { row, link });
    const ml = cellNum(r[c.ml]);
    if (type === 'none') return void links.push(link);
    if (type === 'drink') {
      const d = drink(linkTo);
      if (!d) return bad(`No SIROO recipe called "${linkTo}" — add it in Cocktail / Mocktail or upload the recipe sheet first`);
      link.drinkId = d._id; return void links.push(link);
    }
    if (!(ml > 0)) return bad('Enter the ML one billed unit pours');
    link.mlPerServe = ml;
    if (type === 'bottle') {
      const m = product({ name: linkTo, size: cellSize(r[c.size]) || undefined });
      if (m.error) { row.unknownBottle = m.unknown; return bad(m.error); }
      link.bottleId = m.item._id; if (m.close) row.message = `Matched to ${m.item.name} (${m.item.bottleSizeMl} ML)`;
    } else if (type === 'keg') {
      const b = linkTo ? beer(linkTo) : null;
      if (linkTo && !b) return bad(`No draught beer called "${linkTo}"`);
      link.kegBeerId = b?._id;
    } else {
      const p = pb(linkTo);
      if (!p) return bad(`No pre-batch recipe called "${linkTo}" at this outlet`);
      link.pbRecipeId = p._id;
    }
    links.push(link);
  });
  const good = links.filter(l => !l.skip);
  const summary = { ok: good.length, errors: out.filter(r => r.status === 'error').length, skipped: out.filter(r => r.status === 'skip').length };
  if (!req.body.commit) return { preview: true, summary, rows: out.filter(r => r.status !== 'skip').slice(0, 3000) };
  if (summary.errors && !req.body.skipErrors) throw posErr(400, `${summary.errors} row(s) have errors — fix them and upload again`);
  const r = good.length ? await linkMenuItems(cfg, good) : { linked: 0, errors: [] };
  return { ok: true, summary, message: `${r.linked} item(s) linked${r.errors.length ? ` · ${r.errors.length} failed` : ''}${summary.errors ? ` · ${summary.errors} row(s) with errors skipped` : ''}` };
}

// ── Petpooja's Raw Material Report (Name, Purchase Unit, Conversion Qty, Consumption Unit) ──
async function posUploadRawMaterials(userId, req) {
  const { rows } = readSpreadsheet(req.body.file, req.body.fileName);
  const h = sheetHeader(rows, ['name', 'purchase unit']);
  if (!h) throw posErr(400, 'This does not look like the POS Raw Material Report — it needs "Name" and "Purchase Unit" columns');
  const c = { name: h.col('name'), pu: h.col('purchase unit'), conv: h.col('conversion qty'), cu: h.col('consumption unit') };
  const known = new Map((await PosRawMaterial.find({ userId }).select('name key').lean()).map(r => [normName(r.name), r]));
  const ops = [], sum = { total: 0, added: 0, known: 0 }, done = new Set();
  for (const r of rows.slice(h.at + 1)) {
    const name = cellText(r, c.name), k = normName(name);
    if (!k || done.has(k)) continue;
    done.add(k); sum.total++;
    const was = known.get(k); was ? sum.known++ : sum.added++;
    const pu = cellText(r, c.pu), cu = cellText(r, c.cu), conv = Number(r[c.conv]) || 0;
    ops.push({ updateOne: { filter: was ? { _id: was._id } : { userId, key: `name:${k}` }, upsert: !was, update: {
      $set: compact({ name, purchaseUnit: pu, consUnit: cu, convQty: conv || undefined, uploaded: true }), $addToSet: { units: { $each: [pu, cu].filter(Boolean) } },
      ...(was ? {} : { $setOnInsert: { lastSeenAt: new Date() } }) } } });
  }
  if (!sum.total) throw posErr(400, 'No raw materials found in the file');
  if (!req.body.commit) return { preview: true, summary: sum };
  await PosRawMaterial.bulkWrite(ops, { ordered: false });
  const am = await autoMapUser(userId).catch(() => null);          // sure name matches are linked; the rest get a suggestion
  return { ok: true, summary: sum, message: `${sum.added} raw material(s) added, ${sum.known} already known${am?.rawLinked ? ` · ${am.rawLinked} linked automatically` : ''}` };
}
// What a raw material is linked to, with the Petpooja-vs-SIROO size check
async function rawRows(userId) {
  const [rows, beers, pbs] = await Promise.all([PosRawMaterial.find({ userId }).sort({ name: 1 }).lean(),
    DraftBeer.find({ userId }).select('name').lean(), PbRecipe.find({ userId }).select('name').lean()]);
  const prods = new Map((await UserProduct.find({ _id: { $in: rows.flatMap(r => [r.bottleId, r.suggest?.bottleId]).filter(Boolean) } }).select('name category bottleSizeMl').lean()).map(p => [String(p._id), p]));
  const nameOf = new Map([...beers, ...pbs].map(x => [String(x._id), x.name]));
  return rows.map(r => {
    const p = r.bottleId && prods.get(String(r.bottleId));
    const type = r.ignored ? 'none' : p ? 'bottle' : r.kegBeerId ? 'keg' : r.pbRecipeId ? 'prebatch' : '';
    const byBottle = unitKind(r.purchaseUnit) === 'bottle';
    return { ...r, type, linkName: p?.name || nameOf.get(String(r.kegBeerId || r.pbRecipeId)) || '', sizeMl: p?.bottleSizeMl,
      itemKind: p ? kindOfBottle(p.category) : type === 'keg' || type === 'prebatch' ? 'alcohol' : posItemKind({ name: r.name }),
      sizeWarning: p && byBottle && r.convQty > 0 && Math.abs(r.convQty - p.bottleSizeMl) >= 1
        ? `The POS says ${r.convQty} ML in one ${r.purchaseUnit}, the SIROO bottle is ${p.bottleSizeMl} ML` : '' };
  });
}
const RAW_SHEET = ['POS raw material', 'Purchase unit', 'POS size (ML)', 'Type', 'SIROO item (bottle / draught beer / pre-batch)', 'SIROO size (ML)', 'Note', 'Ref'];
const RAW_TYPE = { bottle: 'Bottle', keg: 'Keg', prebatch: 'Pre-batch', none: 'Not tracked' };
async function posRawSheet(req, res, from = fromAdmin) {
  try {
    const userId = await from(req), out = [RAW_SHEET];
    for (const r of await rawRows(userId)) {
      if (req.query.only === 'unlinked' && r.type) continue;
      const s = !r.type && r.suggest?.bottleId ? r.suggest : null;
      out.push([r.name, r.purchaseUnit || (r.units || []).join(', '), r.convQty || '', RAW_TYPE[r.type] || (s ? 'Bottle' : ''), r.linkName || s?.name || '', r.sizeMl || s?.sizeMl || '',
        r.sizeWarning || (s ? 'Suggested — check' : r.autoLinked ? 'Linked automatically — check' : r.type ? '' : 'Fill in Type and SIROO item, or Not tracked'), String(r._id)]);
    }
    sendXlsx(res, 'SIROO_Raw_Material_Links.xlsx', out);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
}
// Save raw material links (one from the screen, or a whole sheet) and let everything waiting go through
async function linkRawMaterials(userId, links) {
  const ops = links.map(l => ({ updateOne: { filter: { _id: l.id, userId }, update: { $set: {
    bottleId: l.type === 'bottle' ? l.refId : null, kegBeerId: l.type === 'keg' ? l.refId : null, pbRecipeId: l.type === 'prebatch' ? l.refId : null,
    ignored: l.type === 'none', autoLinked: false }, $unset: { suggest: 1 } } } }));
  if (ops.length) await PosRawMaterial.bulkWrite(ops, { ordered: false });
  const keys = (await PosRawMaterial.find({ userId, _id: { $in: links.map(l => l.id) } }).select('key').lean()).map(r => r.key);
  // imported cocktail recipes pick the links up
  const drinks = await DrinkRecipe.find({ userId, source: 'petpooja', 'ingredients.rawKey': { $in: keys } }).select('posRecipeId').lean();
  for (const pr of await PosRecipe.find({ _id: { $in: [...new Set(drinks.map(d => String(d.posRecipeId)))] } })) await refreshDrinksFromPos(pr).catch(() => {});
  // purchases, transfers and bills waiting for these links go through now
  for (const cfg of await PosConfig.find({ userId, active: true, posName: { $ne: 'upload' } })) reapplySoon(cfg);
}
async function posUploadRawSheet(userId, req) {
  const { rows } = readSpreadsheet(req.body.file, req.body.fileName);
  const h = sheetHeader(rows, ['pos raw material', 'type', 'ref']) || sheetHeader(rows, ['petpooja raw material', 'type', 'ref']);
  if (!h) throw posErr(400, 'This is not the raw material linking sheet — download it from here, fill it in and upload it again');
  const c = { name: 0, type: h.col('type'), link: h.cells.findIndex(x => x.startsWith('siroo item')), size: h.col('siroo size ml'), ref: h.col('ref') };
  const [raws, products, beers, pbs] = await Promise.all([
    PosRawMaterial.find({ userId }).select('name').lean(),
    UserProduct.find({ userId, active: { $ne: false } }).select('name bottleSizeMl barcode altBarcodes aliases').lean(),
    DraftBeer.find({ userId, active: { $ne: false } }).select('name').lean(), PbRecipe.find({ userId }).select('name').lean(),
  ]);
  const byId = new Map(raws.map(r => [String(r._id), r])), byName = new Map(raws.map(r => [normName(r.name), r]));
  const named = list => { const m = new Map(list.map(x => [normName(x.name), x])); return n => m.get(normName(n)); };
  const product = productMatcher(products), find = { keg: named(beers), prebatch: named(pbs) };
  const out = [], links = [], seen = new Map();
  rows.slice(h.at + 1).forEach((r, i) => {
    const name = cellText(r, c.name), typeText = normName(cellText(r, c.type)), linkTo = cellText(r, c.link);
    if (!name && !cellText(r, c.ref)) return;
    const row = { row: h.at + 2 + i, item: name, type: cellText(r, c.type), link: linkTo, status: 'ok', message: '' };
    out.push(row);
    const bad = m => { row.status = 'error'; row.message = m; };
    if (!typeText && !linkTo) { row.status = 'skip'; row.message = 'Left as it is'; return; }
    const rm = byId.get(cellText(r, c.ref)) || byName.get(normName(name));
    if (!rm) return bad('This raw material is not in SIROO — upload the POS Raw Material Report first');
    const type = { bottle: 'bottle', keg: 'keg', 'pre batch': 'prebatch', prebatch: 'prebatch', 'not tracked': 'none' }[typeText || 'bottle'];
    if (!type) return bad('Type must be Bottle, Keg, Pre-batch or Not tracked');
    if (seen.has(String(rm._id))) { bad('This raw material is listed twice'); const f = seen.get(String(rm._id)); f.row.status = 'error'; f.row.message = 'This raw material is listed twice'; f.link.skip = true; return; }
    const link = { id: rm._id, type };
    seen.set(String(rm._id), { row, link });
    if (type === 'bottle') {
      const m = product({ name: linkTo, size: cellSize(r[c.size]) || undefined });
      if (m.error) { row.unknownBottle = m.unknown; return bad(m.error); }
      link.refId = m.item._id; if (m.close) row.message = `Matched to ${m.item.name} (${m.item.bottleSizeMl} ML)`;
    } else if (type !== 'none') {
      const x = find[type](linkTo);
      if (!x) return bad(`No ${type === 'keg' ? 'draught beer' : 'pre-batch recipe'} called "${linkTo}"`);
      link.refId = x._id;
    }
    links.push(link);
  });
  const good = links.filter(l => !l.skip);
  const summary = { ok: good.length, errors: out.filter(r => r.status === 'error').length, skipped: out.filter(r => r.status === 'skip').length };
  if (!req.body.commit) return { preview: true, summary, rows: out.filter(r => r.status !== 'skip').slice(0, 3000) };
  if (summary.errors && !req.body.skipErrors) throw posErr(400, `${summary.errors} row(s) have errors — fix them and upload again`);
  await linkRawMaterials(userId, good);
  return { ok: true, summary, message: `${good.length} raw material(s) linked${summary.errors ? ` · ${summary.errors} row(s) with errors skipped` : ''}` };
}

// ── Recipe sheet: one row per ingredient of a cocktail / mocktail ────────────
const RECIPE_SHEET = ['Drink', 'Type (Cocktail / Mocktail)', 'Sold as (POS item)', 'Ingredient type (Bottle / Pre-batch / Keg / Other)', 'Ingredient', 'ML', 'Batch (pre-batch it is poured from)', 'Batch ML per drink'];
async function posRecipeSheet(req, res, from = fromAdmin) {
  try {
    const userId = await from(req);
    const outlet = await Outlet.findOne({ _id: req.query.outletId, userId }).lean().catch(() => null);
    if (!outlet) throw posErr(400, 'Choose the outlet');
    const out = [RECIPE_SHEET];
    for (const d of await drinkOut(await DrinkRecipe.find({ userId, outletId: outlet._id }).sort({ name: 1 }))) {
      const first = [d.name, d.kind === 'mocktail' ? 'Mocktail' : 'Cocktail', (d.posItems || []).map(x => x.posItemName).filter(Boolean).join('; ')];
      const ings = d.ingredients.length ? d.ingredients : [{ type: 'other', name: '' }];
      ings.forEach((g, i) => out.push([...(i ? [d.name, '', ''] : first), { bottle: 'Bottle', prebatch: 'Pre-batch', keg: 'Keg', other: 'Other' }[g.type], g.name || '', g.ml || g.qty || '',
        i ? '' : d.batch?.name || '', i ? '' : d.batch?.ml || '']));
    }
    if (out.length === 1) out.push(['Long Island Iced Tea', 'Cocktail', 'LIIT', 'Bottle', 'Absolut Vodka', 15, 'LIIT Premix', ''], ['Long Island Iced Tea', '', '', 'Bottle', 'Bacardi Superior', 15, '', '']);
    sendXlsx(res, `SIROO_Recipes_${fileSafe(outlet.name)}.xlsx`, out);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
}
async function posUploadRecipeSheet(userId, req) {
  const outlet = await Outlet.findOne({ _id: req.body.outletId, userId }).lean().catch(() => null);
  if (!outlet) throw posErr(400, 'Choose the outlet');
  const { rows } = readSpreadsheet(req.body.file, req.body.fileName);
  const h = sheetHeader(rows, ['drink', 'ingredient', 'ml']);
  if (!h) throw posErr(400, 'This is not the recipe sheet — it needs "Drink", "Ingredient" and "ML" columns');
  const at = s => h.cells.findIndex(x => x.startsWith(s));
  const c = { drink: h.col('drink'), kind: at('type'), sold: at('sold as'), itype: at('ingredient type'), ing: h.col('ingredient'), ml: h.col('ml'), batch: at('batch'), bml: at('batch ml') };
  const cfgs = await PosConfig.find({ userId, siRooOutletId: outlet._id, storeOnly: { $ne: true } }).select('_id').lean();
  const [products, beers, pbs, drinks, menu] = await Promise.all([
    UserProduct.find({ userId, active: { $ne: false } }).select('name bottleSizeMl barcode altBarcodes aliases').lean(),
    DraftBeer.find({ userId, active: { $ne: false } }).select('name').lean(),
    PbRecipe.find({ userId, outletId: outlet._id }).select('name').lean(),
    DrinkRecipe.find({ userId, outletId: outlet._id }),
    PosMenuItem.find({ posConfigId: { $in: cfgs.map(x => x._id) }, kind: { $ne: 'addon' } }).select('posConfigId posItemId name variation nameKey').lean(),
  ]);
  const named = list => { const m = new Map(list.map(x => [normName(x.name), x])); return n => m.get(normName(n)); };
  const product = productMatcher(products), beer = named(beers), pb = named(pbs), existing = named(drinks);
  const soldAs = text => { const [n, v] = String(text).split(/\s+·\s+/); const p = !v && parenVar(text);
    return menu.filter(m => m.nameKey === menuKey(n, v) || (p && m.nameKey === menuKey(p.base, p.variation))); };
  const groups = new Map(), out = [];
  rows.slice(h.at + 1).forEach((r, i) => {
    const name = cellText(r, c.drink);
    if (!name) return;
    const g = groups.get(normName(name)) || { name, kind: '', sold: [], batch: '', bml: null, ings: [], row: h.at + 2 + i, errors: [] };
    groups.set(normName(name), g);
    if (cellText(r, c.kind)) g.kind = /mock/i.test(cellText(r, c.kind)) ? 'mocktail' : 'cocktail';
    if (cellText(r, c.sold)) g.sold.push(...cellText(r, c.sold).split(';').map(x => x.trim()).filter(Boolean));
    if (cellText(r, c.batch)) { g.batch = cellText(r, c.batch); g.bml = cellNum(r[c.bml]); }
    const ing = cellText(r, c.ing), ml = cellNum(r[c.ml]), type = { bottle: 'bottle', 'pre batch': 'prebatch', prebatch: 'prebatch', keg: 'keg', other: 'other' }[normName(cellText(r, c.itype)) || 'bottle'];
    if (!ing) return;
    if (!type) return void g.errors.push(`${ing}: ingredient type must be Bottle, Pre-batch, Keg or Other`);
    if (type === 'other') return void g.ings.push({ type, name: ing, qty: ml || undefined, unit: ml ? 'ml' : undefined });
    if (!(ml > 0)) return void g.errors.push(`${ing}: enter the ML in one drink`);
    if (type === 'bottle') { const m = product({ name: ing }); if (m.error) { g.errors.push(m.error); g.unknown ||= m.unknown; } else g.ings.push({ type, productId: m.item._id, ml }); }
    else { const x = (type === 'keg' ? beer : pb)(ing); x ? g.ings.push({ type, [type === 'keg' ? 'kegBeerId' : 'pbRecipeId']: x._id, ml }) : g.errors.push(`No ${type === 'keg' ? 'draught beer' : 'pre-batch recipe'} called "${ing}"`); }
  });
  const jobs = [];
  for (const g of groups.values()) {
    const was = existing(g.name), row = { row: g.row, item: g.name, type: g.kind || was?.kind || 'cocktail', link: `${g.ings.length} ingredient(s)`, status: 'ok', message: was ? 'Updates the recipe' : 'New recipe' };
    out.push(row);
    const items = g.sold.flatMap(s => { const hit = soldAs(s); if (!hit.length) g.errors.push(`"${s}" is not on the menu of this outlet's connections`); return hit; });
    const batch = g.batch ? pb(g.batch) : null;
    if (g.batch && !batch) g.errors.push(`No pre-batch recipe called "${g.batch}"`);
    if (g.errors.length) { row.status = 'error'; row.message = g.errors.join(' · '); row.unknownBottle = g.unknown; continue; }
    // Petpooja's own recipe stays in charge of the quantities; the batch and the menu items are still set
    const fromPp = was?.source === 'petpooja';
    if (fromPp) row.message = 'Recipe comes from the POS — only the batch and "Sold as" are updated';
    jobs.push({ was, body: { name: was?.name || g.name, kind: g.kind || undefined, ...(fromPp || !g.ings.length ? {} : { ingredients: g.ings }),
      ...(g.sold.length ? { posItems: [...(was?.posItems || []).map(x => x.toObject()), ...items.map(m => ({ posConfigId: m.posConfigId, posItemId: m.posItemId, posItemName: m.variation ? `${m.name} · ${m.variation}` : m.name }))] } : {}),
      ...(g.batch ? { batch: { pbRecipeId: batch._id, ml: g.bml > 0 ? g.bml : undefined } } : {}) } });
  }
  const summary = { ok: jobs.length, errors: out.filter(r => r.status === 'error').length, skipped: 0 };
  if (!req.body.commit) return { preview: true, summary, rows: out };
  if (summary.errors && !req.body.skipErrors) throw posErr(400, `${summary.errors} drink(s) have errors — fix them and upload again`);
  for (const j of jobs) {
    const clean = await cleanDrinkBody(userId, outlet._id, j.body, j.was || null);
    clean.posItems = [...new Map(clean.posItems.map(x => [`${x.posConfigId}:${x.posItemId}`, x])).values()];
    const d = j.was || new DrinkRecipe({ userId, outletId: outlet._id, source: 'manual' });
    Object.assign(d, clean); await d.save();
    for (const it of d.posItems) await DrinkRecipe.updateMany({ _id: { $ne: d._id }, outletId: outlet._id },
      { $pull: { posItems: { posConfigId: it.posConfigId, posItemId: it.posItemId } } });
    if (d.posItems.length) await MenuMapping.deleteMany({ kind: 'item', $or: d.posItems.map(x => ({ posConfigId: x.posConfigId, posItemId: x.posItemId })) });
  }
  for (const cfg of await PosConfig.find({ _id: { $in: cfgs.map(x => x._id) }, active: true })) reapplySoon(cfg);
  return { ok: true, summary, message: `${jobs.length} recipe(s) saved${summary.errors ? ` · ${summary.errors} drink(s) with errors skipped` : ''}` };
}

// The pre-batch a cocktail is poured from while a bar has some (no pbRecipeId = none)
async function posSetBatch(userId, req) {
  const d = await DrinkRecipe.findOne({ _id: req.body.drinkId, userId }).catch(() => null);
  if (!d) throw posErr(404, 'Recipe not found');
  if (req.auth?.role === 'subuser' && !canUseOutlet(req, d.outletId)) throw posErr(403, 'You do not have access to this outlet');
  const pb = req.body.pbRecipeId ? await PbRecipe.findOne({ _id: req.body.pbRecipeId, userId, outletId: d.outletId }).select('_id').lean().catch(() => null) : null;
  if (req.body.pbRecipeId && !pb) throw posErr(400, 'Choose a pre-batch recipe of this outlet');
  d.batch = pb ? { pbRecipeId: pb._id, ml: Number(req.body.ml) > 0 ? Number(req.body.ml) : undefined } : undefined;
  await d.save();
  return { ok: true };
}

// ── Readiness and go-live ────────────────────────────────────────────────────
async function readiness(cfg) {
  const checks = [], add = (key, label, list, fix) => checks.push({ key, label, ok: !list.length, count: list.length, sample: list.slice(0, 8), fix });
  add('ids', 'POS outlet ID and menu sharing code', [!cfg.menuSharingCode && 'Menu sharing code', !cfg.storeOnly && !cfg.restID && !(cfg.restIds || []).length && 'Restaurant ID (comes with the first bill)'].filter(Boolean), 'Connection settings');
  if (cfg.storeOnly) return { ready: checks.every(c => c.ok), checks };
  add('bill', 'A bill has arrived from the POS', cfg.ordersReceived || cfg.lastEventAt ? [] : ['No bill received yet — punch a test bill'], 'Give the POS the token and the webhook address');
  const rows = await menuRows(cfg);
  const bar = rows.filter(r => r.itemKind === 'item');
  add('menu', 'Every menu item is linked or marked Not tracked', bar.filter(r => r.status === 'needs').map(r => r.variation ? `${r.name} · ${r.variation}` : r.name), 'Menu');
  add('raw', 'Every raw material in a recipe is linked', [...new Set(bar.filter(r => r.link?.via === 'petpooja').flatMap(r => (r.recipe || []).filter(i => !i.to && !i.ignored).map(i => i.name)))], 'Raw Materials');
  const drinks = await DrinkRecipe.find({ userId: cfg.userId, outletId: cfg.siRooOutletId, 'posItems.posConfigId': cfg._id, 'ingredients.needsLink': true }).select('name').lean();
  add('recipes', 'Every recipe ingredient has a SIROO bottle', drinks.map(d => d.name), 'Cocktail / Mocktail');
  if (!cfg.locationId) add('areas', 'Every POS area goes to a bar',
    cfg.defaultLocationId ? [] : (cfg.areasSeen || []).filter(a => !(cfg.areaMap || []).some(m => normName(m.area) === normName(a))), 'Connection settings → Areas');
  return { ready: checks.every(c => c.ok), checks };
}
async function posReadiness(userId, req) { return readiness(await ownCfg(userId, req.params.id)); }
// Go live: bills from the chosen date are poured, earlier ones are kept and never counted
async function posGoLive(userId, req) {
  const cfg = await ownCfg(userId, req.params.id);
  const v = req.body.date;            // a plain date = from 6 AM of that day; a date and time as it is (Petpooja's bill times are to the second)
  const date = !v ? new Date(Math.floor(Date.now() / 1000) * 1000) : /^\d{4}-\d{2}-\d{2}$/.test(v) ? dayFrom(v) : new Date(v);
  if (isNaN(date) || date > new Date(Date.now() + 86400000)) throw posErr(400, 'Choose a go-live date that is not in the future');
  if (date < new Date(Date.now() - 92 * 86400000)) throw posErr(400, 'The go-live date can be at most 92 days back');
  const r = await readiness(cfg);
  if (!r.ready && !req.body.force) return { ok: false, needsForce: true, ...r, message: 'Some checks are not done yet' };
  await PosConfig.updateOne({ _id: cfg._id }, { $set: { setup: false, liveFrom: date } });
  await Promise.all([
    PosSale.updateMany({ posConfigId: cfg._id, mapped: false, soldAt: { $lt: date } }, { $set: { preLive: true, note: 'Before the go-live date — not counted' } }),
    PosSale.updateMany({ posConfigId: cfg._id, mapped: false, soldAt: { $gte: date } }, { $set: { preLive: false, note: '' } }),
  ]);
  cfg.setup = false; cfg.liveFrom = date;
  reapplyPending(cfg, { since: date }).catch(e => console.error('[POS] go-live', e.message));
  return { ok: true, message: `Live — bills from ${date.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', dateStyle: 'medium', timeStyle: 'short' })} are counted` };
}

// ── Held bills, transfers that wait, and a batch that ran out ────────────────
async function posHeld(userId) { return posListHeld(userId); }
async function posReplay(userId) { return replayBills(userId); }
// Stock Room transfer: accept it in SIROO (the bar never accepted it in Petpooja),
// or say that a bar's purchase really is a transfer it received from the Stock Room
async function posInvDocAction(userId, req) {
  if (rechecking.size && (await PosInvDoc.findById(req.params.id).select('posConfigId').lean().then(d => d && PosConfig.findById(d.posConfigId).select('siRooOutletId').lean()).then(c => c && rechecking.has(String(c.siRooOutletId)))))
    throw posErr(409, 'A re-check is running for this outlet — try again in a minute');
  const doc = await PosInvDoc.findOne({ _id: req.params.id, userId });
  if (!doc) throw posErr(404, 'Document not found');
  const cfg = await ownCfg(userId, doc.posConfigId);
  const { action } = req.body;
  if (action === 'accept') {
    if (doc.state !== 'sent') throw posErr(400, 'This transfer is not waiting to be accepted');
    doc.set({ state: 'pending', accepted: { at: new Date(), by: 'siroo' } });
  } else if (action === 'received' || action === 'purchase') {
    if (doc.kind !== 'purchase') throw posErr(400, 'Only a purchase can be changed');
    if (['applied', 'partial'].includes(doc.state)) await reverseInvDoc(cfg, doc, '(changed in SIROO)');
    const me = await connPlace(cfg);
    if (!me.loc) throw posErr(400, 'This outlet has no Stock Room');
    const base = { byHand: true, toOutletId: me.outlet._id, toLocationId: String(me.loc._id), pairId: undefined, state: 'pending', message: '' };
    if (action === 'received') {
      if (me.loc.type === 'stockroom') throw posErr(400, 'Choose this connection\'s bar first (its default bar)');
      const store = await PosConfig.findOne({ userId, siRooOutletId: cfg.siRooOutletId, storeOnly: true, active: true }).select('_id').lean();
      const room = me.outlet.bars.find(b => b.type === 'stockroom');
      if (!room) throw posErr(400, 'This outlet has no Stock Room');
      doc.set({ ...base, received: true, peerConfigId: store?._id, fromOutletId: me.outlet._id, fromLocationId: String(room._id) });
    } else doc.set({ ...base, received: false, peerConfigId: undefined, fromOutletId: undefined, fromLocationId: undefined });
  } else throw posErr(400, 'Unknown action');
  await doc.save();
  return applyInvDoc(cfg, doc);
}

app.get   ('/api/admin/pos/context',          ...A, posRoute((u) => posContext(u),   fromAdmin));
app.get   ('/api/admin/pos/configs',          ...A, posRoute(posListConfigs,         fromAdmin));
app.post  ('/api/admin/pos/configs',          ...A, posRoute(posCreateConfig,        fromAdmin));
app.put   ('/api/admin/pos/configs/:id',      ...A, posRoute(posUpdateConfig,        fromAdmin));
app.delete('/api/admin/pos/configs/:id',      ...A, posRoute(posDeleteConfig,        fromAdmin));
app.post  ('/api/admin/pos/auto-map',         ...A, posRoute(posAutoMapNow,          fromAdmin));
app.get   ('/api/admin/pos/sales',            ...A, posRoute(posListSales,           fromAdmin));
app.get   ('/api/admin/pos/logs',             ...A, posRoute(posListLogs,            fromAdmin));
app.get   ('/api/admin/pos/nc',               ...A, posRoute(posListNc,              fromAdmin));
app.post  ('/api/admin/pos/reconcile',        ...A, posRoute(posReconcile,           fromAdmin));
app.get   ('/api/admin/pos/reconciliation',   ...A, posRoute(posReconciliation,      fromAdmin));
app.post  ('/api/admin/pos/configs/:id/token', ...A, posRoute(posNewToken,           fromAdmin));
app.post  ('/api/admin/pos/configs/:id/sync',  ...A, posRoute(posSyncNow,            fromAdmin));
app.get   ('/api/admin/pos/raw-materials',    ...A, posRoute(posListRawMaterials,    fromAdmin));
app.get   ('/api/admin/pos/siroo-moves',      ...A, posRoute(posListSirooMoves,      fromAdmin));
app.put   ('/api/admin/pos/raw-materials/:id',...A, posRoute(posSaveRawMaterial,     fromAdmin));
app.get   ('/api/admin/pos/recipes',          ...A, posRoute(posListRecipes,         fromAdmin));
app.get   ('/api/admin/pos/recipe-book',      ...A, posRoute(posRecipeBook,          fromAdmin));
app.post  ('/api/admin/pos/recheck',          ...A, posRoute(posRecheck,             fromAdmin));
app.get   ('/api/admin/pos/rechecks',         ...A, posRoute(posListRechecks,        fromAdmin));
app.get   ('/api/admin/pos/rechecks/:id',     ...A, posRoute(posGetRecheck,          fromAdmin));
app.post  ('/api/admin/pos/rechecks/:id/:action', ...A, posRoute(posRecheckAction,  fromAdmin));
app.get   ('/api/admin/pos/inv-docs',         ...A, posRoute(posListInvDocs,         fromAdmin));

// Update 24 (admin)
app.get   ('/api/admin/pos/menu',                      ...A, posRoute(posListMenu,           fromAdmin));
app.post  ('/api/admin/pos/menu/link',                 ...A, posRoute(posLinkMenu,           fromAdmin));
app.post  ('/api/admin/pos/menu/accept',               ...A, posRoute(posAcceptMenu,         fromAdmin));
app.post  ('/api/admin/pos/menu/batch',                ...A, posRoute(posSetBatch,           fromAdmin));
app.post  ('/api/admin/pos/menu/pos-import',           ...A, posRoute(posUploadMenu,         fromAdmin));   // Petpooja's menu export
app.get   ('/api/admin/pos/menu-sheet.xlsx',           ...A, posMenuSheet);
app.post  ('/api/admin/pos/menu-sheet/pos-import',     ...A, posRoute(posUploadMenuSheet,    fromAdmin));
app.post  ('/api/admin/pos/raw/pos-import',            ...A, posRoute(posUploadRawMaterials, fromAdmin));   // Petpooja's Raw Material Report
app.get   ('/api/admin/pos/raw-sheet.xlsx',            ...A, (req, res) => posRawSheet(req, res, fromAdmin));
app.post  ('/api/admin/pos/raw-sheet/pos-import',      ...A, posRoute(posUploadRawSheet,     fromAdmin));
app.get   ('/api/admin/pos/recipe-sheet.xlsx',         ...A, (req, res) => posRecipeSheet(req, res, fromAdmin));
app.post  ('/api/admin/pos/recipe-sheet/pos-import',   ...A, posRoute(posUploadRecipeSheet,  fromAdmin));
app.get   ('/api/admin/pos/configs/:id/readiness',     ...A, posRoute(posReadiness,          fromAdmin));
app.post  ('/api/admin/pos/configs/:id/go-live',       ...A, posRoute(posGoLive,             fromAdmin));
app.get   ('/api/admin/pos/held',                      ...A, posRoute(posHeld,               fromAdmin));
app.post  ('/api/admin/pos/held/link',                 ...A, posRoute(posLinkRest,           fromAdmin));
app.post  ('/api/admin/pos/replay',                    ...A, posRoute(posReplay,             fromAdmin));
app.post  ('/api/admin/pos/inv-docs/:id/action',       ...A, posRoute(posInvDocAction,       fromAdmin));

// ── User app: the POS section can change item links, nothing else ────────────
const U = [authMiddleware, subscriptionCheck, requireSection('pos'), guardOutlet];
const US = [authMiddleware, subscriptionCheck, requireSection('possales')];   // POS sales & NC lists
app.get   ('/api/pos/context',          ...U, posRoute((u) => posContext(u),   fromToken));
app.get   ('/api/pos/menu',             ...U, posRoute(posListMenu,            fromToken));
app.post  ('/api/pos/menu/link',        ...U, posRoute(posLinkMenu,            fromToken));
app.post  ('/api/pos/menu/batch',       ...U, posRoute(posSetBatch,            fromToken));
app.post  ('/api/pos/menu/raw/:id',     ...U, posRoute(posSaveRawMaterial,     fromToken));   // the bottle a Petpooja raw material is
app.get   ('/api/pos/sales',            ...US, posRoute(posListSales,          fromToken));
// Update 24.11 — Item Mapping: raw materials (Petpooja's report + the linking sheet) and recipes, by the user
app.post  ('/api/pos/raw/pos-import',          ...U, posRoute(posUploadRawMaterials, fromToken));
app.get   ('/api/pos/raw-sheet.xlsx',          ...U, (req, res) => posRawSheet(req, res, fromToken));
app.post  ('/api/pos/raw-sheet/pos-import',    ...U, posRoute(posUploadRawSheet,     fromToken));
app.get   ('/api/pos/recipe-sheet.xlsx',       ...U, (req, res) => posRecipeSheet(req, res, fromToken));
app.post  ('/api/pos/recipe-sheet/pos-import', ...U, posRoute(posUploadRecipeSheet,  fromToken));
app.get   ('/api/pos/nc',               ...US, posRoute(posListNc,             fromToken));

// ══════════════════════════════════════════════════════════════════════════════
// PAR STOCK ALERTS
// A par level belongs to one product at one bar, so the same bottle can carry
// a different threshold in Bar A and Bar B.
// ══════════════════════════════════════════════════════════════════════════════

app.get('/api/par-stock', authMiddleware, subscriptionCheck, requireSection('parstock','inventory'), guardOutlet, async (req, res) => {
  const { outletId, locationId } = req.query;
  const filter = { userId: req.auth.userId };
  if (outletId)   filter.outletId   = outletId;
  if (locationId) filter.locationId = locationId;
  const rows = await ParStock.find(filter);
  const products = await UserProduct.find({ userId: req.auth.userId }).select('name bottleSizeMl category');
  const byId = new Map(products.map(p => [String(p._id), p]));
  res.json(rows.map(r => {
    const p = byId.get(String(r.productId));
    return { ...r.toObject(), productName: p?.name || '', bottleSizeMl: p?.bottleSizeMl, category: p?.category };
  }));
});

app.post('/api/par-stock', authMiddleware, subscriptionCheck, requireSection('parstock','inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, productId, minBottles } = req.body;
    if (!outletId || !locationId || !productId) return res.status(400).json({ error: 'Outlet, location and product are required' });
    const min = Number(minBottles);
    if (!Number.isFinite(min) || min < 0) return res.status(400).json({ error: 'Enter a valid minimum bottle count' });

    // Setting a new level clears any earlier dismissal
    const row = await ParStock.findOneAndUpdate(
      { userId: req.auth.userId, outletId, locationId, productId },
      { userId: req.auth.userId, outletId, locationId, productId, minBottles: min, active: true, dismissedAt: null },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    res.json(row);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/par-stock/:id', authMiddleware, subscriptionCheck, requireSection('parstock','inventory'), async (req, res) => {
  await ParStock.deleteOne({ _id: req.params.id, userId: req.auth.userId });
  res.json({ ok: true });
});

// Dismiss one alert. It re-arms on its own once stock climbs back to par,
// so ignoring it today does not silence it forever.
app.post('/api/par-stock/:id/dismiss', authMiddleware, subscriptionCheck, async (req, res) => {
  const row = await ParStock.findOneAndUpdate(
    { _id: req.params.id, userId: req.auth.userId }, { dismissedAt: new Date() }, { new: true });
  if (!row) return res.status(404).json({ error: 'Par level not found' });
  res.json({ ok: true });
});

// Dashboard feed: every par level currently breached.
app.get('/api/alerts', authMiddleware, subscriptionCheck, async (req, res) => {
  try {
    const allowed = allowedOutlets(req);
    const filter = { userId: req.auth.userId, active: true };
    if (allowed) filter.outletId = { $in: allowed };

    const pars = await ParStock.find(filter);
    if (!pars.length) return res.json({ alerts: [], count: 0 });

    const [outlets, products, stock] = await Promise.all([
      Outlet.find({ userId: req.auth.userId }),
      UserProduct.find({ userId: req.auth.userId }).select('name bottleSizeMl category'),
      Stock.find({ userId: req.auth.userId }),
    ]);
    const outletById  = new Map(outlets.map(o => [String(o._id), o]));
    const productById = new Map(products.map(p => [String(p._id), p]));
    const stockKey    = s => `${s.outletId}|${s.locationId}|${s.productId}`;
    const stockBy     = new Map(stock.map(s => [stockKey(s), s]));

    const alerts = [];
    for (const par of pars) {
      const line    = stockBy.get(`${par.outletId}|${par.locationId}|${par.productId}`);
      const current = line ? line.fullBottles : 0;

      // Re-arm: back at or above par, so clear the dismissal and stay quiet
      if (current >= par.minBottles) {
        if (par.dismissedAt) { par.dismissedAt = null; await par.save(); }
        continue;
      }
      if (par.dismissedAt) continue;

      const outlet  = outletById.get(String(par.outletId));
      const bar     = outlet?.bars?.find(b => String(b._id) === String(par.locationId));
      const product = productById.get(String(par.productId));
      alerts.push({
        _id: par._id,
        outletId: par.outletId, outletName: outlet?.name || '',
        locationId: par.locationId, locationName: bar?.name || '',
        locationType: bar?.type || '',
        productId: par.productId, productName: product?.name || 'Unknown',
        bottleSizeMl: product?.bottleSizeMl,
        minBottles: par.minBottles,
        currentBottles: current,
        shortBy: par.minBottles - current,
        severity: current === 0 ? 'out' : 'low',
      });
    }

    alerts.sort((a, b) =>
      (a.severity === 'out' ? 0 : 1) - (b.severity === 'out' ? 0 : 1) ||
      b.shortBy - a.shortBy);

    res.json({ alerts, count: alerts.length, outOfStock: alerts.filter(a => a.severity === 'out').length });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════════
// SALES REPORT
// Collapses every count of a bottle in the range into one line: opening from the
// first count, closing from the last, receipts in between as "Indent".
// ══════════════════════════════════════════════════════════════════════════════

app.get('/api/reports/sales', authMiddleware, subscriptionCheck, requireSection('salesreport','reports'), guardOutlet, async (req, res) => {
  try {
    const { from, to } = req.query;
    if (!from || !to) return res.status(400).json({ error: 'Choose a date range' });
    // one value each, or { $in: [...] } when several are picked
    const pick = await reportPick(req), outletId = qIn(pick.outlets), locationId = qIn(pick.locations), productId = qIn(pick.products);

    const start = dayFrom(from), end = dayTo(to);
    if (!start || !end) return res.status(400).json({ error: 'Choose a date range' });

    const logFilter = { userId: req.auth.userId, type: { $in: ['closing','INVENTORY_CLOSING'] }, at: { $gte: start, $lte: end } };
    const allowed = allowedOutlets(req);
    if (allowed)    logFilter.outletId   = { $in: allowed };
    if (outletId)   logFilter.outletId   = outletId;
    if (locationId) logFilter.locationId = locationId;
    if (productId)  logFilter.productId  = productId;

    // Oldest first so the first row is the opening and the last is the closing
    function stFilterFor() {
      const stFilter = { userId: req.auth.userId, reason: 'count', periodTo: { $gte: start, $lte: end } };
      if (allowed)    stFilter.outletId   = { $in: allowed };
      if (outletId)   stFilter.outletId   = outletId;
      if (locationId) stFilter.locationId = locationId;
      if (productId)  stFilter.productId  = productId;
      return stFilter;
    }
    // the first reads don't depend on each other — run them together
    const histFilter = { userId: req.auth.userId, action: 'ADD_STOCK', at: { $gte: start, $lte: end } };
    if (allowed)    histFilter.outletId   = { $in: allowed };
    if (outletId)   histFilter.outletId   = outletId;
    if (locationId) histFilter.locationId = locationId;
    const oFilter = { userId: req.auth.userId, active: { $ne: false } };
    if (allowed)  oFilter._id = { $in: allowed };
    if (outletId) oFilter._id = outletId;
    const pFilter = { userId: req.auth.userId };
    if (productId) pFilter._id = productId;
    const stockFilter = { userId: req.auth.userId };
    if (allowed)    stockFilter.outletId   = { $in: allowed };
    if (outletId)   stockFilter.outletId   = outletId;
    if (locationId) stockFilter.locationId = locationId;
    if (productId)  stockFilter.productId  = productId;
    const [logs, receipts, placeOutlets, allProds, stockLines] = await Promise.all([
      InventoryLog.find(logFilter).sort({ at: 1 }).lean(),
      History.find(histFilter).select('productId productName outletId locationId qty quantity at').lean(),
      Outlet.find(oFilter).lean(),
      UserProduct.find(pFilter).select('name category bottleSizeMl outletIds active').lean(),
      Stock.find(stockFilter).lean(),
    ]);


    // key on product + where it was counted, so one bottle in two bars stays separate
    const groups = new Map();
    for (const l of logs) {
      const key = `${l.productId}|${l.outletId}|${l.locationId}`;
      let g = groups.get(key);
      if (!g) {
        g = {
          productId: l.productId, productName: l.productName,
          category: l.category, bottleSizeMl: l.bottleSizeMl, cost: null,
          outletId: l.outletId, outletName: l.outletName,
          locationId: l.locationId, locationName: l.locationName,
          openingFullBottles: l.openingFullBottles ?? 0,
          openingOpenMl:      l.openingOpenMl ?? 0,
          openingAt:          l.at,
          closingFullBottles: 0, closingOpenMl: 0, closingAt: null,
          consumedMl: 0, totalSell: 0, entries: 0, indentBottles: 0,
        };
        groups.set(key, g);
      }
      g.consumedMl += Number(l.consumedMl || 0);
      g.totalSell  += Number(l.totalSell || 0);
      g.entries    += 1;
      g.closingFullBottles = l.closingFullBottles ?? 0;
      g.closingOpenMl      = l.closingOpenMl ?? 0;
      g.closingAt          = l.at;
    }

    // Every bottle is listed — counted or not. That means every bottle switched
    // on for the outlet, at every bar / stock room in the filter, plus anything
    // that holds stock there. A bottle NOT counted in the period is carried
    // forward: its level for those dates is rebuilt from its last count before
    // the period, plus purchases, assigns, transfers and corrections.
    const keyOf = (p, o, l) => `${p}|${o}|${l}`;
    const outletById = new Map(placeOutlets.map(o => [String(o._id), o]));
    const places = placeOutlets.flatMap(o => (o.bars || [])
      .filter(b => b.active !== false && pick.has(pick.locations, b._id))
      .map(b => ({ o, b })));
    const prodById = new Map(allProds.map(p => [String(p._id), p]));
    const onAt = (p, oid) => !(p.outletIds || []).length || p.outletIds.some(id => String(id) === String(oid));

    const need = new Map();   // key → { p, o, b }
    for (const { o, b } of places) for (const p of allProds) {
      if (p.active === false || !onAt(p, o._id)) continue;
      const k = keyOf(p._id, o._id, b._id);
      if (!groups.has(k)) need.set(k, { p, o, b });
    }
    for (const l of stockLines) {
      const k = keyOf(l.productId, l.outletId, l.locationId);
      if (groups.has(k) || need.has(k)) continue;
      const p = prodById.get(String(l.productId)), o = outletById.get(String(l.outletId));
      const b = o?.bars?.find(x => String(x._id) === String(l.locationId));
      if (p && o && b && (l.fullBottles > 0 || l.openMl > 0)) need.set(k, { p, o, b });
    }

    // Movements (in and out of each place) up to the end of the period
    const moveProds = [...new Set([...[...groups.values()].map(g => String(g.productId)), ...[...need.values()].map(x => String(x.p._id))])];
    const moves = moveProds.length ? await History.find({ userId: req.auth.userId, action: { $in: ['ADD_STOCK', 'ASSIGN', 'TRANSFER'] },
      productId: { $in: moveProds }, $or: [{ at: { $lte: end } }, { addedAt: { $lte: end } }] })
      .select('action productId outletId locationId fromLocationId toLocationId qty quantity at addedAt correction').sort({ at: 1 }).lean() : [];
    // at = when the stock changed (levels); day = the day it counts on (a back-dated
    // purchase counts on its invoice date); a correction nets the move it takes back
    const moveEvents = [];   // { key, at, day, delta, fix }
    for (const h of moves) {
      const q = Number(h.qty || h.quantity || 0);
      if (!q) continue;
      const ev = { at: h.addedAt || h.at, day: h.at, fix: !!h.correction };
      if (h.action === 'ADD_STOCK') moveEvents.push({ ...ev, key: keyOf(h.productId, h.outletId, h.locationId), delta: q });
      else {
        if (h.toLocationId)   moveEvents.push({ ...ev, key: keyOf(h.productId, h.outletId, h.toLocationId),   delta: q });
        if (h.fromLocationId) moveEvents.push({ ...ev, key: keyOf(h.productId, h.outletId, h.fromLocationId), delta: -q });
      }
    }
    // Received into (indent) / sent out of (transferred) each place during the period.
    // A correction is never a transfer: it takes its amount back off the column it undoes.
    const inRange = e => e.day >= start && e.day <= end;
    const indentByKey = new Map(), outByKey = new Map();
    for (const e of moveEvents) if (inRange(e)) {
      const m = (e.delta > 0) !== e.fix ? indentByKey : outByKey;
      m.set(e.key, round2((m.get(e.key) || 0) + (e.fix ? -Math.abs(e.delta) : Math.abs(e.delta))));
    }

    if (need.size) {
      // Last level before the period for each carried-forward bottle
      const needProds = [...new Set([...need.values()].map(x => String(x.p._id)))];
      const needOutlets = [...new Set([...need.values()].map(x => String(x.o._id)))];
      const baseMatch = { userId: new mongoose.Types.ObjectId(String(req.auth.userId)),
        productId: { $in: needProds.map(id => new mongoose.Types.ObjectId(id)) },
        outletId: { $in: needOutlets.map(id => new mongoose.Types.ObjectId(id)) }, at: { $lt: start } };
      const base = new Map();
      try {
        const rows = await InventoryLog.aggregate([{ $match: baseMatch }, { $sort: { at: -1 } },
          { $group: { _id: { p: '$productId', o: '$outletId', l: '$locationId' },
                      full: { $first: '$closingFullBottles' }, open: { $first: '$closingOpenMl' }, at: { $first: '$at' } } }]);
        for (const r of rows) base.set(keyOf(r._id.p, r._id.o, r._id.l), { full: Number(r.full || 0), open: Number(r.open || 0), at: r.at });
      } catch {
        for (const l of await InventoryLog.find(baseMatch).sort({ at: -1 }).select('productId outletId locationId closingFullBottles closingOpenMl at').lean()) {
          const k = keyOf(l.productId, l.outletId, l.locationId);
          if (!base.has(k)) base.set(k, { full: Number(l.closingFullBottles || 0), open: Number(l.closingOpenMl || 0), at: l.at });
        }
      }
      // Corrections / opening stock inside the period set the level
      const setEvents = new Map();
      for (const l of await InventoryLog.find({ ...baseMatch, at: { $gte: start, $lte: end } }).select('productId outletId locationId closingFullBottles closingOpenMl adjustmentMl at').sort({ at: 1 }).lean()) {
        const k = keyOf(l.productId, l.outletId, l.locationId);
        if (!need.has(k)) continue;
        if (!setEvents.has(k)) setEvents.set(k, []);
        setEvents.get(k).push({ at: l.at, full: Number(l.closingFullBottles || 0), open: Number(l.closingOpenMl || 0), adj: l.adjustmentMl });
      }
      const movesByKey = new Map();
      for (const e of moveEvents) { if (!need.has(e.key) || e.at > end) continue; if (!movesByKey.has(e.key)) movesByKey.set(e.key, []); movesByKey.get(e.key).push(e); }

      for (const [k, { p, o, b }] of need) {
        const bs = base.get(k);
        let full = bs ? bs.full : 0, open = bs ? bs.open : 0;
        const after = e => !bs || e.at > bs.at;
        const evs = [...(movesByKey.get(k) || []).filter(after).map(e => ({ ...e, kind: 'move' })),
                     ...(setEvents.get(k) || []).map(e => ({ ...e, kind: 'set' }))].sort((x, y) => x.at - y.at);
        let i = 0, adjustmentMl = 0;
        const size = Math.max(1, Number(p.bottleSizeMl || 1));
        for (; i < evs.length && evs[i].at < start; i++) full += evs[i].delta;
        const openingFull = Math.max(0, full), openingOpen = Math.round(open);
        for (; i < evs.length; i++) {
          const e = evs[i];
          if (e.kind === 'move') full += e.delta;
          else { adjustmentMl += Math.round((e.open + e.full * size) - (open + full * size)); full = e.full; open = e.open; }
        }
        groups.set(k, {
          productId: p._id, productName: p.name,
          category: p.category, bottleSizeMl: p.bottleSizeMl, cost: null,
          outletId: o._id, outletName: o.name,
          locationId: String(b._id), locationName: b.name,
          openingFullBottles: openingFull, openingOpenMl: openingOpen, openingAt: null,
          closingFullBottles: Math.max(0, full), closingOpenMl: Math.round(open), closingAt: null,
          consumedMl: 0, totalSell: 0, entries: 0, indentBottles: 0, notCounted: true, carriedForward: true,
          adjustmentMl,
        });
      }
    }

    // Stock corrections / opening stock between the first and last count of a
    // bottle. Not consumption, but they move the level, so the cross-check
    // (opening + indent + adjustments − closing) has to include them.
    const [adjLogs, prods, settlements] = await Promise.all([
      InventoryLog.find({ ...logFilter, type: { $in: NOT_CONSUMPTION } }).lean(),
      UserProduct.find({ _id: { $in: [...new Set([...groups.values()].map(g => String(g.productId)))] } }).select('cost category barPrices outletPrices').lean(),
      PosSettlement.find(stFilterFor()).lean(),
    ]);
    for (const a of adjLogs) {
      const g = groups.get(`${a.productId}|${a.outletId}|${a.locationId}`);
      if (!g || !g.openingAt || !g.closingAt || a.at <= g.openingAt || a.at > g.closingAt) continue;
      const size = Math.max(1, Number(a.bottleSizeMl || g.bottleSizeMl || 1));
      const ml = a.adjustmentMl != null ? Number(a.adjustmentMl)
        : (Number(a.closingOpenMl || 0) + Number(a.closingFullBottles || 0) * size) - (Number(a.openingOpenMl || 0) + Number(a.openingFullBottles || 0) * size);
      g.adjustmentMl = (g.adjustmentMl || 0) + Math.round(ml);
    }

    // Indent — bottles received into that place during the period (purchases,
    // assigns and transfers in); Out — bottles sent away (assigns / transfers out).
    for (const [k, g] of groups) {
      g.indentBottles = indentByKey.get(k) || 0;
      g.outBottles    = outByKey.get(k) || 0;
      // for the cross-check of a counted bottle only movements between its first
      // and last count matter (earlier ones are already in the first opening)
      g.netMoveInWindow = g.openingAt
        ? moveEvents.filter(e => e.key === k && e.at > g.openingAt && e.at <= g.closingAt).reduce((a, e) => a + e.delta, 0)
        : g.indentBottles - g.outBottles;
    }
    // older purchase rows saved without the bottle's id: matched by name
    for (const h of receipts) {
      if (h.productId) continue;
      const qty = Number(h.qty || h.quantity || 0);
      for (const g of groups.values())
        if (String(g.outletId) === String(h.outletId) && String(g.locationId) === String(h.locationId) && h.productName && g.productName === h.productName) { g.indentBottles += qty; break; }
    }

    // Cost is not stored on the log, so resolve it from the product
    const costById = new Map(prods.map(p => [String(p._id), p]));
    for (const g of groups.values()) {
      const p = costById.get(String(g.productId));
      if (p) { g.cost = priceAt(p, g.locationId, g.outletId); if (!g.category) g.category = p.category; }
    }

    // POS side = the settlements banked by the counts in this range. Each one
    // covers the bills from the previous count up to that count, so a night that
    // runs past midnight is compared as one piece and every bill is used once.
    // Keyed the same way as the counts (product + outlet + bar).

    const posByKey = new Map();
    for (const st of settlements) {
      const key = `${st.productId}|${st.outletId}|${st.locationId}`;
      const g = posByKey.get(key) || { ml: 0, qty: 0, value: 0, lines: 0, ncMl: 0, ncQty: 0, varianceMl: 0, varianceValue: 0, counts: 0 };
      g.ml            += st.posConsumedMl || 0;
      g.qty           += st.posQty || 0;
      g.value         += st.posSalesValue || 0;
      g.lines         += st.posLines || 0;
      g.ncMl          += st.ncMl || 0;
      g.ncQty         += st.ncQty || 0;
      g.varianceMl    += st.varianceMl || 0;
      g.varianceValue += st.varianceValue || 0;
      g.counts        += 1;
      posByKey.set(key, g);
    }

    const size = g => Math.max(1, Number(g.bottleSizeMl || 750));
    const rows = [...groups.values()].map(g => {
      const openingTotalMl = g.openingFullBottles * size(g) + g.openingOpenMl;
      const closingTotalMl = g.closingFullBottles * size(g) + g.closingOpenMl;
      const pos   = posByKey.get(`${g.productId}|${g.outletId}|${g.locationId}`)
                 || { ml: 0, qty: 0, value: 0, lines: 0, ncMl: 0, ncQty: 0, varianceMl: 0, varianceValue: 0, counts: 0 };
      const posMl = Math.round(pos.ml);
      // positive = more left the bottle than the POS billed (sold + NC)
      const varianceMl = Math.round(pos.varianceMl);
      const perMl      = Number(g.cost || 0) / size(g);
      const billedMl   = posMl + pos.ncMl;

      return {
        ...g,
        openingTotalMl, closingTotalMl,
        indentMl: g.indentBottles * size(g),
        consumedBottles: Math.round((g.consumedMl / size(g)) * 100) / 100,
        posConsumedMl: posMl,
        posQty: pos.qty,
        posSalesValue: Math.round(pos.value),
        posLines: pos.lines,
        ncMl: Math.round(pos.ncMl),
        ncQty: pos.ncQty,
        ncCostValue: Math.round(pos.ncMl * perMl),
        settlements: pos.counts,   // counts in range that were compared with the POS
        varianceMl,
        variancePct: billedMl > 0 ? Math.round((varianceMl / billedMl) * 1000) / 10 : null,
        varianceValue: Math.round(pos.varianceValue),
        // opening + received - closing, as a cross-check against the summed counts
        adjustmentMl: g.adjustmentMl || 0,
        derivedConsumedMl: Math.max(0, openingTotalMl + (g.netMoveInWindow || 0) * size(g) + (g.adjustmentMl || 0) - closingTotalMl),
      };
    }).sort((a, b) => (a.outletName || '').localeCompare(b.outletName || '')
                   || (a.locationName || '').localeCompare(b.locationName || '')
                   || (a.productName || '').localeCompare(b.productName || ''));

    res.json({
      from, to, rows,
      summary: {
        products: rows.length,
        entries:       rows.reduce((a, r) => a + r.entries, 0),
        totalConsumedMl: rows.reduce((a, r) => a + r.consumedMl, 0),
        totalIndent:   rows.reduce((a, r) => a + r.indentBottles, 0),
        carriedForward: rows.filter(r => r.carriedForward).length,
        totalSell:     rows.reduce((a, r) => a + r.totalSell, 0),
        totalPosMl:    rows.reduce((a, r) => a + r.posConsumedMl, 0),
        totalPosSales: rows.reduce((a, r) => a + r.posSalesValue, 0),
        totalNcMl:     rows.reduce((a, r) => a + r.ncMl, 0),
        totalNcQty:    rows.reduce((a, r) => a + r.ncQty, 0),
        totalNcCostValue: rows.reduce((a, r) => a + r.ncCostValue, 0),
        totalVarianceMl:    rows.reduce((a, r) => a + r.varianceMl, 0),
        totalVarianceValue: rows.reduce((a, r) => a + r.varianceValue, 0),
        posLinked:     rows.filter(r => r.posLines > 0).length,
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════════
// POS SALES REPORT — what the till says, on its own terms
// Revenue here is the billed amount, not cost x consumption.
// ══════════════════════════════════════════════════════════════════════════════

app.get('/api/reports/pos-sales', authMiddleware, subscriptionCheck, requireSection('possales'), guardOutlet, async (req, res) => {
  try {
    const { from, to, groupBy = 'product' } = req.query;
    if (!from || !to) return res.status(400).json({ error: 'Choose a date range' });
    const pick = await reportPick(req), outletId = qIn(pick.outlets), locationId = qIn(pick.locations);
    const want = pick.products.length ? new Set(pick.products) : null;      // bottles / categories picked

    const start = dayFrom(from), end = dayTo(to);
    if (!start || !end) return res.status(400).json({ error: 'Choose a date range' });

    const filter = { userId: req.auth.userId, soldAt: { $gte: start, $lte: end } };
    const allowed = allowedOutlets(req);
    if (allowed)    filter.siRooOutletId = { $in: allowed };
    if (outletId)   filter.siRooOutletId = outletId;
    if (locationId) filter.locationId    = locationId;

    const [all, outlets, cancelled] = await Promise.all([
      PosSale.find({ ...filter, reversed: { $ne: true } })
        .select('kind posItemId posItemName posCategory bottleId siRooOutletId locationId locationName quantity mlPerServe servedMl lineTotal mapped targetType recipeParts soldAt posOrderId paymentType orderFrom')
        .sort({ soldAt: -1 }).lean(),
      Outlet.find({ userId: req.auth.userId }).select('name').lean(),
      PosSale.countDocuments({ ...filter, reversed: true }),
    ]);
    const outletName = id => outlets.find(o => String(o._id) === String(id))?.name || '';
    // with bottles picked: only the lines poured from them (and only their part of a recipe)
    const live = want ? all.filter(s => want.has(String(s.bottleId)) || (s.recipeParts || []).some(p => want.has(String(p.bottleId)))) : all;

    const groups = new Map();
    const add = (s, bottleId, locationId, ml, value) => {
      if (want && groupBy !== 'item' && !want.has(String(bottleId))) return;
      const key = groupBy === 'item'
        ? `${s.kind}|${s.posItemId}|${s.locationId}`
        : `${bottleId || 'unmapped'}|${locationId}`;
      const g = groups.get(key) || {
        posItemId: s.posItemId, posItemName: s.posItemName, kind: s.kind,
        category: s.posCategory || '',
        bottleId, productName: null,
        outletId: s.siRooOutletId, outletName: outletName(s.siRooOutletId),
        locationId, locationName: s.locationName || '',
        qty: 0, ml: 0, value: 0, lines: 0, mapped: s.mapped,
      };
      g.qty   += s.quantity || 0;
      g.ml    += ml;
      g.value += value;
      g.lines += 1;
      groups.set(key, g);
    };
    for (const s of live) {
      const ml = saleMl(s);
      // a drink poured from a Petpooja recipe uses several bottles: each one
      // gets its ML and its share of the price (by ML)
      if (groupBy !== 'item' && s.mapped && s.targetType === 'recipe' && (s.recipeParts || []).length) {
        const parts = s.recipeParts.filter(p => p.bottleId && p.ml > 0);
        const tot = parts.reduce((a, p) => a + p.ml, 0) || 1;
        for (const p of parts) add(s, p.bottleId, String(p.locationId || s.locationId), p.ml, (s.lineTotal || 0) * p.ml / tot);
        if (!parts.length) add(s, null, s.locationId, 0, s.lineTotal || 0);
      } else add(s, s.bottleId, s.locationId, ml, s.lineTotal || 0);
    }

    // Name the SIROO bottle behind each mapped line
    const ids = [...new Set([...groups.values()].map(g => g.bottleId).filter(Boolean).map(String))];
    const prods = await UserProduct.find({ _id: { $in: ids } }).select('name category bottleSizeMl cost barPrices outletPrices').lean();
    const prodById = new Map(prods.map(p => [String(p._id), p]));
    for (const g of groups.values()) {
      const p = prodById.get(String(g.bottleId));
      if (p) {
        g.productName  = p.name;
        g.productCategory = p.category;
        g.bottleSizeMl = p.bottleSizeMl;
        if (!g.category) g.category = p.category;
        g.costOfSales  = Math.round(g.ml * (priceAt(p, g.locationId, g.outletId) / Math.max(1, p.bottleSizeMl || 750)));
      }
      g.ml = Math.round(g.ml);
      g.value = Math.round(g.value);
    }

    const rows = [...groups.values()].sort((a, b) => b.value - a.value);

    // A quick read on how the bills were settled
    const byPayment = {};
    for (const s of live) byPayment[s.paymentType || 'Unknown'] = (byPayment[s.paymentType || 'Unknown'] || 0) + (s.lineTotal || 0);
    const bySource = {};
    for (const s of live) bySource[s.orderFrom || 'POS'] = (bySource[s.orderFrom || 'POS'] || 0) + (s.lineTotal || 0);

    res.json({
      from, to, groupBy, rows,
      byPayment, bySource,
      summary: {
        orders:    new Set(live.map(s => s.posOrderId)).size,
        lines:     live.length,
        cancelled,
        unmapped:  live.filter(s => !s.mapped).length,
        totalQty:  live.reduce((a, s) => a + (s.quantity || 0), 0),
        totalMl:   Math.round(rows.reduce((a, r) => a + r.ml, 0)),
        totalValue:Math.round(rows.reduce((a, r) => a + r.value, 0)),
        costOfSales: rows.reduce((a, r) => a + (r.costOfSales || 0), 0),
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════════
// EXCISE REGISTER
// The standard opening / receipts / total / consumed / closing shape that state
// excise returns are built from. Column names vary by state, so this is a
// general register rather than any one state's prescribed form.
// ══════════════════════════════════════════════════════════════════════════════

app.get('/api/reports/excise', authMiddleware, subscriptionCheck, requireSection('excise','reports'), guardOutlet, async (req, res) => {
  try {
    const { outletId, from, to, groupBy = 'brand' } = req.query;
    if (!from || !to) return res.status(400).json({ error: 'Choose a date range' });

    const start = dayFrom(from), end = dayTo(to);
    if (!start || !end) return res.status(400).json({ error: 'Choose a date range' });

    const allowed = allowedOutlets(req);
    const base = { userId: req.auth.userId };
    if (allowed)  base.outletId = { $in: allowed };
    if (outletId) base.outletId = outletId;

    const [logs, receipts, outlets] = await Promise.all([
      InventoryLog.find({ ...base, type: { $in: ['closing','INVENTORY_CLOSING'] }, at: { $gte: start, $lte: end } }).sort({ at: 1 }),
      History.find({ ...base, action: 'ADD_STOCK', at: { $gte: start, $lte: end } }),
      Outlet.find({ userId: req.auth.userId }),
    ]);

    // Roll everything up to the whole premises — excise returns are per licence,
    // not per bar, so bar-level splits are summed away here.
    const byProduct = new Map();
    for (const l of logs) {
      const key = String(l.productId);
      let g = byProduct.get(key);
      if (!g) {
        g = {
          productId: l.productId, brand: l.productName, category: l.category || 'Uncategorised',
          bottleSizeMl: l.bottleSizeMl || 750,
          openingBottles: 0, openingMl: 0, closingBottles: 0, closingMl: 0,
          receiptBottles: 0, consumedMl: 0,
          _seenSpots: new Set(), _lastBySpot: new Map(),
        };
        byProduct.set(key, g);
      }
      const spot = `${l.outletId}|${l.locationId}`;
      if (!g._seenSpots.has(spot)) {
        g._seenSpots.add(spot);
        g.openingBottles += l.openingFullBottles ?? 0;
        g.openingMl      += l.openingOpenMl ?? 0;
      }
      g._lastBySpot.set(spot, l);
      g.consumedMl += Number(l.consumedMl || 0);
    }
    for (const g of byProduct.values()) {
      for (const l of g._lastBySpot.values()) {
        g.closingBottles += l.closingFullBottles ?? 0;
        g.closingMl      += l.closingOpenMl ?? 0;
      }
      delete g._seenSpots; delete g._lastBySpot;
    }
    for (const h of receipts) {
      const qty = Number(h.qty || h.quantity || 0);
      if (!qty) continue;
      const g = h.productId ? byProduct.get(String(h.productId))
                            : [...byProduct.values()].find(x => x.brand === h.productName);
      if (g) g.receiptBottles += qty;
    }

    const rows = [...byProduct.values()].map(g => {
      const size = Math.max(1, g.bottleSizeMl);
      const openingTotalMl = g.openingBottles * size + g.openingMl;
      const receiptMl      = g.receiptBottles * size;
      const closingTotalMl = g.closingBottles * size + g.closingMl;
      return {
        brand: g.brand, category: g.category, bottleSizeMl: size,
        openingBottles: g.openingBottles, openingMl: Math.round(g.openingMl),
        openingTotalMl: Math.round(openingTotalMl),
        receiptBottles: g.receiptBottles, receiptMl,
        totalAvailableMl: Math.round(openingTotalMl + receiptMl),
        totalAvailableBottles: Math.round(((openingTotalMl + receiptMl) / size) * 100) / 100,
        consumedMl: Math.round(g.consumedMl),
        consumedBottles: Math.round((g.consumedMl / size) * 100) / 100,
        closingBottles: g.closingBottles, closingMl: Math.round(g.closingMl),
        closingTotalMl: Math.round(closingTotalMl),
        // Opening + receipts - consumed should equal closing; anything else is a discrepancy
        balanceCheckMl: Math.round(openingTotalMl + receiptMl - g.consumedMl - closingTotalMl),
      };
    });

    if (groupBy === 'category') {
      const byCat = new Map();
      for (const r of rows) {
        const k = r.category;
        const g = byCat.get(k) || { category: k, brands: 0, openingTotalMl: 0, receiptMl: 0, consumedMl: 0, closingTotalMl: 0 };
        g.brands += 1; g.openingTotalMl += r.openingTotalMl; g.receiptMl += r.receiptMl;
        g.consumedMl += r.consumedMl; g.closingTotalMl += r.closingTotalMl;
        byCat.set(k, g);
      }
      return res.json({ from, to, groupBy, rows: [...byCat.values()].sort((a, b) => a.category.localeCompare(b.category)) });
    }

    rows.sort((a, b) => (a.category || '').localeCompare(b.category || '') || (a.brand || '').localeCompare(b.brand || ''));

    const premises = outletId ? outlets.find(o => String(o._id) === String(outletId)) : null;
    res.json({
      from, to, groupBy,
      premises: premises ? { name: premises.name, address: premises.address || '', licenceNo: premises.licenceNo || '' }
                         : { name: 'All outlets', address: '', licenceNo: '' },
      rows,
      summary: {
        brands: rows.length,
        openingTotalMl: rows.reduce((a, r) => a + r.openingTotalMl, 0),
        receiptMl:      rows.reduce((a, r) => a + r.receiptMl, 0),
        consumedMl:     rows.reduce((a, r) => a + r.consumedMl, 0),
        closingTotalMl: rows.reduce((a, r) => a + r.closingTotalMl, 0),
        discrepancies:  rows.filter(r => Math.abs(r.balanceCheckMl) > 50).length,
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════════
// MAHARASHTRA EXCISE — SCM PORTAL EXPORTS
//
// The portal is upload-driven. Two files matter:
//   Opening stock : Local Item Code | Brand Name | Size | Qty(Case) | Qty(Loose Bottle)
//   Daily sales   : Sale Date | Local Item Code | Brand Name | Size | Qty(Case) | Qty(Loose Bottle)
// The portal then generates Form F.L.R. 1A/2A/3A (Rule 15) from what we upload.
//
// Quantities are Case + Loose Bottle, never millilitres, so each product needs a
// Local Item Code and a bottles-per-case figure before it can be reported.
// ══════════════════════════════════════════════════════════════════════════════

// Portal expects DD/MM/YYYY
function scmDate(d) {
  const [y, m, day] = tradingDay(d).split('-');
  return `${day}/${m}/${y}`;
}

// Whole cases plus the remainder as loose bottles.
function toCases(bottles, perCase) {
  const n = Math.max(0, Math.round(Number(bottles) || 0));
  const p = Number(perCase) || 0;
  if (p <= 1) return { cases: 0, loose: n };
  return { cases: Math.floor(n / p), loose: n % p };
}

function sendXlsx(res, filename, rows) {
  const buf = buildXlsx(rows);
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('Content-Length', buf.length);
  res.end(buf);
}

// ── Catalogue lookup, so staff can find the portal's code for a brand ────────
app.get('/api/scm/items', authMiddleware, subscriptionCheck, async (req, res) => {
  const { q, itemType, limit = 40 } = req.query;
  const filter = {};
  if (itemType) filter.itemType = itemType;
  if (q && String(q).trim()) {
    const rx = new RegExp(String(q).trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
    filter.$or = [{ itemName: rx }, { localItemCode: rx }];
  }
  res.json(await ScmItem.find(filter).sort({ itemName: 1, bottleSizeMl: 1 }).limit(Math.min(200, Number(limit) || 40)));
});

app.get('/api/scm/item-types', authMiddleware, subscriptionCheck, async (_, res) => {
  res.json(await ScmItem.distinct('itemType'));
});

// Which products still cannot be reported
app.get('/api/scm/mapping-status', authMiddleware, subscriptionCheck, requireSection('excise','reports','products'), async (req, res) => {
  const products = await UserProduct.find({ userId: req.auth.userId, active: { $ne: false } })
    .select('name category bottleSizeMl scmItemCode scmBrandName scmSize bottlesPerCase');
  const mapped   = products.filter(p => p.scmItemCode);
  const unmapped = products.filter(p => !p.scmItemCode);
  const noCase   = mapped.filter(p => !p.bottlesPerCase || p.bottlesPerCase < 1);
  res.json({
    products, mapped: mapped.length, unmapped: unmapped.length,
    missingCaseSize: noCase.length,
    ready: unmapped.length === 0 && noCase.length === 0,
    unmappedList: unmapped.map(p => ({ _id: p._id, name: p.name, bottleSizeMl: p.bottleSizeMl })),
    missingCaseList: noCase.map(p => ({ _id: p._id, name: p.name, scmItemCode: p.scmItemCode })),
  });
});

// Link a product to a portal item
app.post('/api/scm/map', authMiddleware, subscriptionCheck, requireSection('excise','reports','products'), async (req, res) => {
  try {
    const { productId, localItemCode, bottlesPerCase } = req.body;
    const product = await UserProduct.findOne({ _id: productId, userId: req.auth.userId });
    if (!product) return res.status(404).json({ error: 'Product not found' });

    if (localItemCode === null || localItemCode === '') {
      product.scmItemCode = undefined; product.scmBrandName = undefined; product.scmSize = undefined;
      await product.save();
      return res.json(product);
    }

    const item = await ScmItem.findOne({ localItemCode: String(localItemCode).trim() });
    if (!item) return res.status(400).json({ error: 'That Local Item Code is not in the excise catalogue' });

    product.scmItemCode  = item.localItemCode;
    product.scmBrandName = item.itemName;
    product.scmSize      = item.uom;
    const per = Number(bottlesPerCase) || item.bottlesPerCase || 0;
    if (per > 0) product.bottlesPerCase = per;
    await product.save();
    res.json(product);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Shared figure builder for both exports ───────────────────────────────────
// Sales are taken from closing counts, converted from millilitres to whole
// bottles, because the portal only accepts case/bottle counts.
async function scmSalesRows(userId, { outletId, from, to, allowed }) {
  const start = dayFrom(from), end = dayTo(to);
  if (!start || !end) throw Object.assign(new Error('Choose a date range'), { status: 400 });

  const filter = { userId, type: { $in: ['closing','INVENTORY_CLOSING'] }, at: { $gte: start, $lte: end } };
  if (allowed)  filter.outletId = { $in: allowed };
  if (outletId) filter.outletId = outletId;

  const logs = await InventoryLog.find(filter);
  const products = await UserProduct.find({ userId }).select('name scmItemCode scmBrandName scmSize bottlesPerCase bottleSizeMl');
  const byId = new Map(products.map(p => [String(p._id), p]));

  // Sum consumption per product per calendar day
  const perDay = new Map();
  for (const l of logs) {
    const p = byId.get(String(l.productId));
    if (!p || !p.scmItemCode) continue;
    const day = scmDate(l.at);
    const key = `${day}|${p.scmItemCode}`;
    const g = perDay.get(key) || { day, product: p, ml: 0 };
    g.ml += Number(l.consumedMl || 0);
    perDay.set(key, g);
  }

  const rows = [], skipped = [];
  for (const g of [...perDay.values()].sort((a, b) => a.day.localeCompare(b.day) || a.product.name.localeCompare(b.product.name))) {
    const size = Math.max(1, Number(g.product.bottleSizeMl || 750));
    const bottles = Math.round(g.ml / size);
    if (bottles <= 0) continue;
    const per = Number(g.product.bottlesPerCase) || 0;
    if (per < 1) { skipped.push(g.product.name); continue; }
    const { cases, loose } = toCases(bottles, per);
    rows.push([g.day, g.product.scmItemCode, g.product.scmBrandName, g.product.scmSize, cases, loose]);
  }
  return { rows, skipped: [...new Set(skipped)] };
}

// ── Daily sales upload file ──────────────────────────────────────────────────
app.get('/api/reports/excise/scm-sales.xlsx', authMiddleware, subscriptionCheck, requireSection('excise','reports'), guardOutlet, async (req, res) => {
  try {
    const { outletId, from, to } = req.query;
    if (!from || !to) return res.status(400).json({ error: 'Choose a date range' });
    const { rows } = await scmSalesRows(req.auth.userId, { outletId, from, to, allowed: allowedOutlets(req) });
    sendXlsx(res, `SCM_Sales_${from}_to_${to}.xlsx`,
      [['Sale Date','Local Item Code','Brand Name','Size','Quantity(Case)','Quantity(Loose Bottle)'], ...rows]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Opening stock upload file ────────────────────────────────────────────────
// Snapshot of what is physically on hand right now, across every location.
app.get('/api/reports/excise/scm-opening.xlsx', authMiddleware, subscriptionCheck, requireSection('excise','reports'), guardOutlet, async (req, res) => {
  try {
    const { outletId } = req.query;
    const filter = { userId: req.auth.userId };
    const allowed = allowedOutlets(req);
    if (allowed)  filter.outletId = { $in: allowed };
    if (outletId) filter.outletId = outletId;

    const lines = await Stock.find(filter);
    const products = await UserProduct.find({ userId: req.auth.userId })
      .select('name scmItemCode scmBrandName scmSize bottlesPerCase bottleSizeMl');
    const byId = new Map(products.map(p => [String(p._id), p]));

    // The portal reports per licence, so bar and stock room are summed together
    const totals = new Map();
    for (const l of lines) {
      const p = byId.get(String(l.productId));
      if (!p || !p.scmItemCode) continue;
      const g = totals.get(p.scmItemCode) || { product: p, bottles: 0 };
      const size = Math.max(1, Number(p.bottleSizeMl || 750));
      g.bottles += l.fullBottles + (l.openMl > 0 ? l.openMl / size : 0);
      totals.set(p.scmItemCode, g);
    }

    const rows = [];
    for (const g of [...totals.values()].sort((a, b) => a.product.scmBrandName.localeCompare(b.product.scmBrandName))) {
      const per = Number(g.product.bottlesPerCase) || 0;
      if (per < 1) continue;
      const { cases, loose } = toCases(Math.round(g.bottles), per);
      if (cases === 0 && loose === 0) continue;
      rows.push([g.product.scmItemCode, g.product.scmBrandName, g.product.scmSize, cases, loose]);
    }

    sendXlsx(res, `SCM_Opening_${tradingDay()}.xlsx`,
      [['Local Item Code','Brand Name','Size','Quantity(Case)','Quantity(Loose Bottle)'], ...rows]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── On-screen preview, so the numbers can be checked before uploading ────────
app.get('/api/reports/excise/scm-preview', authMiddleware, subscriptionCheck, requireSection('excise','reports'), guardOutlet, async (req, res) => {
  try {
    const { outletId, from, to } = req.query;
    if (!from || !to) return res.status(400).json({ error: 'Choose a date range' });
    const { rows, skipped } = await scmSalesRows(req.auth.userId, { outletId, from, to, allowed: allowedOutlets(req) });

    const status = await UserProduct.find({ userId: req.auth.userId, active: { $ne: false } })
      .select('name scmItemCode bottlesPerCase');
    const unmapped = status.filter(p => !p.scmItemCode).map(p => p.name);
    const noCase   = status.filter(p => p.scmItemCode && !(p.bottlesPerCase > 0)).map(p => p.name);

    res.json({
      from, to,
      header: ['Sale Date','Local Item Code','Brand Name','Size','Quantity(Case)','Quantity(Loose Bottle)'],
      rows: rows.map(r => ({ saleDate:r[0], localItemCode:r[1], brandName:r[2], size:r[3], cases:r[4], loose:r[5] })),
      blockers: { unmapped, missingCaseSize: noCase, skippedInExport: skipped },
      ready: unmapped.length === 0 && noCase.length === 0,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Catalogue seeding, from lib/scm-items.json ───────────────────────────────
async function seedScmItems() {
  try {
    const n = await ScmItem.estimatedDocumentCount();
    if (n > 0) { console.log(`SCM catalogue: ${n} items already loaded`); return; }
    const { readFileSync } = await import('fs');
    const { fileURLToPath } = await import('url');
    const { dirname, join } = await import('path');
    const here = dirname(fileURLToPath(import.meta.url));
    const items = JSON.parse(readFileSync(join(here, 'lib', 'scm-items.json'), 'utf8'));
    await ScmItem.insertMany(items, { ordered: false }).catch(() => {});
    console.log(`SCM catalogue seeded: ${await ScmItem.estimatedDocumentCount()} items`);
  } catch (e) {
    console.warn('SCM catalogue not seeded:', e.message);
  }
}

// ── Admin: sub-user management on behalf of a customer ───────────────────────
// Creation moved here — the brand owner can view their staff but not change them.
app.get('/api/admin/sections', adminMiddleware, (_, res) => res.json(SECTIONS));

app.get('/api/admin/sub-users', adminMiddleware, async (req, res) => {
  try {
    const { userId } = req.query;
    if (!userId) return res.status(400).json({ error: 'Select a customer first' });
    res.json(await SubUser.find({ userId }).select('-passwordHash').sort({ createdAt: -1 }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/sub-users', adminMiddleware, async (req, res) => {
  try {
    const { userId, username, password, name, phone, email, designation,
            outletAccess = [], barAccess = [], sections = [], financialAccess, varianceAccess, editAccess } = req.body;

    if (!userId) return res.status(400).json({ error: 'Select a customer first' });
    const owner = await User.findById(userId);
    if (!owner)  return res.status(404).json({ error: 'Customer not found' });

    if (!username || !String(username).trim()) return res.status(400).json({ error: 'Login ID is required' });
    if (!password || String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
    if (!name || !String(name).trim())         return res.status(400).json({ error: 'Name is required' });

    const uname = String(username).trim();
    if (await SubUser.findOne({ username: exactCi(uname) }))
      return res.status(409).json({ error: `Login ID "${uname}" is already taken` });
    if (await User.findOne({ email: uname.toLowerCase() }))
      return res.status(409).json({ error: 'That login ID collides with an owner account' });

    const owned = await Outlet.find({ userId }).select('_id');
    const ownedIds = owned.map(o => String(o._id));

    const sub = await SubUser.create({
      userId, username: uname,
      passwordHash: await bcrypt.hash(String(password), 12),
      name: String(name).trim(), phone, email, designation,
      outletAccess: (outletAccess || []).map(String).filter(id => ownedIds.includes(id)),
      barAccess,
      sections: (sections || []).filter(s => SECTION_KEYS.includes(s)),
      financialAccess: Boolean(financialAccess),
      varianceAccess: Boolean(varianceAccess),
      editAccess: Boolean(editAccess),
      status: 'Active', lastActive: 'New',
    });
    const out = sub.toObject(); delete out.passwordHash;
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/admin/sub-users/:id', adminMiddleware, async (req, res) => {
  try {
    const sub = await SubUser.findById(req.params.id);
    if (!sub) return res.status(404).json({ error: 'Sub-user not found' });

    const { username, password, name, phone, email, designation,
            outletAccess, barAccess, sections, financialAccess, varianceAccess, editAccess, status } = req.body;

    if (username && String(username).trim() !== sub.username) {
      const uname = String(username).trim();
      if (await SubUser.findOne({ username: exactCi(uname), _id: { $ne: sub._id } }))
        return res.status(409).json({ error: `Login ID "${uname}" is already taken` });
      sub.username = uname;
    }
    if (password) {
      if (String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
      sub.passwordHash = await bcrypt.hash(String(password), 12);
      sub.tokensValidAfter = new Date();          // signs this staff member out everywhere
    }
    if (name !== undefined)            sub.name = name;
    if (phone !== undefined)           sub.phone = phone;
    if (email !== undefined)           sub.email = email;
    if (designation !== undefined)     sub.designation = designation;
    if (barAccess !== undefined)       sub.barAccess = barAccess;
    if (status !== undefined)          sub.status = status;
    if (financialAccess !== undefined) sub.financialAccess = Boolean(financialAccess);
    if (varianceAccess !== undefined)  sub.varianceAccess  = Boolean(varianceAccess);
    if (editAccess !== undefined)      sub.editAccess      = Boolean(editAccess);
    if (sections !== undefined)        sub.sections = (sections || []).filter(s => SECTION_KEYS.includes(s));
    if (outletAccess !== undefined) {
      const owned = await Outlet.find({ userId: sub.userId }).select('_id');
      const ownedIds = owned.map(o => String(o._id));
      sub.outletAccess = (outletAccess || []).map(String).filter(id => ownedIds.includes(id));
    }
    await sub.save();
    const out = sub.toObject(); delete out.passwordHash;
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/sub-users/:id', adminMiddleware, async (req, res) => {
  await SubUser.deleteOne({ _id: req.params.id });
  res.json({ ok: true });
});

app.get('/api/admin/customer-outlets', adminMiddleware, async (req, res) => {
  const { userId } = req.query;
  if (!userId) return res.status(400).json({ error: 'Select a customer first' });
  const outlets = await Outlet.find({ userId }).sort({ name: 1 });
  res.json(outlets.map(o => ({ _id: o._id, name: o.name })));
});

// ══════════════════════════════════════════════════════════════════════════════
// POS MIRROR — read-only ledger the operator can browse per bar
// ══════════════════════════════════════════════════════════════════════════════

// Is there anything to show? Drives whether the dashboard card appears.
app.get('/api/pos-stock/status', authMiddleware, subscriptionCheck, async (req, res) => {
  const cfgs = await PosConfig.find({ userId: req.auth.userId, active: true }).select('siRooOutletId label lastEventAt');
  res.json({
    connected: cfgs.length > 0,
    outletIds: cfgs.map(c => String(c.siRooOutletId)),
    connections: cfgs.map(c => ({ label: c.label, lastEventAt: c.lastEventAt })),
  });
});

// The mirror for one bar, alongside what the scale currently says.
app.get('/api/pos-stock', authMiddleware, subscriptionCheck, requireSection('pos','inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId } = req.query;
    if (!outletId || !locationId) return res.status(400).json({ error: 'Choose an outlet and a bar' });

    const [mirror, real, products, outlet] = await Promise.all([
      PosStock.find({ userId: req.auth.userId, outletId, locationId }),
      Stock.find({ userId: req.auth.userId, outletId, locationId }),
      UserProduct.find({ userId: req.auth.userId }).select('name category bottleSizeMl cost barPrices outletPrices trackingMode'),
      Outlet.findById(outletId),
    ]);
    const prodById = new Map(products.map(p => [String(p._id), p]));
    const realById = new Map(real.map(s => [String(s.productId), s]));

    const rows = mirror.map(m => {
      const p    = prodById.get(String(m.productId));
      const size = Math.max(1, Number(p?.bottleSizeMl || 750));
      const r    = realById.get(String(m.productId));

      const posTotalMl  = m.fullBottles * size + m.openMl;
      const realTotalMl = r ? r.fullBottles * size + r.openMl : 0;
      const gapMl       = realTotalMl - posTotalMl;   // negative = less on the shelf than POS expects
      const perMl       = priceAt(p, m.locationId, m.outletId) / size;

      return {
        _id: m._id, productId: m.productId,
        productName: p?.name || 'Unknown', category: p?.category || '',
        bottleSizeMl: size, trackingMode: p?.trackingMode || 'physical',
        posFullBottles: m.fullBottles, posOpenMl: Math.round(m.openMl), posTotalMl,
        realFullBottles: r?.fullBottles ?? 0, realOpenMl: Math.round(r?.openMl ?? 0), realTotalMl,
        gapMl, gapValue: Math.round(gapMl * perMl),
        posConsumedMl: Math.round(m.posConsumedMl || 0),
        posSalesValue: Math.round(m.posSalesValue || 0),
        posLines: m.posLines || 0,
        ncMl: Math.round(m.ncMl || 0),
        ncQty: m.ncQty || 0,
        anchoredAt: m.anchoredAt, lastSaleAt: m.lastSaleAt,
      };
    }).sort((a, b) => a.productName.localeCompare(b.productName));

    const bar = outlet?.bars?.find(b => String(b._id) === String(locationId));
    res.json({
      outletName: outlet?.name || '', locationName: bar?.name || '',
      anchoredAt: rows[0]?.anchoredAt || null,
      rows,
      summary: {
        products: rows.length,
        posConsumedMl: rows.reduce((a, r) => a + r.posConsumedMl, 0),
        posSalesValue: rows.reduce((a, r) => a + r.posSalesValue, 0),
        posLines:      rows.reduce((a, r) => a + r.posLines, 0),
        ncMl:          rows.reduce((a, r) => a + r.ncMl, 0),
        shortOnShelf:  rows.filter(r => r.gapMl < 0).length,
        negativeMirror:rows.filter(r => r.posTotalMl < 0).length,
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Bottles poured at a bar since each one's last count (sold + NC), from the
// bar's POS record — it starts again at every count.
app.get('/api/pos-stock/since-count', authMiddleware, subscriptionCheck, requireSection('pos', 'inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId } = req.query;
    if (!outletId || !locationId) return res.status(400).json({ error: 'Choose an outlet and a bar' });
    const userId = req.auth.userId;
    const mirror = (await PosStock.find({ userId, outletId, locationId }).select('productId posConsumedMl ncMl posQty ncQty posLines anchoredAt lastSaleAt').lean())
      .filter(m => (m.posConsumedMl || 0) + (m.ncMl || 0) > 0);
    const ids = mirror.map(m => m.productId);
    const [prods, counts] = ids.length ? await Promise.all([
      UserProduct.find({ _id: { $in: ids } }).select('name category bottleSizeMl').lean(),
      InventoryLog.find({ userId, outletId, locationId: String(locationId), productId: { $in: ids }, type: 'closing' }).sort({ at: -1 }).select('productId at').limit(3000).lean(),
    ]) : [[], []];
    const prodById = new Map(prods.map(p => [String(p._id), p]));
    const lastCount = new Map();
    for (const c of counts) if (!lastCount.has(String(c.productId))) lastCount.set(String(c.productId), c.at);
    const rows = mirror.map(m => {
      const p = prodById.get(String(m.productId));
      const size = Math.max(1, Number(p?.bottleSizeMl || 750));
      const soldMl = Math.round(m.posConsumedMl || 0), ncMl = Math.round(m.ncMl || 0), totalMl = soldMl + ncMl;
      return { productId: m.productId, productName: p?.name || 'Unknown', category: p?.category || '', bottleSizeMl: size,
        since: m.anchoredAt || null, lastCountAt: lastCount.get(String(m.productId)) || null, lastSaleAt: m.lastSaleAt || null,
        soldMl, ncMl, totalMl, bottles: Math.round((totalMl / size) * 100) / 100,
        serves: (m.posQty || 0) + (m.ncQty || 0), lines: m.posLines || 0 };
    }).sort((a, b) => b.totalMl - a.totalMl || a.productName.localeCompare(b.productName));
    res.json({ rows, summary: { bottles: rows.length, soldMl: rows.reduce((a, r) => a + r.soldMl, 0), ncMl: rows.reduce((a, r) => a + r.ncMl, 0),
      totalMl: rows.reduce((a, r) => a + r.totalMl, 0) } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// The POS's own consumption for a period: every bottle and the ML the bills
// stand for (sold + NC). A drink made from several bottles counts towards each.
app.get('/api/pos-stock/consumption', authMiddleware, subscriptionCheck, requireSection('pos', 'inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, from, to } = req.query;
    const ymd = /^\d{4}-\d{2}-\d{2}$/;
    if (!outletId) return res.status(400).json({ error: 'Choose an outlet' });
    if (!ymd.test(String(from || '')) || !ymd.test(String(to || ''))) return res.status(400).json({ error: 'Choose the dates (from and to)' });
    const start = dayFrom(from), end = dayTo(to);
    if (end < start) return res.status(400).json({ error: '"From" is after "To"' });
    if (end - start > 186 * 86400000) return res.status(400).json({ error: 'Choose up to 6 months at a time' });
    const userId = req.auth.userId;
    const filter = { userId, siRooOutletId: outletId, soldAt: { $gte: start, $lte: end }, mapped: true, reversed: { $ne: true } };
    if (locationId) filter.locationId = String(locationId);
    const sales = await PosSale.find(filter).select('posConfigId posOrderId posItemId kind bottleId targetType recipeParts servedMl quantity mlPerServe isNc').lean();
    // a line linked straight to a draught beer / pre-batch: which one is on its link
    const direct = sales.filter(s => s.targetType === 'keg' || s.targetType === 'prebatch');
    const links = direct.length ? await MenuMapping.find({ posConfigId: { $in: [...new Set(direct.map(s => String(s.posConfigId)))] }, posItemId: { $in: [...new Set(direct.map(s => s.posItemId))] } })
      .select('posConfigId posItemId kind kegBeerId pbRecipeId').lean() : [];
    const linkOf = new Map(links.map(m => [`${m.posConfigId}|${m.kind}|${m.posItemId}`, m]));
    const by = new Map(), allBills = new Set();
    const add = (bottleId, ml, s, kind = 'bottle') => {
      if (!(ml > 0) || (!bottleId && kind === 'bottle')) return;
      const k = `${kind}:${bottleId || 'any'}`;
      const g = by.get(k) || { productId: bottleId, kind, soldMl: 0, ncMl: 0, serves: 0, bills: new Set() };
      if (s.isNc) g.ncMl += ml; else g.soldMl += ml;
      g.serves += Number(s.quantity || 0);
      g.bills.add(`${s.posConfigId}|${s.posOrderId}`);
      by.set(k, g);
    };
    for (const s of sales) {
      if (s.targetType === 'recipe' && (s.recipeParts || []).length) {
        for (const part of s.recipeParts) {
          const ml = Number(part.ml || 0);
          if (part.pbRecipeId) add(part.pbRecipeId, ml, s, 'prebatch');
          else if (part.kegBeerId) add(part.kegBeerId, ml, s, 'keg');
          else if (part.bottleId) add(part.bottleId, ml, s);
        }
      } else if (s.targetType === 'keg' || s.targetType === 'prebatch') {
        const m = linkOf.get(`${s.posConfigId}|${s.kind || 'item'}|${s.posItemId}`);
        add(s.targetType === 'keg' ? m?.kegBeerId : m?.pbRecipeId, saleMl(s), s, s.targetType);
      } else if (s.bottleId) add(s.bottleId, saleMl(s), s);
      else continue;
      allBills.add(`${s.posConfigId}|${s.posOrderId}`);
    }
    const idsOf = kind => [...by.values()].filter(g => g.kind === kind && g.productId).map(g => g.productId);
    const [prods, beers, pbs] = await Promise.all([
      idsOf('bottle').length ? UserProduct.find({ _id: { $in: idsOf('bottle') } }).select('name category bottleSizeMl').lean() : [],
      idsOf('keg').length ? DraftBeer.find({ _id: { $in: idsOf('keg') } }).select('name').lean() : [],
      idsOf('prebatch').length ? PbRecipe.find({ _id: { $in: idsOf('prebatch') } }).select('name').lean() : []]);
    const nameOf = new Map([...prods, ...beers, ...pbs].map(p => [String(p._id), p]));
    const rows = [...by.values()].map(g => {
      const p = nameOf.get(String(g.productId)), bottle = g.kind === 'bottle';
      const size = bottle ? Math.max(1, Number(p?.bottleSizeMl || 750)) : null;
      const soldMl = Math.round(g.soldMl), ncMl = Math.round(g.ncMl), totalMl = soldMl + ncMl;
      return { productId: g.productId || g.kind, kind: g.kind,
        productName: p?.name || (g.kind === 'keg' ? 'Draught — any keg' : 'Unknown'), category: bottle ? p?.category || '' : g.kind === 'keg' ? 'Draught beer' : 'Pre-batch',
        bottleSizeMl: size, soldMl, ncMl, totalMl, bottles: size ? Math.round((totalMl / size) * 100) / 100 : null, serves: g.serves, bills: g.bills.size };
    }).sort((a, b) => b.totalMl - a.totalMl || a.productName.localeCompare(b.productName));
    res.json({ from, to, rows, summary: { bottles: rows.length, bills: allBills.size, soldMl: rows.reduce((a, r) => a + r.soldMl, 0),
      ncMl: rows.reduce((a, r) => a + r.ncMl, 0), totalMl: rows.reduce((a, r) => a + r.totalMl, 0) } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Every bill line that reached this bar (or outlet) in the chosen trading days, newest
// first — linked or not, so nothing billed is hidden. No dates = today's trading day.
app.get('/api/pos-stock/orders', authMiddleware, subscriptionCheck, requireSection('pos','inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId } = req.query;
    if (!outletId) return res.status(400).json({ error: 'Choose an outlet' });
    const from = ymdOf(req.query.from) || tradingDay(), to = ymdOf(req.query.to) || from;
    const start = dayFrom(from), end = dayTo(to);
    if (end < start) return res.status(400).json({ error: '"From" is after "To"' });
    if (end - start > 93 * 86400000) return res.status(400).json({ error: 'Choose up to 3 months at a time' });
    const filter = { userId: req.auth.userId, siRooOutletId: outletId, soldAt: { $gte: start, $lte: end } };
    if (locationId) filter.locationId = String(locationId);
    const MAX = 20000;
    const rows = await PosSale.find(filter).sort({ soldAt: -1, lineIndex: 1 }).limit(MAX + 1)
      .select('soldAt posOrderId invoiceId kind posItemName variation posCategory area quantity lineTotal servedMl mlPerServe mapped reversed preLive isNc ncReason orderType tableNo locationName note targetType recipeParts')
      .lean();
    const lines = rows.slice(0, MAX).map(s => {
      const status = s.reversed ? 'cancelled' : s.mapped ? 'counted' : s.preLive ? 'notcounted' : 'waiting';
      return { _id: s._id, soldAt: s.soldAt, posOrderId: s.posOrderId, kind: s.kind, posItemName: s.posItemName, variation: s.variation || '',
        category: s.posCategory || '', area: s.area || '', quantity: s.quantity || 0, lineTotal: s.lineTotal || 0, ml: s.mapped ? saleMl(s) : 0,
        status, isNc: Boolean(s.isNc), ncReason: s.ncReason || '', orderType: s.orderType || '', tableNo: s.tableNo || '', bar: s.locationName || '', note: s.note || '' };
    });
    const live = lines.filter(l => l.status !== 'cancelled');
    res.json({ from, to, lines, truncated: rows.length > MAX, summary: {
      lines: lines.length, bills: new Set(lines.map(l => l.posOrderId)).size,
      counted: lines.filter(l => l.status === 'counted').length, waiting: lines.filter(l => l.status === 'waiting').length,
      cancelled: lines.filter(l => l.status === 'cancelled').length,
      totalMl: live.reduce((a, l) => a + l.ml, 0), ncMl: live.filter(l => l.isNc).reduce((a, l) => a + l.ml, 0),
      totalValue: live.reduce((a, l) => a + (l.lineTotal || 0), 0) } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Purchases, transfers and wastage Petpooja sent for this outlet — to see they arrived
// and what they did to SIROO stock. Dates are trading days of when Petpooja recorded them.
app.get('/api/pos-stock/inv-docs', authMiddleware, subscriptionCheck, requireSection('pos','inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId } = req.query;
    if (!outletId) return res.status(400).json({ error: 'Choose an outlet' });
    const userId = req.auth.userId;
    const cfgs = await PosConfig.find({ userId, siRooOutletId: outletId }).select('label storeOnly').lean();
    const filter = { userId, posConfigId: { $in: cfgs.map(c => c._id) } };
    if (['purchase', 'transfer', 'wastage'].includes(req.query.kind)) filter.kind = req.query.kind;
    const when = dayRange(req.query.from, req.query.to); if (when) filter.docDate = when;
    const docs = await withRoutes(userId, await PosInvDoc.find(filter).select('-raw').sort({ docDate: -1, createdAt: -1 }).limit(3000).lean());
    const outlet = await cachedOutlet(outletId), barName = new Map((outlet?.bars || []).map(b => [String(b._id), b.name]));
    const cfgOf = new Map(cfgs.map(c => [String(c._id), c]));
    const prods = await UserProduct.find({ _id: { $in: docs.flatMap(d => (d.lines || []).map(l => l.bottleId)).filter(Boolean) } }).select('name').lean();
    const prodName = new Map(prods.map(p => [String(p._id), p.name]));
    res.json({ docs: docs.map(d => ({
      _id: d._id, kind: d.received ? 'received' : d.kind, docId: d.docId, invoiceNo: d.invoiceNo || '', at: d.docDate || d.createdAt, invoiceDay: d.invoiceDay || '',
      state: d.state, message: d.message || '', party: d.party || '', dest: d.dest || '', connection: cfgOf.get(String(d.posConfigId))?.label || '',
      from: d.fromLocationId === 'stock' ? 'Stock Room' : barName.get(String(d.fromLocationId)) || '', to: d.toLocationId === 'stock' ? 'Stock Room' : barName.get(String(d.toLocationId)) || '',
      accepted: d.accepted?.at ? { at: d.accepted.at, by: d.accepted.by, differs: Boolean(d.accepted.differs) } : null, routeText: d.routeText, story: d.story,
      lines: (d.lines || []).map(l => ({ name: l.name, qty: l.qty, unit: l.unit, applied: Boolean(l.applied), bottles: l.bottles || 0, ml: l.ml || 0,
        to: l.bottleId ? prodName.get(String(l.bottleId)) || '' : '', note: l.note || '' })),
    })) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Settle without waiting for a count — mirror is forced to the current shelf level.
app.post('/api/pos-stock/settle', authMiddleware, subscriptionCheck, requireSection('pos','inventory'), guardOutlet, async (req, res) => {
  try {
    const { outletId, locationId, productId } = req.body;
    if (!outletId || !locationId) return res.status(400).json({ error: 'Choose an outlet and a bar' });

    const filter = { userId: req.auth.userId, outletId, locationId };
    if (productId) filter.productId = productId;
    const mirrors = await PosStock.find(filter);

    const settled = [];
    for (const m of mirrors) {
      const real = await Stock.findOne({ userId: req.auth.userId, outletId, locationId, productId: m.productId });
      const p    = await UserProduct.findById(m.productId).catch(() => null);
      const size = Math.max(1, Number(p?.bottleSizeMl || 750));

      // Settling by hand has no fresh count behind it, so the physical figure is
      // taken as whatever the shelf currently reads.
      const mirrorMl = m.fullBottles * size + m.openMl;
      const realMl   = real ? real.fullBottles * size + real.openMl : 0;

      const s = await settleMirror({
        userId: req.auth.userId, outletId, locationId, productId: m.productId,
        actualFullBottles: real?.fullBottles ?? 0,
        actualOpenMl: real?.openMl ?? 0,
        physicalConsumedMl: Math.max(0, Number(m.posConsumedMl || 0) + Number(m.ncMl || 0) + (mirrorMl - realMl)),
        reason: 'manual',
      });
      if (s) settled.push(s);
    }
    res.json({ ok: true, settled: settled.length, settlements: settled });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Past settlements — the variance history for a bar.
app.get('/api/pos-stock/settlements', authMiddleware, subscriptionCheck, requireSection('pos','inventory','reports'), guardOutlet, async (req, res) => {
  const { outletId, locationId, from, to } = req.query;
  const filter = { userId: req.auth.userId };
  if (outletId)   filter.outletId   = outletId;
  if (locationId) filter.locationId = String(locationId);
  const day = dayRange(from, to); if (day) filter.periodTo = day;
  const records = await PosSettlement.find(filter).sort({ periodTo: -1 }).limit(3000).lean();
  const prods = await productsById(records.map(r => r.productId));     // category + size: beer is shown in bottles
  for (const r of records) { const p = prods.get(String(r.productId)); if (p) { r.category = p.category; r.bottleSizeMl = r.bottleSizeMl || p.bottleSizeMl; r.productName ||= p.name; } }
  res.json({
    records,
    summary: {
      count: records.length,
      totalVarianceMl:    records.reduce((a, r) => a + (r.varianceMl || 0), 0),
      totalVarianceValue: records.reduce((a, r) => a + (r.varianceValue || 0), 0),
      totalPosSales:      records.reduce((a, r) => a + (r.posSalesValue || 0), 0),
      totalNcMl:          records.reduce((a, r) => a + (r.ncMl || 0), 0),
      short:  records.filter(r => (r.varianceMl || 0) > 0).length,          // > 0 = more poured than sold
      excess: records.filter(r => (r.varianceMl || 0) < 0).length,
    },
  });
});

// Flip a product between physical counting and POS-driven stock.
app.put('/api/products/:id/tracking-mode', authMiddleware, subscriptionCheck, requireSection('products','pos'), async (req, res) => {
  try {
    const { trackingMode } = req.body;
    if (!['physical','pos'].includes(trackingMode)) return res.status(400).json({ error: 'Invalid tracking mode' });
    const p = await UserProduct.findOneAndUpdate(
      { _id: req.params.id, userId: req.auth.userId }, { trackingMode }, { new: true });
    if (!p) return res.status(404).json({ error: 'Product not found' });
    res.json(p);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═════════════════════════════════════════════════════════════════════════════
// SALES UPLOAD — bars without a POS (Update 14)
//   The day's sales come in as an Excel sheet, either bottle-wise (ML sold per
//   bottle) or item-wise (the billing software's item report). They go through
//   the same POS ledger as Petpooja bills, so the count compares physical
//   consumption with sales, NC stays NC, and the POS Sales report shows them.
//   One upload per bar, date and kind: uploading again replaces it.
// ═════════════════════════════════════════════════════════════════════════════

const salesUploadSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  posConfigId: { type: mongoose.Schema.Types.ObjectId, ref: 'PosConfig', required: true },
  outletId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  locationId:  { type: String, required: true },
  locationName:String,
  date:        { type: String, required: true },          // YYYY-MM-DD — first day (= dateFrom)
  dateFrom:    String, dateTo: String,                    // the period (one day: both the same)
  orderKey:    String,                                    // its lines are POS order UP-<kind>-<orderKey>
  kind:        { type: String, enum: ['bottle', 'item'], required: true },
  fileName:    String,
  lines:       Number, mappedLines: Number, unmappedLines: Number,
  soldMl:      Number, ncMl: Number, value: Number,
  byName:      String,
}, { timestamps: true });
salesUploadSchema.index({ posConfigId: 1, date: 1, kind: 1 }, { unique: true });
const SalesUpload = mongoose.model('SalesUpload', salesUploadSchema);

const SU = {};          // sales-upload handlers, shared with admin (Update 24.13)
const SALES_HEADERS = {
  product:  ['product','productname','bottle','bottlename','brand','brandname'],
  item:     ['item','itemname','menuitem','menuitemname','particulars','description','dish','name'],
  size:     ['size','sizeml','bottlesize','bottlesizeml'],
  soldMl:   ['soldml','mlsold','salesml','consumedml','ml','sold','soldmls'],
  qty:      ['qty','qtysold','quantity','quantitysold','sold','soldqty','noofitems','count'],
  amount:   ['salesamount','amount','sales','salesvalue','value','total','netamount','netsales','revenue'],
  ncMl:     ['ncml','mlnc','complimentaryml','ncmls'],
  ncQty:    ['ncqty','ncquantity','nc','complimentary','complimentaryqty'],
  mapBottle:['bottlesirooproduct','sirooproduct','sirobottle','sirooobottle','sirooobottle','pouredfrom','bottleproduct','sirooproductbottle','bottlepouredfrom'],
  mapMl:    ['mlperserve','mlperitem','mlperdrink','pourml','peg','pegml','mlperpeg'],
  soldBtl:  ['soldbottles','bottlessold','soldbtl'],          // bottled beer is sold in bottles
  ncBtl:    ['ncbottles','ncbtl'],
};
function salesSheet(rows, kind) {
  const want = kind === 'bottle' ? ['product'] : ['item'];
  for (let i = 0; i < Math.min(rows.length, 15); i++) {
    const map = {};
    (rows[i] || []).forEach((h, col) => {
      const n = normHeader(h);
      if (!n) return;
      for (const [field, names] of Object.entries(SALES_HEADERS))
        if (map[field] == null && names.includes(n)) { map[field] = col; break; }
    });
    // "Bottle (SIROO product)" in the item sheet is the mapping column, not the item
    if (kind === 'item' && map.item == null && map.product != null) { map.item = map.product; delete map.product; }
    if (kind === 'item' && map.product != null && map.mapBottle == null) { map.mapBottle = map.product; delete map.product; }
    const hasQty = kind === 'bottle' ? (map.soldMl != null || map.ncMl != null || map.soldBtl != null) : (map.qty != null || map.ncQty != null);
    if (want.every(f => map[f] != null) && hasQty) {
      const out = [];
      for (let r = i + 1; r < rows.length; r++) {
        const row = rows[r] || [];
        if (!row.some(c => String(c ?? '').trim())) continue;
        const rec = { rowNo: r + 1 };
        for (const f of Object.keys(SALES_HEADERS)) rec[f] = map[f] != null ? String(row[map[f]] ?? '').trim() : '';
        if (!rec.product && !rec.item && /total/i.test(row.join(' '))) continue;
        out.push(rec);
        if (out.length > IMPORT_MAX_ROWS) throw Object.assign(new Error(`Too many rows — ${IMPORT_MAX_ROWS} max per file`), { status: 400 });
      }
      return out;
    }
  }
  throw Object.assign(new Error(kind === 'bottle'
    ? 'Could not find the header row. The bottle-wise sheet needs a "Product" column and a "Sold ML" column — download the template'
    : 'Could not find the header row. The item-wise sheet needs an "Item" column and a "Qty" column — download the template'), { status: 400 });
}

const upItemId = name => `up:${normName(name)}`.slice(0, 120);
// An uploaded day's sales are placed at 6 PM of that day. A count before 6 PM is an opening
// count: that day's sales go to the next count. A count from 6 PM (to 6 AM, the end of the
// trading day) is a closing count: that day's sales are part of it. (Update 24.12; was noon)
const SALES_AT = '18:00';
const istNoon = ymd => new Date(`${ymd}T${SALES_AT}:00+05:30`);

// The upload "connection" of a bar (made on first upload, shown in admin too)
async function uploadConfigFor(userId, outlet, bar) {
  let cfg = await PosConfig.findOne({ userId, siRooOutletId: outlet._id, posName: 'upload', locationId: String(bar._id) });
  if (!cfg) cfg = await PosConfig.create({ userId, siRooOutletId: outlet._id, posName: 'upload', label: `Sales upload — ${bar.name}`,
    locationId: String(bar._id), locationName: bar.name, active: true, autoDeduct: true, sync: { enabled: false } });
  else if (!cfg.active) { cfg.active = true; await cfg.save(); }
  return cfg;
}

// A bar that already gets its bills from Petpooja must not get them twice
async function petpoojaCovers(userId, outletId, barId) {
  return PosConfig.findOne({ userId, siRooOutletId: outletId, active: true, posName: { $ne: 'upload' },
    $or: [{ locationId: null }, { locationId: '' }, { locationId: String(barId) }] });
}

// Item name → bottle and ML, e.g. "Jameson 60ml" or "Jameson Irish Whisky (30 ML)"
function autoMatchItem(name, products) {
  const m = String(name || '').match(/(\d+(?:\.\d+)?)\s*(ml|cl)\b/i);
  if (!m) return null;
  const ml = Math.round(Number(m[1]) * (/cl/i.test(m[2]) ? 10 : 1));
  if (!(ml > 0) || ml > 2000) return null;
  const base = normName(String(name).slice(0, m.index) + ' ' + String(name).slice(m.index + m[0].length));
  if (!base) return null;
  let best = null;
  for (const p of products) {
    const pn = normName(p.name);
    if (!pn) continue;
    if (pn === base || pn.startsWith(base + ' ') || base.startsWith(pn + ' ') || base === pn.split(' ').slice(0, base.split(' ').length).join(' ')) {
      const score = Math.min(pn.length, base.length);
      if (!best || score > best.score) best = { p, score, ambiguous: false };
      else if (score === best.score && String(best.p._id) !== String(p._id)) best.ambiguous = true;
    }
  }
  return best && !best.ambiguous ? { product: best.p, ml } : null;
}

// One sale into the POS ledger. Sales of a day that was already counted are
// banked into that count's comparison; otherwise they wait for the next count.
// A sale entered after the count it belongs to, for a count that was never compared with
// sales (no sales were in SIROO yet): that count gets its comparison now
async function pastCountSettlement(cfg, locId, prod, soldAt) {
  const q = { userId: cfg.userId, outletId: cfg.siRooOutletId, locationId: locId, productId: prod._id, type: 'closing' };
  const next = await InventoryLog.findOne({ ...q, at: { $gt: soldAt } }).sort({ at: 1 }).lean();
  if (!next) return null;                                   // no count since that day: the open period
  if (next.settlementId) return PosSettlement.findById(next.settlementId);
  const prev = await InventoryLog.findOne({ ...q, at: { $lt: next.at } }).sort({ at: -1 }).select('at').lean();
  const outlet = await cachedOutlet(cfg.siRooOutletId), bar = outlet?.bars?.find(b => String(b._id) === locId);
  const size = Math.max(1, Number(prod.bottleSizeMl || 750)), phys = Math.round(Number(next.consumedMl || 0));
  const st = await PosSettlement.create({ userId: cfg.userId, outletId: cfg.siRooOutletId, outletName: outlet?.name || '', locationId: locId, locationName: bar?.name || next.locationName || '',
    productId: prod._id, productName: prod.name, bottleSizeMl: size, periodFrom: prev?.at || new Date(soldAt.getTime() - 86400000), periodTo: next.at,
    posConsumedMl: 0, posQty: 0, ncMl: 0, ncQty: 0, physicalConsumedMl: phys, varianceMl: phys, inventoryLogId: next._id,
    varianceValue: Math.round(phys * priceAt(prod, locId, cfg.siRooOutletId) / size), posSalesValue: 0, posLines: 0, reason: 'count' });
  await stampLogFromSettlement(st);
  return st;
}
async function bookUploadSale(cfg, sale, prod) {
  const ml = saleMl(sale);
  if (!(ml > 0) || !prod) return;
  const locId = String(sale.locationId);
  const st = await PosSettlement.findOne({ userId: cfg.userId, outletId: cfg.siRooOutletId, locationId: locId, productId: prod._id,
    reason: 'count', periodFrom: { $lte: sale.soldAt }, periodTo: { $gte: sale.soldAt } }).sort({ periodTo: -1 })
    || await pastCountSettlement(cfg, locId, prod, new Date(sale.soldAt));
  if (st) {
    if (sale.isNc) { st.ncMl = Math.round((st.ncMl || 0) + ml); st.ncQty = (st.ncQty || 0) + (sale.quantity || 0); }
    else {
      st.posConsumedMl = (st.posConsumedMl || 0) + ml;
      st.posSalesValue = Math.round((st.posSalesValue || 0) + (sale.lineTotal || 0));
      st.posQty        = (st.posQty || 0) + (sale.quantity || 0);
    }
    st.posLines   = (st.posLines || 0) + 1;
    st.varianceMl = Math.round((st.physicalConsumedMl || 0) - (st.posConsumedMl || 0) - (st.ncMl || 0));
    const size = Math.max(1, Number(prod.bottleSizeMl || st.bottleSizeMl || 750));
    st.varianceValue = Math.round(st.varianceMl * (priceAt(prod, locId, cfg.siRooOutletId) / size));
    await st.save();
    await stampLogFromSettlement(st);
    sale.mirroredAt = sale.soldAt;            // before that count → a re-upload unwinds that settlement
  } else {
    await mirrorSale(cfg.userId, cfg.siRooOutletId, locId, prod._id, ml, sale.lineTotal, { isNc: sale.isNc, qty: sale.quantity });
    sale.mirroredAt = new Date();
  }
  // bottles nobody weighs (tracking mode "POS") come off real stock as well
  if (prod.trackingMode === 'pos' && cfg.autoDeduct) {
    const r = await moveBottleStock(cfg.userId, cfg.siRooOutletId, locId, prod._id, ml);
    sale.totalMlDeducted = Math.max(0, r.moved || 0); sale.deducted = sale.totalMlDeducted > 0;
    if (r.shortfall > 0) sale.shortfallMl = r.shortfall;
  }
}

// Days of a period (YYYY-MM-DD, inclusive)
function daysOf(from, to) {
  const out = [];
  for (let d = new Date(`${from}T00:00:00Z`); d <= new Date(`${to}T00:00:00Z`); d = new Date(d.getTime() + 86400000)) out.push(d.toISOString().slice(0, 10));
  return out;
}
const upFrom = u => u.dateFrom || u.date, upTo = u => u.dateTo || u.date;
const fmtDay = ymd => new Date(`${ymd}T12:00:00+05:30`).toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric', timeZone: 'Asia/Kolkata' });
const periodLabel = (a, b) => a === b ? fmtDay(a) : `${fmtDay(a)} – ${fmtDay(b)}`;

// A period's sales are spread evenly over its days, then days that fall in the
// same count are put together (one line per count, not per day): each count
// gets the share of the days it covers.
async function periodGroups(cfg, locId, prod, days) {
  const last = days[days.length - 1];
  if (!prod || days.length === 1) return [{ soldAt: istNoon(last), n: days.length }];
  const from = istNoon(days[0]), to = istNoon(last);
  const sts = await PosSettlement.find({ userId: cfg.userId, outletId: cfg.siRooOutletId, locationId: String(locId), productId: prod._id,
    reason: 'count', periodTo: { $gte: from }, periodFrom: { $lte: to } }).sort({ periodTo: -1 });
  const groups = new Map();
  for (const d of days) {
    const t = istNoon(d);
    const st = sts.find(x => x.periodFrom <= t && x.periodTo >= t);
    const k = st ? String(st._id) : 'open';
    const g = groups.get(k) || { soldAt: t, n: 0 };
    g.n++; if (t > g.soldAt) g.soldAt = t;
    groups.set(k, g);
  }
  return [...groups.values()].sort((a, b) => a.soldAt - b.soldAt);
}
// split a total over groups by their number of days (whole ML, remainder on the last)
function shareOut(total, groups, D, whole = true) {
  let left = total;
  return groups.map((g, i) => {
    if (i === groups.length - 1) return left;
    const v = whole ? Math.round(total * g.n / D) : Math.round(total * g.n / D * 100) / 100;
    left -= v; return v;
  });
}

// Take an upload back out (replace or delete)
async function undoUpload(cfg, key, kind) {
  const ids = [`UP-${kind}-${key}`, `UP-${kind}-${key}-NC`];
  const sales = await PosSale.find({ posConfigId: cfg._id, posOrderId: { $in: ids }, reversed: { $ne: true } });
  for (const s of sales) if (s.deducted && s.totalMlDeducted > 0 && s.bottleId) {
    await moveBottleStock(cfg.userId, cfg.siRooOutletId, String(s.locationId), s.bottleId, -s.totalMlDeducted).catch(() => {});
    s.deducted = false; s.totalMlDeducted = 0; await s.save();
  }
  for (const id of ids) await reversePosOrder(cfg, id, 'Sales upload replaced');
  await PosSale.deleteMany({ posConfigId: cfg._id, posOrderId: { $in: ids } });
}

async function uploadPlace(req) {
  const { outletId, locationId } = { ...req.query, ...req.body };
  const outlet = await Outlet.findOne({ _id: outletId, userId: req.auth.userId }).catch(() => null);
  const bar = outlet?.bars?.find(b => String(b._id) === String(locationId));
  if (!bar || bar.type === 'stockroom') throw httpErr(400, 'Choose a bar — sales are uploaded per bar');
  return { outlet, bar };
}

app.get('/api/sales-upload/template.xlsx', authMiddleware, subscriptionCheck, requireSection('inventory','barinventory','possales','pos'), guardOutlet, SU.template = async (req, res) => {
  try {
    const { outlet, bar } = await uploadPlace(req);
    const kind = req.query.kind === 'item' ? 'item' : 'bottle';
    const products = await templateProducts(req.auth.userId, outlet._id);
    let rows;
    if (kind === 'bottle') {
      rows = [['Product', 'Size (ML)', 'Category', 'Sold ML', 'Sales Amount', 'NC ML', 'Sold Bottles (beer)', 'NC Bottles (beer)'],
              ...products.map(p => [p.name, Number(p.bottleSizeMl) || '', p.category || '', '', '', '', '', ''])];
      if (!products.length) rows.push(['Jameson Irish Whisky', 750, 'Whisky', 1200, 16000, 60]);
    } else {
      // items seen before at this bar, with how they are poured
      const cfg = await PosConfig.findOne({ userId: req.auth.userId, siRooOutletId: outlet._id, posName: 'upload', locationId: String(bar._id) });
      const maps = cfg ? await MenuMapping.find({ posConfigId: cfg._id, active: { $ne: false } }) : [];
      const waiting = cfg ? await PosUnmapped.find({ posConfigId: cfg._id, ignored: { $ne: true } }) : [];
      const pById = new Map(products.map(p => [String(p._id), p]));
      rows = [['Item', 'Qty Sold', 'Sales Amount', 'NC Qty', 'Bottle (SIROO product)', 'ML per serve']];
      for (const m of maps.sort((a, b) => String(a.posItemName).localeCompare(String(b.posItemName))))
        rows.push([m.posItemName, '', '', '', m.targetType === 'bottle' ? (pById.get(String(m.bottleId))?.name || '') : `(${m.targetType})`, m.targetType === 'bottle' ? m.mlPerServe : '']);
      for (const u of waiting) if (!maps.some(m => m.posItemId === u.posItemId)) rows.push([u.posItemName, '', '', '', '', '']);
      if (rows.length === 1) rows.push(['Jameson 60ml', 12, 4800, 1, '', ''], ['Long Island Iced Tea', 5, 3000, 0, '', '']);
    }
    sendXlsx(res, `SIROO_Sales_${kind === 'bottle' ? 'Bottlewise' : 'Itemwise'}_${fileSafe(bar.name)}.xlsx`, rows);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.post('/api/sales-upload', authMiddleware, subscriptionCheck, requireSection('inventory','barinventory','possales','pos'), guardOutlet, SU.post = async (req, res) => {
  try {
    const { outlet, bar } = await uploadPlace(req);
    const { file, fileName, commit } = req.body;
    const kind = req.body.kind === 'item' ? 'item' : 'bottle';
    // one day (date) or a period (dateFrom – dateTo)
    const dateFrom = String(req.body.dateFrom || req.body.date || ''), dateTo = String(req.body.dateTo || req.body.dateFrom || req.body.date || '');
    const isYmd = v => /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(new Date(`${v}T00:00:00Z`));
    if (!isYmd(dateFrom) || !isYmd(dateTo)) return res.status(400).json({ error: 'Choose the date (or the from / to dates) of these sales' });
    if (dateTo < dateFrom) return res.status(400).json({ error: '"To" date is before the "From" date' });
    if (istNoon(dateTo) > new Date(Date.now() + 86400000)) return res.status(400).json({ error: 'That date is in the future' });
    const days = daysOf(dateFrom, dateTo);
    if (days.length > 92) return res.status(400).json({ error: 'A period can be at most 92 days — upload it in parts' });
    const date = dateFrom, orderKey = dateFrom === dateTo ? dateFrom : `${dateFrom}_${dateTo}`;
    const pp = await petpoojaCovers(req.auth.userId, outlet._id, bar._id);
    if (pp) return res.status(400).json({ error: `${bar.name} already gets its sales from the POS — uploading them too would count them twice` });

    const { rows } = readSpreadsheet(file, fileName);
    const recs = salesSheet(rows, kind);
    const products = await UserProduct.find({ userId: req.auth.userId });
    const usable = products.filter(p => p.active !== false);
    const matchProduct = productMatcher(products);
    const cfgExisting = await PosConfig.findOne({ userId: req.auth.userId, siRooOutletId: outlet._id, posName: 'upload', locationId: String(bar._id) });
    const maps = cfgExisting ? await MenuMapping.find({ posConfigId: cfgExisting._id, active: { $ne: false } }) : [];
    const num = v => { const n = cellNum(v); return n == null ? 0 : n; };
    const drinks = kind === 'item' ? await DrinkRecipe.find({ userId: req.auth.userId, outletId: outlet._id, active: { $ne: false } }) : [];
    const drinkFor = (name, itemId) => drinks.find(d => normName(d.name) === normName(name)
      || (cfgExisting && (d.posItems || []).some(x => String(x.posConfigId) === String(cfgExisting._id) && x.posItemId === itemId)));

    let skipped = 0;
    const result = [];
    for (const rec of recs) {
      const out = { row: rec.rowNo, status: 'ok', messages: [] };
      const err = m => { out.status = 'error'; out.messages.push(m); };
      if (kind === 'bottle') {
        let soldMl = num(rec.soldMl), ncMl = num(rec.ncMl);
        const amount = num(rec.amount), soldBtl = num(rec.soldBtl), ncBtl = num(rec.ncBtl);
        if (!soldMl && !ncMl && !soldBtl && !ncBtl) { skipped++; continue; }
        out.name = rec.product;
        if ([soldMl, ncMl, amount, soldBtl, ncBtl].some(Number.isNaN) || soldMl < 0 || ncMl < 0 || amount < 0 || soldBtl < 0 || ncBtl < 0) err('ML, bottles and amount must be numbers, zero or more');
        const m = matchProduct({ name: rec.product, size: cellSize(rec.size) });
        if (!m.item) { err(`${m.error} in your product list`); out.unknownBottle = m.unknown; }
        else { out.name = m.item.name; out._prod = m.item; out.bottle = m.item.name; if (m.close) out.messages.push(m.note); }
        if (m.item && (soldBtl || ncBtl)) {            // bottles → ML of that bottle
          const size = Math.max(1, Number(m.item.bottleSizeMl || 0));
          soldMl += soldBtl * size; ncMl += ncBtl * size;
        }
        Object.assign(out, { soldMl: Math.round(soldMl), ncMl: Math.round(ncMl), amount: round2(amount) });
      } else {
        const qty = num(rec.qty), ncQty = num(rec.ncQty), amount = num(rec.amount);
        if (!qty && !ncQty) { skipped++; continue; }
        out.name = rec.item;
        if (!rec.item) err('Item name is blank');
        if ([qty, ncQty, amount].some(Number.isNaN) || qty < 0 || ncQty < 0 || amount < 0) err('Qty and amount must be numbers, zero or more');
        Object.assign(out, { qty, ncQty, amount: round2(amount) });
        const id = upItemId(rec.item);
        out._itemId = id;
        // how it is poured: the sheet's own columns, else the saved mapping, else from the name
        if (rec.mapBottle && !/^\(.*\)$/.test(rec.mapBottle)) {
          const pm = matchProduct({ name: rec.mapBottle });
          const ml = cellNum(rec.mapMl);
          if (!pm.item) { err(`Bottle "${rec.mapBottle}": ${pm.error}`); out.unknownBottle = pm.unknown; }
          else if (!(ml > 0)) err('Fill in "ML per serve" next to the bottle');
          else { out._prod = pm.item; out.mlPerServe = ml; out._saveMap = true; out.how = 'from this sheet'; }
        } else {
          const mp = maps.find(x => x.posItemId === id);
          if (mp) {
            out._map = mp; out.how = 'saved mapping';
            if (mp.targetType === 'bottle') { out._prod = products.find(p => String(p._id) === String(mp.bottleId)); out.mlPerServe = mp.mlPerServe; }
          } else if (drinkFor(rec.item, id)) {
            // a SIROO cocktail / mocktail recipe of this outlet with this name (or linked to this item)
            const d = drinkFor(rec.item, id);
            out._drink = d; out.how = 'SIROO recipe';
            out.mlPerServe = d.ingredients.reduce((a, i) => a + (i.type !== 'other' && i.ml > 0 ? i.ml : 0), 0);
          } else {
            const am = autoMatchItem(rec.item, usable);
            if (am) { out._prod = am.product; out.mlPerServe = am.ml; out._saveMap = true; out.how = 'matched from the name'; }
            else { out.status = 'warning'; out.messages.push('Not linked to a bottle — fill in "Bottle" and "ML per serve" in the sheet, or link it in POS → Item Mapping. Its sales are kept and counted as soon as it is linked.'); }
          }
        }
        if (out._drink) { out.bottle = `Recipe: ${out._drink.name}`; out.soldMl = Math.round(qty * out.mlPerServe); out.ncMl = Math.round(ncQty * out.mlPerServe); }
        else if (out._prod) { out.bottle = out._prod.name; out.soldMl = Math.round(qty * out.mlPerServe); out.ncMl = Math.round(ncQty * out.mlPerServe); }
        else if (out._map && out._map.targetType !== 'bottle') { out.bottle = `(${out._map.targetType})`; out.soldMl = Math.round(qty * (out._map.mlPerServe || 0)); out.ncMl = Math.round(ncQty * (out._map.mlPerServe || 0)); }
      }
      if (out._prod && (out._prod.outletIds || []).length && !out._prod.outletIds.some(i => String(i) === String(outlet._id)))
        out.messages.push(`${out._prod.name} is not switched on for ${outlet.name}`);
      if (out.status === 'ok' && out.messages.length) out.status = 'warning';
      result.push(out);
    }
    const valid = result.filter(r => r.status !== 'error');
    // uploads of the same kind whose dates overlap this one are replaced
    const prevAll = cfgExisting ? (await SalesUpload.find({ posConfigId: cfgExisting._id, kind })).filter(u => upFrom(u) <= dateTo && upTo(u) >= dateFrom) : [];
    const prev = prevAll[0] || null;
    const summary = { rows: result.length, valid: valid.length, errors: result.length - valid.length, skipped,
      soldMl: valid.reduce((a, r) => a + (r.soldMl || 0), 0), ncMl: valid.reduce((a, r) => a + (r.ncMl || 0), 0),
      amount: round2(valid.reduce((a, r) => a + (r.amount || 0), 0)),
      unlinked: valid.filter(r => kind === 'item' && !r._prod && !r._map && !r._drink).length,
      days: days.length, period: periodLabel(dateFrom, dateTo),
      replaces: prev ? { at: prev.updatedAt, lines: prevAll.reduce((a, u) => a + (u.lines || 0), 0),
                         periods: prevAll.map(u => periodLabel(upFrom(u), upTo(u))) } : null };
    const clean = rs => rs.map(({ _prod, _map, _itemId, _saveMap, _drink, ...r }) => _prod ? { ...r, category: _prod.category, bottleSizeMl: _prod.bottleSizeMl } : r);   // beer shows in bottles
    if (!result.length) return res.status(400).json({ error: 'No sales filled in — type the ML (bottle-wise) or Qty (item-wise) sold' });
    if (!commit) return res.json({ preview: true, summary, rows: clean(result) });
    if (!valid.length) return res.status(400).json({ error: 'There are no valid rows to upload', summary, rows: clean(result) });

    const cfg = await uploadConfigFor(req.auth.userId, outlet, bar);
    for (const u of prevAll) { await undoUpload(cfg, u.orderKey || u.date, kind); await SalesUpload.deleteOne({ _id: u._id }); }
    const lastNoon = istNoon(dateTo);
    let lineIndex = 0, mapped = 0;
    for (const r of valid) {
      const posItemId = kind === 'bottle' ? `btl:${r._prod._id}` : r._itemId;
      if (kind === 'item' && r._saveMap && r._prod) {
        await MenuMapping.findOneAndUpdate({ posConfigId: cfg._id, kind: 'item', posItemId },
          { $set: { userId: cfg.userId, posItemName: r.name, locationId: String(bar._id), locationName: bar.name,
                    targetType: 'bottle', bottleId: r._prod._id, mlPerServe: r.mlPerServe, active: true } }, { upsert: true });
        await PosUnmapped.deleteOne({ posConfigId: cfg._id, kind: 'item', posItemId }).catch(() => {});
      }
      const parts = kind === 'bottle'
        ? [{ nc: false, qty: r.soldMl, ml: r.soldMl, value: r.amount }, { nc: true, qty: r.ncMl, ml: r.ncMl, value: 0 }]
        : [{ nc: false, qty: r.qty, ml: r.soldMl, value: r.amount }, { nc: true, qty: r.ncQty, ml: r.ncMl, value: 0 }];
      if (r._drink) {
        // a cocktail: one line per part (sold / NC), each bottle of the recipe booked on its own
        const d = r._drink;
        for (const part of parts) {
          if (!(part.qty > 0)) continue;
          const recipeParts = [];
          const totalMl = Math.round(part.qty * r.mlPerServe);
          let deducted = 0;
          for (const ing of d.ingredients) {
            if (!(ing.ml > 0) || ing.type === 'other') continue;
            const ml = Math.round(ing.ml * part.qty);
            if (ing.type === 'prebatch' && ing.pbRecipeId) { recipeParts.push({ pbRecipeId: ing.pbRecipeId, rawName: ing.name, locationId: String(bar._id), ml }); continue; }
            const prod = ing.productId ? products.find(p => String(p._id) === String(ing.productId)) : null;
            if (!prod) continue;
            const one = { servedMl: ml, lineTotal: totalMl > 0 ? (part.value || 0) * ml / totalMl : 0, isNc: part.nc, quantity: part.qty, soldAt: lastNoon, locationId: String(bar._id) };
            await bookUploadSale(cfg, one, prod);
            recipeParts.push({ bottleId: prod._id, rawName: prod.name, locationId: String(bar._id), ml, pouredAt: one.mirroredAt, deductedMl: one.totalMlDeducted || 0 });
            deducted += one.totalMlDeducted || 0;
          }
          await new PosSale({
            userId: cfg.userId, posConfigId: cfg._id, siRooOutletId: outlet._id,
            posOrderId: `UP-${kind}-${orderKey}${part.nc ? '-NC' : ''}`, invoiceId: `Upload ${periodLabel(dateFrom, dateTo)}`,
            kind: 'item', posItemId, posItemName: r.name, lineIndex: lineIndex++,
            quantity: part.qty, unitPrice: part.qty ? round2((part.value || 0) / part.qty) : 0, lineTotal: part.value || 0,
            orderStatus: 'Success', orderFrom: 'Sales upload', orderType: 'Item-wise', locationId: String(bar._id), locationName: bar.name,
            soldAt: lastNoon, isNc: part.nc, ncReason: part.nc ? 'NC (uploaded)' : undefined,
            mapped: true, targetType: 'recipe', drinkRecipeId: d._id, recipeParts, mlPerServe: r.mlPerServe, servedMl: totalMl,
            mirroredAt: new Date(), totalMlDeducted: deducted, deducted: false, reversed: false, note: `From SIROO recipe "${d.name}"`,
          }).save();
          mapped++;
        }
        continue;
      }
      const groups = await periodGroups(cfg, bar._id, r._prod, days);
      for (const part of parts) {
        if (!(part.qty > 0)) continue;
        const linked = Boolean(r._prod || r._map);
        const mlS = shareOut(part.ml || 0, groups, days.length), qtyS = shareOut(part.qty, groups, days.length, kind === 'bottle'), valS = shareOut(part.value || 0, groups, days.length, false);
        for (let gi = 0; gi < groups.length; gi++) {
        if (!(qtyS[gi] > 0) && !(mlS[gi] > 0)) continue;
        const soldAt = groups[gi].soldAt;
        const sale = new PosSale({
          userId: cfg.userId, posConfigId: cfg._id, siRooOutletId: outlet._id,
          posOrderId: `UP-${kind}-${orderKey}${part.nc ? '-NC' : ''}`, invoiceId: `Upload ${periodLabel(dateFrom, dateTo)}`,
          kind: 'item', posItemId, posItemName: r.name, lineIndex: lineIndex++,
          quantity: qtyS[gi], unitPrice: qtyS[gi] ? round2(valS[gi] / qtyS[gi]) : 0, lineTotal: valS[gi],
          orderStatus: 'Success', orderFrom: 'Sales upload', orderType: kind === 'bottle' ? 'Bottle-wise' : 'Item-wise',
          locationId: String(bar._id), locationName: bar.name, soldAt,
          isNc: part.nc, ncReason: part.nc ? 'NC (uploaded)' : undefined,
          mapped: linked, targetType: r._prod ? 'bottle' : (r._map?.targetType || undefined), bottleId: r._prod?._id || null,
          pbRecipeId: r._map?.pbRecipeId, mlPerServe: kind === 'bottle' ? 1 : (r.mlPerServe || r._map?.mlPerServe || 0),
          servedMl: linked ? mlS[gi] : 0, totalMlDeducted: 0, deducted: false, reversed: false,
          note: linked ? '' : 'Not linked to a bottle yet',
        });
        if (r._prod) await bookUploadSale(cfg, sale, r._prod);
        await sale.save();
        if (linked) mapped++;
        else await PosUnmapped.findOneAndUpdate({ posConfigId: cfg._id, kind: 'item', posItemId },
          { $set: { userId: cfg.userId, posItemName: r.name, lastPrice: sale.unitPrice, lastSeenAt: lastNoon },
            $inc: { timesSeen: 1, qtySeen: qtyS[gi] }, $setOnInsert: { firstSeenAt: istNoon(dateFrom) } }, { upsert: true }).catch(() => {});
        }
      }
    }
    // item-wise: every item goes on the bar's menu, so it can be linked in POS → Item Mapping
    if (kind === 'item') await menuForLines(cfg, valid.map(r => ({ kind: 'item', posItemId: r._itemId, posItemName: r.name, unitPrice: r.qty ? round2((r.amount || 0) / r.qty) : undefined })), lastNoon).catch(e => console.error('[upload] menu', e.message));
    const up = await SalesUpload.findOneAndUpdate({ posConfigId: cfg._id, date, kind }, { $set: { dateFrom, dateTo, orderKey,
      userId: cfg.userId, outletId: outlet._id, locationId: String(bar._id), locationName: bar.name, fileName: String(fileName || '').slice(0, 120),
      lines: valid.length, mappedLines: valid.filter(r => r._prod || r._map || r._drink).length, unmappedLines: summary.unlinked,
      soldMl: summary.soldMl, ncMl: summary.ncMl, value: summary.amount, byName: stealth() ? '' : (req.auth.name || '') } }, { upsert: true, new: true });
    await PosConfig.updateOne({ _id: cfg._id }, { lastEventAt: new Date(), lastOrderId: `UP-${kind}-${orderKey}`, $inc: { ordersReceived: 1 } });
    await addHistory(req.auth.userId, 'SALES_UPLOAD', { outletId: outlet._id, outletName: outlet.name, locationId: String(bar._id), locationName: bar.name,
      productName: `${kind === 'bottle' ? 'Bottle-wise' : 'Item-wise'} sales ${periodLabel(dateFrom, dateTo)}`, consumedMl: summary.soldMl, totalSell: summary.amount,
      reason: prev ? `Replaced the earlier upload for ${summary.replaces.periods.join(', ')}` : (fileName || '') });
    res.json({ ok: true, upload: up, summary: { ...summary, uploaded: valid.length, ledgerLines: mapped }, rows: clean(result) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.get('/api/sales-upload', authMiddleware, subscriptionCheck, requireSection('inventory','barinventory','possales','pos'), guardOutlet, SU.list = async (req, res) => {
  try {
    const { outlet, bar } = await uploadPlace(req);
    const cfg = await PosConfig.findOne({ userId: req.auth.userId, siRooOutletId: outlet._id, posName: 'upload', locationId: String(bar._id) });
    const pp = await petpoojaCovers(req.auth.userId, outlet._id, bar._id);
    const ups = cfg ? await SalesUpload.find({ posConfigId: cfg._id }).sort({ date: -1, kind: 1 }).limit(60) : [];
    res.json({ petpooja: Boolean(pp), uploads: ups.map(u => ({ ...u.toObject(), dateFrom: upFrom(u), dateTo: upTo(u), period: periodLabel(upFrom(u), upTo(u)) })) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.delete('/api/sales-upload/:id', authMiddleware, subscriptionCheck, requireSection('inventory','barinventory','possales','pos'), SU.remove = async (req, res) => {
  try {
    const up = await SalesUpload.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!up) return res.status(404).json({ error: 'Upload not found' });
    if (!canUseOutlet(req, up.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
    const cfg = await PosConfig.findById(up.posConfigId);
    if (cfg) await undoUpload(cfg, up.orderKey || up.date, up.kind);
    await SalesUpload.deleteOne({ _id: up._id });
    await addHistory(req.auth.userId, 'SALES_UPLOAD', { outletId: up.outletId, locationId: up.locationId, locationName: up.locationName,
      productName: `${up.kind === 'bottle' ? 'Bottle-wise' : 'Item-wise'} sales ${periodLabel(upFrom(up), upTo(up))}`, reason: 'Upload deleted' });
    res.json({ ok: true });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// Admin → Uploads: the same sales uploads, for a customer (userId in the query / body)
const asCustomer = (req, res, next) => {
  const userId = String(req.body?.userId || req.query.userId || '');
  if (!/^[a-f0-9]{24}$/i.test(userId)) return res.status(400).json({ error: 'Choose the customer' });
  req.auth = { ...req.auth, userId, name: 'SIROO' };
  next();
};
app.get   ('/api/admin/sales-upload/template.xlsx', adminMiddleware, asCustomer, SU.template);
app.post  ('/api/admin/sales-upload',               adminMiddleware, asCustomer, SU.post);
app.get   ('/api/admin/sales-upload',               adminMiddleware, asCustomer, SU.list);
app.delete('/api/admin/sales-upload/:id',           adminMiddleware, asCustomer, SU.remove);
// Templates for the POS's own exports (menu, Raw Material Report): the columns SIROO reads
app.get('/api/admin/pos/template/:kind.xlsx', adminMiddleware, (req, res) => {
  const t = { menu: ['SIROO_POS_Menu_Template.xlsx', [['Name', 'Short Code', 'Category', 'Price', 'Variation', 'Price'],
                    ['Jameson Irish Whisky', 'JAM', 'Whisky [Bar]', 450, '30 Ml', 250], ['Long Island Iced Tea', 'LIIT', 'Cocktails [Bar]', 600, '', '']]],
              raw:  ['SIROO_POS_Raw_Material_Template.xlsx', [['Name', 'Purchase Unit', 'Conversion Qty', 'Consumption Unit'],
                    ['Jameson Irish Whisky 750ml', 'Bottle', 750, 'ML'], ['Kingfisher Draught', 'Keg', 30000, 'ML']]] }[req.params.kind];
  if (!t) return res.status(404).json({ error: 'No such template' });
  sendXlsx(res, t[0], t[1]);
});

// ═════════════════════════════════════════════════════════════════════════════
// COCKTAIL / MOCKTAIL RECIPES (Update 18) — per outlet
//   A drink served at the bar: bottles (ML), pre-batches (ML) and untracked
//   items (soda, lime…). Linked to the POS menu items it is sold as. On a bill:
//   manual mapping → Petpooja's recipe → this recipe → Mapping Inbox.
//   "Import from Petpooja" copies the recipes learned from Petpooja; a later
//   change in Petpooja replaces the copy (Petpooja always wins).
// ═════════════════════════════════════════════════════════════════════════════
const drinkRecipeSchema = new mongoose.Schema({
  userId:   { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  outletId: { type: mongoose.Schema.Types.ObjectId, ref: 'Outlet', required: true },
  name:     { type: String, required: true },
  kind:     { type: String, enum: ['cocktail', 'mocktail'], default: 'cocktail' },
  description: String,
  ingredients: [{
    _id: false,
    type:       { type: String, enum: ['bottle', 'prebatch', 'keg', 'other'], required: true },
    productId:  { type: mongoose.Schema.Types.ObjectId, ref: 'UserProduct' },
    pbRecipeId: { type: mongoose.Schema.Types.ObjectId, ref: 'PbRecipe' },
    kegBeerId:  { type: mongoose.Schema.Types.ObjectId, ref: 'DraftBeer' },
    name:       String,
    ml:         Number,          // bottles / pre-batch: ML in one drink
    qty: Number, unit: String,   // untracked items, or a Petpooja quantity not yet in ML
    rawKey:     String,          // Petpooja raw material it came from
    needsLink:  Boolean,         // Petpooja raw material not linked to a SIROO bottle yet
  }],
  posItems: [{ _id: false, posConfigId: mongoose.Schema.Types.ObjectId, posItemId: String, posItemName: String }],
  // The pre-batch this drink is poured from while a bar has some; when the batch
  // is empty the bottles above are used. ml = batch ML in one drink (blank = worked
  // out from the batch recipe). SIROO's own setting: a Petpooja update keeps it.
  batch:       { pbRecipeId: { type: mongoose.Schema.Types.ObjectId, ref: 'PbRecipe' }, ml: Number },
  source:      { type: String, enum: ['manual', 'petpooja'], default: 'manual' },
  posRecipeId: mongoose.Schema.Types.ObjectId,
  posVersion:  Number,
  syncedAt:    Date,
  active:      { type: Boolean, default: true },
}, { timestamps: true });
drinkRecipeSchema.index({ userId: 1, outletId: 1 });
drinkRecipeSchema.index({ 'posItems.posConfigId': 1, 'posItems.posItemId': 1 });
const DrinkRecipe = mongoose.model('DrinkRecipe', drinkRecipeSchema);

// Petpooja recipe → SIROO ingredients (raw materials linked to bottles, kegs and pre-batches become ML)
async function drinkIngredientsFromPos(userId, posRecipe) {
  const ctx = { raw: new Map(), prod: new Map() };
  await ctxNeeds({ userId }, ctx, (posRecipe.ingredients || []).map(i => i.key));
  return Promise.all((posRecipe.ingredients || []).map(async ing => {
    const rm = ctx.raw.get(ing.key);
    const base = { name: ing.name, rawKey: ing.key }, asIs = { qty: ing.qtyPerUnit, unit: ing.unit };
    if (rm?.ignored) return { ...base, type: 'other', ...asIs };
    const prod = rm?.bottleId ? ctx.prod.get(String(rm.bottleId)) : null;
    if (!prod && !rm?.kegBeerId && !rm?.pbRecipeId) return { ...base, type: 'bottle', ...asIs, needsLink: true };
    const ml = await rawMl(ing.qtyPerUnit, ing.unit, rm, prod);
    const to = prod ? { type: 'bottle', productId: prod._id } : rm.kegBeerId ? { type: 'keg', kegBeerId: rm.kegBeerId } : { type: 'prebatch', pbRecipeId: rm.pbRecipeId };
    return ml == null ? { ...base, ...to, ...asIs, needsLink: true } : { ...base, ...to, name: prod?.name || ing.name, ml: Math.round(ml * 10) / 10 };
  }));
}
const drinkKindFor = (posRecipe, ings) =>
  /mock/i.test(`${posRecipe.posCategory || ''} ${posRecipe.posItemName || ''}`) || ings.every(i => i.type === 'other') ? 'mocktail' : 'cocktail';

// Petpooja always wins: imported recipes follow every change of the Petpooja recipe
async function refreshDrinksFromPos(posRecipe) {
  for (const d of await DrinkRecipe.find({ source: 'petpooja', posRecipeId: posRecipe._id })) {
    d.ingredients = await drinkIngredientsFromPos(d.userId, posRecipe);
    d.posVersion = posRecipe.version; d.syncedAt = new Date();
    if (posRecipe.posItemName) d.name = posRecipe.posItemName;
    await d.save();
  }
}
async function refreshDrinksForRawKey(userId, key) {
  const drinks = await DrinkRecipe.find({ userId, source: 'petpooja', 'ingredients.rawKey': key }).select('posRecipeId').lean();
  for (const id of [...new Set(drinks.map(d => String(d.posRecipeId)))]) {
    const pr = await PosRecipe.findById(id); if (pr) await refreshDrinksFromPos(pr);
  }
}

async function cleanDrinkBody(userId, outletId, body, existing) {
  const name = String(body.name ?? existing?.name ?? '').trim();
  if (!name) throw httpErr(400, 'Name the drink');
  const same = await DrinkRecipe.findOne({ userId, outletId, name: exactCi(name), ...(existing ? { _id: { $ne: existing._id } } : {}) }).select('_id').lean();
  if (same) throw httpErr(409, `There is already a drink called "${name}" at this outlet`);
  const kind = body.kind === 'mocktail' ? 'mocktail' : body.kind === 'cocktail' ? 'cocktail' : (existing?.kind || 'cocktail');
  const list = Array.isArray(body.ingredients) ? body.ingredients : (existing?.ingredients || []);
  const ings = [];
  for (const [i, raw] of list.entries()) {
    const type = ['bottle', 'prebatch', 'keg', 'other'].includes(raw?.type) ? raw.type : null;
    if (!type) throw httpErr(400, `Ingredient ${i + 1}: choose Bottle, Pre-Batch or Other`);
    const ml = raw.ml === '' || raw.ml == null ? null : Number(raw.ml);
    const ing = { type, name: String(raw.name || '').trim(), rawKey: raw.rawKey || undefined };
    if (type === 'bottle') {
      if (raw.productId) {
        const p = await UserProduct.findOne({ _id: raw.productId, userId }).select('name').lean();
        if (!p) throw httpErr(400, `Ingredient ${i + 1}: that bottle is not in your product list`);
        ing.productId = p._id; ing.name = p.name;
      } else if (!raw.needsLink) throw httpErr(400, `Ingredient ${i + 1}: choose the bottle`);
      if (ing.productId) { if (!(ml > 0) || ml > 2000) throw httpErr(400, `${ing.name}: ML per drink must be above 0`); ing.ml = Math.round(ml * 10) / 10; }
      else { ing.needsLink = true; ing.qty = Number(raw.qty) || undefined; ing.unit = raw.unit; }
    } else if (type === 'prebatch') {
      const pb = await PbRecipe.findOne({ _id: raw.pbRecipeId, userId, outletId }).select('name').lean().catch(() => null);
      if (!pb) throw httpErr(400, `Ingredient ${i + 1}: choose a pre-batch recipe of this outlet`);
      if (!(ml > 0) || ml > 2000) throw httpErr(400, `${pb.name}: ML per drink must be above 0`);
      Object.assign(ing, { pbRecipeId: pb._id, name: pb.name, ml: Math.round(ml * 10) / 10 });
    } else if (type === 'keg') {
      const beer = await DraftBeer.findOne({ _id: raw.kegBeerId, userId }).select('name').lean().catch(() => null);
      if (!beer) throw httpErr(400, `Ingredient ${i + 1}: choose a draught beer`);
      if (!(ml > 0) || ml > 5000) throw httpErr(400, `${beer.name}: ML per drink must be above 0`);
      Object.assign(ing, { kegBeerId: beer._id, name: beer.name, ml: Math.round(ml * 10) / 10 });
    } else {
      if (!ing.name) throw httpErr(400, `Ingredient ${i + 1}: name it (e.g. Soda, Lime)`);
      ing.qty = raw.qty === '' || raw.qty == null ? undefined : Number(raw.qty); ing.unit = raw.unit || (ml ? 'ml' : undefined);
      if (ml > 0) ing.ml = undefined, ing.qty = ing.qty ?? ml;
    }
    ings.push(ing);
  }
  // linked POS menu items — only this outlet's connections
  let posItems = existing?.posItems || [];
  if (Array.isArray(body.posItems)) {
    const cfgIds = new Set((await PosConfig.find({ userId, siRooOutletId: outletId }).select('_id').lean()).map(c => String(c._id)));
    posItems = body.posItems.filter(x => x?.posItemId && cfgIds.has(String(x.posConfigId)))
      .map(x => ({ posConfigId: x.posConfigId, posItemId: String(x.posItemId), posItemName: String(x.posItemName || '').slice(0, 120) }));
  }
  // pre-batch this drink is poured from while a bar has some
  let batch = existing?.batch?.pbRecipeId ? { pbRecipeId: existing.batch.pbRecipeId, ml: existing.batch.ml } : undefined;
  if ('batch' in body) {
    const pb = body.batch?.pbRecipeId ? await PbRecipe.findOne({ _id: body.batch.pbRecipeId, userId, outletId }).select('_id').lean().catch(() => null) : null;
    if (body.batch?.pbRecipeId && !pb) throw httpErr(400, 'Choose a pre-batch recipe of this outlet');
    batch = pb ? { pbRecipeId: pb._id, ml: Number(body.batch.ml) > 0 ? Math.round(Number(body.batch.ml) * 10) / 10 : undefined } : undefined;
  }
  return { name, kind, description: body.description ?? existing?.description, ingredients: ings, posItems, batch };
}

// one menu item belongs to one recipe; waiting bills of newly linked items are poured
async function afterDrinkSaved(drink) {
  for (const it of drink.posItems || [])
    await DrinkRecipe.updateMany({ _id: { $ne: drink._id }, outletId: drink.outletId },
      { $pull: { posItems: { posConfigId: it.posConfigId, posItemId: it.posItemId } } }).catch(async () => {
        for (const d of await DrinkRecipe.find({ _id: { $ne: drink._id }, outletId: drink.outletId, 'posItems.posItemId': it.posItemId })) {
          d.posItems = d.posItems.filter(x => !(String(x.posConfigId) === String(it.posConfigId) && x.posItemId === it.posItemId)); await d.save();
        }
      });
  // a Petpooja raw material given a bottle here is linked for Petpooja's recipes too
  for (const ing of drink.ingredients || []) if (ing.rawKey && ing.productId)
    await PosRawMaterial.updateOne({ userId: drink.userId, key: ing.rawKey, $or: [{ bottleId: { $exists: false } }, { bottleId: null }] },
      { $set: { bottleId: ing.productId, ignored: false } }).catch(() => {});
  for (const cfg of await PosConfig.find({ userId: drink.userId, siRooOutletId: drink.outletId, active: true }))
    await reapplyPending(cfg).catch(() => {});
}

async function drinkOut(list) {
  const pIds = [...new Set(list.flatMap(d => d.ingredients.filter(i => i.productId).map(i => String(i.productId))))];
  const bIds = [...new Set(list.flatMap(d => [...d.ingredients.filter(i => i.pbRecipeId).map(i => String(i.pbRecipeId)), ...(d.batch?.pbRecipeId ? [String(d.batch.pbRecipeId)] : [])]))];
  const [prods, pbs] = await Promise.all([
    pIds.length ? UserProduct.find({ _id: { $in: pIds } }).select('name bottleSizeMl').lean() : [],
    bIds.length ? PbRecipe.find({ _id: { $in: bIds } }).select('name').lean() : [],
  ]);
  const pn = new Map(prods.map(p => [String(p._id), p])), bn = new Map(pbs.map(p => [String(p._id), p.name]));
  return list.map(d => {
    const o = d.toObject ? d.toObject() : d;
    o.ingredients = o.ingredients.map(i => ({ ...i,
      name: i.productId ? (pn.get(String(i.productId))?.name || i.name) : i.pbRecipeId ? (bn.get(String(i.pbRecipeId)) || i.name) : i.name }));
    o.totalMl = o.ingredients.reduce((a, i) => a + (i.type !== 'other' && i.ml > 0 ? i.ml : 0), 0);
    o.needsLink = o.ingredients.filter(i => i.needsLink).length;
    if (o.batch?.pbRecipeId) o.batch.name = bn.get(String(o.batch.pbRecipeId)) || '';
    return o;
  });
}

const cocktailAccess = [authMiddleware, subscriptionCheck, requireSection('prebatch'), guardOutlet];
async function myOutlet(req, id) {
  const o = await Outlet.findOne({ _id: id, userId: req.auth.userId }).lean().catch(() => null);
  if (!o) throw httpErr(400, 'Choose an outlet');
  return o;
}

app.get('/api/cocktails', ...cocktailAccess, async (req, res) => {
  try {
    const outlet = await myOutlet(req, req.query.outletId);
    const [list, cfgs] = await Promise.all([
      DrinkRecipe.find({ userId: req.auth.userId, outletId: outlet._id }).sort({ name: 1 }),
      PosConfig.find({ userId: req.auth.userId, siRooOutletId: outlet._id, active: true, posName: { $ne: 'upload' } }).select('_id').lean(),
    ]);
    const posRecipes = cfgs.length ? await PosRecipe.countDocuments({ posConfigId: { $in: cfgs.map(c => c._id) } }) : 0;
    const imported = new Set(list.filter(d => d.posRecipeId).map(d => String(d.posRecipeId)));
    res.json({ recipes: await drinkOut(list), petpooja: { connected: cfgs.length > 0, recipes: posRecipes, imported: imported.size } });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// POS menu items seen at this outlet (to link a recipe to)
app.get('/api/cocktails/pos-items', ...cocktailAccess, async (req, res) => {
  try {
    const outlet = await myOutlet(req, req.query.outletId);
    const cfgs = await PosConfig.find({ userId: req.auth.userId, siRooOutletId: outlet._id }).select('_id label posName locationName').lean();
    const ids = cfgs.map(c => c._id);
    const [menu, un, maps, rec, sold] = ids.length ? await Promise.all([
      PosMenuItem.find({ posConfigId: { $in: ids }, kind: 'item', ignored: { $ne: true } }).select('posConfigId posItemId name variation').lean()
        .then(rows => rows.map(r => ({ posConfigId: r.posConfigId, posItemId: r.posItemId, posItemName: r.variation ? `${r.name} (${r.variation})` : r.name }))),
      PosUnmapped.find({ posConfigId: { $in: ids }, kind: 'item' }).select('posConfigId posItemId posItemName').lean(),
      MenuMapping.find({ posConfigId: { $in: ids }, kind: 'item' }).select('posConfigId posItemId posItemName').lean(),
      PosRecipe.find({ posConfigId: { $in: ids } }).select('posConfigId posItemId posItemName').lean(),
      PosSale.find({ posConfigId: { $in: ids }, kind: 'item', soldAt: { $gte: new Date(Date.now() - 90 * 86400000) } })
        .select('posConfigId posItemId posItemName').sort({ soldAt: -1 }).limit(5000).lean()
        .then(rows => rows.map(r => ({ _id: { c: r.posConfigId, i: r.posItemId }, name: r.posItemName }))).catch(() => []),
    ]) : [[], [], [], [], []];
    const items = new Map();
    const add = (c, i, n) => { if (!i) return; const k = `${c}|${i}`; if (!items.has(k)) items.set(k, { posConfigId: String(c), posItemId: String(i), posItemName: n || String(i) }); };
    for (const x of [...menu, ...rec, ...maps, ...un]) add(x.posConfigId, x.posItemId, x.posItemName);
    for (const x of sold) add(x._id.c, x._id.i, x.name);
    const label = Object.fromEntries(cfgs.map(c => [String(c._id), c.label || (c.posName === 'upload' ? `Sales upload — ${c.locationName}` : c.posName)]));
    res.json([...items.values()].map(x => ({ ...x, connection: label[x.posConfigId] || '' })).sort((a, b) => a.posItemName.localeCompare(b.posItemName)));
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.post('/api/cocktails', ...cocktailAccess, async (req, res) => {
  try {
    const outlet = await myOutlet(req, req.body.outletId);
    const clean = await cleanDrinkBody(req.auth.userId, outlet._id, req.body, null);
    const d = await DrinkRecipe.create({ userId: req.auth.userId, outletId: outlet._id, ...clean, source: 'manual' });
    await afterDrinkSaved(d);
    res.json((await drinkOut([d]))[0]);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.put('/api/cocktails/:id', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const d = await DrinkRecipe.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!d) return res.status(404).json({ error: 'Recipe not found' });
    if (!canUseOutlet(req, d.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
    Object.assign(d, await cleanDrinkBody(req.auth.userId, d.outletId, req.body, d));
    if (req.body.active !== undefined) d.active = Boolean(req.body.active);
    await d.save();
    await afterDrinkSaved(d);
    if (d.source === 'petpooja') for (const ing of d.ingredients) if (ing.rawKey) await refreshDrinksForRawKey(d.userId, ing.rawKey).catch(() => {});
    res.json((await drinkOut([await DrinkRecipe.findById(d._id)]))[0]);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.delete('/api/cocktails/:id', authMiddleware, subscriptionCheck, requireSection('prebatch'), async (req, res) => {
  try {
    const d = await DrinkRecipe.findOne({ _id: req.params.id, userId: req.auth.userId });
    if (!d) return res.status(404).json({ error: 'Recipe not found' });
    if (!canUseOutlet(req, d.outletId)) return res.status(403).json({ error: 'You do not have access to this outlet' });
    await DrinkRecipe.deleteOne({ _id: d._id });
    res.json({ ok: true });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// Copy Petpooja recipes (PosRecipe) into the outlet's Cocktail / Mocktail section
async function importPosRecipes(userId, outletId, posRecipes) {
  let added = 0, updated = 0, needsLink = 0;
  for (const pr of posRecipes) {
    const ingredients = await drinkIngredientsFromPos(userId, pr);
    needsLink += ingredients.filter(i => i.needsLink).length;
    const item = { posConfigId: pr.posConfigId, posItemId: pr.posItemId, posItemName: pr.posItemName };
    let d = await DrinkRecipe.findOne({ userId, outletId, source: 'petpooja', posRecipeId: pr._id })
      // a recipe made in SIROO with the same name becomes the Petpooja one (Petpooja wins)
      || await DrinkRecipe.findOne({ userId, outletId, name: exactCi(pr.posItemName || pr.posItemId) });
    if (d) { d.ingredients = ingredients; d.name = pr.posItemName || d.name; d.posVersion = pr.version; d.syncedAt = new Date();
             d.source = 'petpooja'; d.posRecipeId = pr._id; updated++; }
    else {
      d = new DrinkRecipe({ userId, outletId, name: pr.posItemName || pr.posItemId, kind: drinkKindFor(pr, ingredients),
        ingredients, posItems: [item], source: 'petpooja', posRecipeId: pr._id, posVersion: pr.version, syncedAt: new Date() });
      added++;
    }
    if (!d.posItems.some(x => String(x.posConfigId) === String(item.posConfigId) && x.posItemId === item.posItemId)) d.posItems.push(item);
    await d.save();
  }
  return { ok: true, added, updated, needsLink,
    message: `${added} recipe(s) imported, ${updated} updated${needsLink ? ` · ${needsLink} ingredient(s) still need a SIROO bottle` : ''}` };
}

app.post('/api/cocktails/import-petpooja', ...cocktailAccess, async (req, res) => {
  try {
    const outlet = await myOutlet(req, req.body.outletId);
    const cfgs = await PosConfig.find({ userId: req.auth.userId, siRooOutletId: outlet._id, posName: { $ne: 'upload' } }).lean();
    if (!cfgs.length) return res.status(400).json({ error: `${outlet.name} has no POS connection` });
    const posRecipes = await PosRecipe.find({ posConfigId: { $in: cfgs.map(c => c._id) } });
    if (!posRecipes.length) return res.status(400).json({ error: 'No recipes from the POS yet. SIROO learns them from the POS after a drink is sold and the sync has run (every 5 minutes, or "Sync now" in admin).' });
    res.json(await importPosRecipes(req.auth.userId, outlet._id, posRecipes));
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// Admin: import one recipe (recipeId) or all of a connection's recipes into the customer's Cocktail / Mocktail section
app.post('/api/admin/pos/recipes/import', adminMiddleware, async (req, res) => {
  try {
    const userId = await fromAdmin(req);
    const cfg = await PosConfig.findOne({ _id: req.body.posConfigId, userId }).lean();
    if (!cfg) return res.status(404).json({ error: 'Connection not found' });
    if (!cfg.siRooOutletId) return res.status(400).json({ error: 'This connection has no SIROO outlet' });
    const filter = { posConfigId: cfg._id };
    if (req.body.recipeId) filter._id = req.body.recipeId;
    const posRecipes = await PosRecipe.find(filter);
    if (!posRecipes.length) return res.status(400).json({ error: req.body.recipeId ? 'Recipe not found' : 'No recipes from the POS yet — run a sync after the first bills.' });
    res.json(await importPosRecipes(userId, cfg.siRooOutletId, posRecipes));
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// ─── Fallbacks ───────────────────────────────────────────────────────────────
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => {
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON' });
  if (err?.type === 'entity.too.large')    return res.status(413).json({ error: 'Request is too large' });
  if (res.headersSent) return;
  if (err?.name === 'CastError') return res.status(400).json({ error: `Invalid ${err.path === '_id' ? 'id' : err.path}` });
  console.error('[error]', err);
  res.status(err?.status || 500).json({ error: IS_PROD ? 'Something went wrong' : (err?.message || 'Server error') });
});

// ─── Start ───────────────────────────────────────────────────────────────────
mongoose.set('autoIndex', false);
mongoose.connect(MONGO_URI)
  .then(async () => {
    console.log('MongoDB connected:', MONGO_URI_SAFE);
    // Old leftover indexes are dropped; the ones SIROO uses (KEEP_INDEXES) are
    // kept, so a restart doesn't rebuild them (slow on a big database).
    const KEEP_INDEXES = new Set(['stock_unique', 'barcode_unique', 'email_unique', 'inv_lookup', 'inv_by_date', 'inv_by_type',
      'hist_by_date', 'hist_by_action', 'hist_by_product', 'up_by_user', 'up_by_master', 'outlet_by_user', 'stock_by_user_product', 'subuser_by_user', 'support_login_unique']);
    const collectionsToClear = ['userproducts', 'masterbottles', 'outlets', 'stocks', 'users', 'subusers', 'histories', 'inventorylogs'];
    for (const col of collectionsToClear) {
      try {
        const indexes = await mongoose.connection.collection(col).indexes();
        for (const idx of indexes) {
          if (idx.name === '_id_' || KEEP_INDEXES.has(idx.name)) continue;
          try {
            await mongoose.connection.collection(col).dropIndex(idx.name);
            console.log('Dropped stale index:', idx.name, 'on', col);
          } catch (e) {}
        }
      } catch (e) {}
    }
    try { await mongoose.connection.collection('stocks').createIndex({ userId: 1, outletId: 1, locationId: 1, productId: 1 }, { unique: true, name: 'stock_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('masterbottles').createIndex({ barcode: 1 }, { unique: true, name: 'barcode_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('users').createIndex({ email: 1 }, { unique: true, name: 'email_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('kegs').createIndex({ userId: 1, outletId: 1, kegTag: 1 }, { unique: true, name: 'keg_tag_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('draftbeers').createIndex({ userId: 1, name: 1 }, { unique: true, name: 'draftbeer_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('menumappings').createIndex({ posConfigId: 1, kind: 1, posItemId: 1 }, { unique: true, name: 'pos_mapping_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('posunmappeds').createIndex({ posConfigId: 1, kind: 1, posItemId: 1 }, { unique: true, name: 'pos_unmapped_unique' }); } catch(e) {}
    try { await mongoose.connection.collection('possales').createIndex({ posConfigId: 1, posOrderId: 1, kind: 1, posItemId: 1, lineIndex: 1 }, { unique: true, name: 'pos_sale_unique' }); } catch(e) {}
    // Lookup indexes for reports and count-time POS comparison (autoIndex is off)
    const ensure = (col, keys, name) => mongoose.connection.collection(col).createIndex(keys, { name }).catch(() => {});
    await ensure('inventorylogs',  { userId: 1, outletId: 1, locationId: 1, productId: 1, type: 1, at: -1 }, 'inv_lookup');
    await ensure('inventorylogs',  { userId: 1, at: -1 }, 'inv_by_date');
    await ensure('inventorylogs',  { userId: 1, type: 1, at: -1 }, 'inv_by_type');
    await ensure('histories',      { userId: 1, at: -1 }, 'hist_by_date');
    await ensure('histories',      { userId: 1, action: 1, at: -1 }, 'hist_by_action');
    await ensure('histories',      { userId: 1, productId: 1, at: -1 }, 'hist_by_product');
    await ensure('userproducts',   { userId: 1 }, 'up_by_user');
    await ensure('userproducts',   { masterBottleId: 1 }, 'up_by_master');
    await ensure('outlets',        { userId: 1 }, 'outlet_by_user');
    await ensure('stocks',         { userId: 1, productId: 1, outletId: 1 }, 'stock_by_user_product');
    await ensure('subusers',       { userId: 1 }, 'subuser_by_user');
    await ensure('possales',       { posConfigId: 1, soldAt: -1 }, 'pos_sale_by_config_date');
    await ensure('posinvdocs',     { posConfigId: 1, kind: 1, docId: 1 }, 'pos_invdoc_lookup');
    await ensure('posinvdocs',     { userId: 1, kind: 1, poId: 1 }, 'pos_invdoc_by_po');
    await ensure('salesuploads',   { posConfigId: 1, kind: 1, date: -1 }, 'sales_upload_lookup');
    await ensure('posrecipes',     { posConfigId: 1, posItemId: 1 }, 'pos_recipe_lookup');
    await ensure('posrawmaterials',{ userId: 1, key: 1 }, 'pos_rawmat_lookup');
    await ensure('possales',       { userId: 1, soldAt: -1 }, 'pos_sale_by_date');
    await ensure('possales',       { posConfigId: 1, posOrderId: 1 }, 'pos_sale_by_order');
    await ensure('possettlements', { userId: 1, reason: 1, periodTo: -1 }, 'settle_by_date');
    await ensure('possettlements', { userId: 1, productId: 1, locationId: 1, periodTo: -1 }, 'settle_lookup');
    await ensure('posstocks',      { userId: 1, outletId: 1, locationId: 1, productId: 1 }, 'mirror_lookup');
    await ensure('pbcountlogs',    { userId: 1, recipeId: 1, locationId: 1, at: -1 }, 'pb_count_lookup');
    await ensure('keglogs',        { userId: 1, kegId: 1, at: -1 }, 'keg_log_lookup');
    // Update 24
    const unique = (col, keys, name, extra = {}) => mongoose.connection.collection(col).createIndex(keys, { name, unique: true, ...extra }).catch(e => console.error('[index]', name, e.message));
    await unique('users',          { 'support.loginId': 1 }, 'support_login_unique', { partialFilterExpression: { 'support.loginId': { $type: 'string' } } });
    await unique('posmenuitems',   { posConfigId: 1, kind: 1, posItemId: 1 }, 'pos_menu_unique');
    await ensure('posmenuitems',   { posConfigId: 1, nameKey: 1 }, 'pos_menu_by_name');
    await ensure('posconfigs',     { staticToken: 1 }, 'pos_cfg_by_token');
    await ensure('posconfigs',     { userId: 1 }, 'pos_cfg_by_user');
    await ensure('poswebhooklogs', { posConfigId: 1, at: -1 }, 'pos_log_by_config');
    await ensure('poswebhooklogs', { userId: 1, at: -1 }, 'pos_log_by_user');
    await ensure('poswebhooklogs', { userId: 1, held: 1 }, 'pos_log_held');
    await ensure('poswebhooklogs', { posConfigId: 1, orderId: 1 }, 'pos_log_by_order');
    await ensure('possales',       { posConfigId: 1, mapped: 1, soldAt: 1 }, 'pos_sale_waiting');
    await ensure('possales',       { userId: 1, 'recipeParts.pbRecipeId': 1, locationId: 1 }, 'pos_sale_by_batch');
    await ensure('possales',       { userId: 1, 'recipeParts.kegBeerId': 1, locationId: 1 }, 'pos_sale_by_keg');
    await ensure('drinkrecipes',   { 'posItems.posConfigId': 1, 'posItems.posItemId': 1 }, 'drink_by_item');
    await ensure('drinkrecipes',   { userId: 1, outletId: 1 }, 'drink_by_outlet');
    await ensure('supportlogs',    { userId: 1, at: -1 }, 'support_log_by_user');
    await ensure('posunmappeds',   { userId: 1 }, 'pos_unmapped_by_user');
    // Liqueur categories made before the per-brand density flag existed
    await SpiritCategory.updateMany({ name: /liqu?eur/i, perBrandDensity: { $exists: false } }, { $set: { perBrandDensity: true } }).catch(() => {});
    // POS connections made before webhook keys existed get one now. Their
    // webhook URL (shown in the admin panel) changes — give Petpooja the new one.
    for (const c of await PosConfig.find({ $or: [{ webhookKey: { $exists: false } }, { webhookKey: null }, { webhookKey: '' }] })) {
      await PosConfig.updateOne({ _id: c._id, $or: [{ webhookKey: { $exists: false } }, { webhookKey: null }, { webhookKey: '' }] },
                                { $set: { webhookKey: newWebhookKey() } });
      console.log('[security] webhook key added to POS connection', String(c._id));
    }
    await loadPosAdapters();
    await seedPbIngredients();
    await seedScmItems();
    await seedSpiritCategories();
    beerAndCorrectionFixes().catch(e => console.error('[24.13] beer / corrections', e.message));
    removeSampleBottles().catch(() => {});   // the old built-in samples kept coming back after a delete
    setTimeout(() => catchUpProductsWithMasters().catch(e => console.error('[master sync]', e.message)), 8000);
    try { await mongoose.connection.collection('bottlephotos').createIndex({ masterBottleId: 1 }, { unique: true, name: 'bottle_photo_unique' }); } catch (e) {}
    await movePhotosOut().catch(e => console.error('[photos] move failed:', e.message));
    app.listen(PORT, () => console.log(`SIROO backend running on port ${PORT}${IS_PROD ? ' (production)' : ''}`));
  })
  .catch(err => {
    console.error('MongoDB connection failed:', err.message);
    console.log('Starting without MongoDB (in-memory fallback not available — please start MongoDB)');
    process.exit(1);
  });
