// Coffee Beats <-> Counterpoint bridge (Cloudflare Worker)
//   POST /webhook  signed Counterpoint events  -> Firestore
//   POST /push     ops site (Firebase ID token, owner/manager) -> Counterpoint
//   POST /sync     owner-triggered full pull (same job as the 5-minute cron)
//   register.opened / register.closed webhooks + 5-minute poll -> counterpoint_registers
//   shift.clocked_in / clocked_out / recorded webhooks + 5-minute poll -> counterpoint_timeclock
// Firestore collections written: counterpoint_sales, counterpoint_products,
// counterpoint_stock, counterpoint_locations, counterpoint_registers, counterpoint_timeclock, counterpoint_log

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uJson = (o) => b64u(enc.encode(JSON.stringify(o)));

// ── Counterpoint ───────────────────────────────────────────
// `key` defaults to the read key; writes pass env.COUNTERPOINT_WRITE_KEY so the 5-minute sync never holds write access.
async function cp(env, path, init = {}, key = env.COUNTERPOINT_API_KEY) {
  const res = await fetch(env.COUNTERPOINT_BASE + path, {
    ...init,
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json', ...(init.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Counterpoint ${res.status} ${path}: ${JSON.stringify(body).slice(0, 300)}`);
  return body;
}
const listOf = (b) => (Array.isArray(b) ? b : b.data || b.items || b.products || b.sales || b.locations || b.inventory || b.levels || []);

async function verifyWebhook(env, req, raw) {
  const sig = req.headers.get('x-counterpoint-signature') || '';
  const parts = Object.fromEntries(sig.split(',').map((p) => p.trim().split('=')));
  const t = Number(parts.t);
  if (!t || !parts.v1 || Math.abs(Date.now() / 1000 - t) > 300) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(env.COUNTERPOINT_WHSEC), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = hex(await crypto.subtle.sign('HMAC', key, enc.encode(`${t}.${raw}`)));
  if (mac.length !== parts.v1.length) return false;
  let diff = 0;
  for (let i = 0; i < mac.length; i++) diff |= mac.charCodeAt(i) ^ parts.v1.charCodeAt(i);
  return diff === 0;
}

// ── Firestore (REST, service-account auth) ─────────────────
let tokenCache = { value: null, exp: 0 };
async function gToken(env) {
  if (tokenCache.value && Date.now() < tokenCache.exp) return tokenCache.value;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  const now = Math.floor(Date.now() / 1000);
  const head = b64uJson({ alg: 'RS256', typ: 'JWT' });
  const claim = b64uJson({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const pem = sa.private_key.replace(/-----[^-]+-----|\s/g, '');
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = b64u(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(`${head}.${claim}`)));
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${head}.${claim}.${sig}` }),
  });
  const j = await res.json();
  if (!j.access_token) throw new Error('Google auth failed: ' + JSON.stringify(j));
  tokenCache = { value: j.access_token, exp: Date.now() + 50 * 60 * 1000 };
  return j.access_token;
}

function fsVal(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(fsVal) } };
  return { mapValue: { fields: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fsVal(x)])) } };
}

// Upsert docs [{col, id, data}] in batches of 400
async function fsWrite(env, docs) {
  if (!docs.length) return;
  const token = await gToken(env);
  const base = `projects/${env.FIREBASE_PROJECT}/databases/(default)/documents`;
  for (let i = 0; i < docs.length; i += 400) {
    const writes = docs.slice(i, i + 400).map((d) => {
      const data = { ...d.data, synced_at: new Date().toISOString() };
      const w = { update: { name: `${base}/${d.col}/${encodeURIComponent(d.id)}`, fields: fsVal(data).mapValue.fields } };
      // merge: only touch the fields we send, so e.g. the list endpoint (no item lines) never wipes lines saved earlier
      if (d.merge) w.updateMask = { fieldPaths: Object.keys(data).map((k) => '`' + k + '`') };
      return w;
    });
    const res = await fetch(`https://firestore.googleapis.com/v1/${base}:commit`, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ writes }),
    });
    if (!res.ok) throw new Error('Firestore write failed: ' + (await res.text()).slice(0, 300));
  }
}

// ── Mapping Counterpoint -> Firestore docs ─────────────────
const saleDoc = (s) => ({ col: 'counterpoint_sales', id: String(s.id), data: { ...s, id: String(s.id) }, merge: true });
const productDoc = (p) => ({ col: 'counterpoint_products', id: String(p.id), data: p });

// ids (newest first) whose Firestore sale doc is missing, has no `lines`, or was saved before lines carried `addons` (addons_v)
async function salesMissingLines(env, ids) {
  if (!ids.length) return [];
  const token = await gToken(env);
  const base = `projects/${env.FIREBASE_PROJECT}/databases/(default)/documents`;
  const out = [];
  for (let i = 0; i < ids.length; i += 200) {
    const chunk = ids.slice(i, i + 200);
    const res = await fetch(`https://firestore.googleapis.com/v1/${base}:batchGet`, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ documents: chunk.map((id) => `${base}/counterpoint_sales/${encodeURIComponent(id)}`), mask: { fieldPaths: ['lines', 'addons_v'] } }),
    });
    if (!res.ok) throw new Error('Firestore read failed: ' + (await res.text()).slice(0, 300));
    const rows = await res.json();
    rows.forEach((r) => {
      const name = (r.found && r.found.name) || r.missing;
      const id = decodeURIComponent(String(name).split('/').pop());
      if (r.missing || !(r.found.fields && r.found.fields.lines && r.found.fields.addons_v)) out.push(id);
    });
  }
  const order = new Map(ids.map((id, i) => [id, i]));
  return out.sort((a, b) => order.get(a) - order.get(b));
}

// Read one Firestore doc as a plain object of its string fields (or null)
async function fsGetDoc(env, col, id) {
  const token = await gToken(env);
  const res = await fetch(`https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT}/databases/(default)/documents/${col}/${encodeURIComponent(id)}`, {
    headers: { Authorization: 'Bearer ' + token },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('Firestore read failed: ' + (await res.text()).slice(0, 300));
  const f = (await res.json()).fields || {};
  return Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.stringValue ?? v.integerValue ?? null]));
}

// Every sale since `since` (or all of them), following nextCursor. Capped so a run stays inside Worker limits.
const MAX_SALE_PAGES = 10;
async function fetchSales(env, since) {
  const out = [];
  let cursor = null, truncated = false;
  for (let page = 0; page < MAX_SALE_PAGES; page++) {
    const q = new URLSearchParams({ paginate: 'true', limit: '200' });
    if (since) q.set('since', since);
    if (cursor) q.set('cursor', cursor);
    const b = await cp(env, '/sales?' + q);
    const d = Array.isArray(b) ? b : b.sales ? b : b.data !== undefined ? b.data : b;
    out.push(...(Array.isArray(d) ? d : d.sales || []));
    cursor = Array.isArray(d) ? null : d.nextCursor || null;
    if (!cursor) return { sales: out, truncated: false };
  }
  return { sales: out, truncated: true };
}

// Register (till / cash drawer) sessions: opening float, expected vs counted cash, pay-ins/outs,
// per-method takings. Needs a key with scope registers:read — COUNTERPOINT_REGISTERS_KEY if set,
// otherwise the main read key. Bookmark: counterpoint_log/last_register_sync (1 h overlap);
// first run reads the last 14 days. Never throws — a missing scope is logged, sales sync goes on.
async function pullRegisters(env, full) {
  const key = env.COUNTERPOINT_REGISTERS_KEY || env.COUNTERPOINT_API_KEY;
  const last = full ? null : await fsGetDoc(env, 'counterpoint_log', 'last_register_sync').catch(() => null);
  const startedAt = new Date().toISOString();
  const base = new URLSearchParams({ limit: '100' });
  if (last && last.at) base.set('updatedSince', new Date(Date.parse(last.at) - 3600e3).toISOString());
  else base.set('from', new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10));
  const docs = [];
  let cursor = null, pages = 0, error = null;
  try {
    do {
      const q = new URLSearchParams(base);
      if (cursor) q.set('cursor', cursor);
      const b = await cp(env, '/register-sessions?' + q, {}, key);
      const d = b.data !== undefined ? b.data : b;
      (d.sessions || []).forEach((s) => docs.push({ col: 'counterpoint_registers', id: String(s.id), data: s }));
      cursor = d.nextCursor || null;
    } while (cursor && ++pages < 20);
  } catch (e) { error = String(e.message || e).slice(0, 300); }
  if (docs.length) await fsWrite(env, docs);
  const log = { sessions_seen: docs.length, error };
  if (!error && !cursor) log.at = startedAt;   // only advance when every page was read
  await fsWrite(env, [{ col: 'counterpoint_log', id: 'last_register_sync', data: log, merge: true }]);
  return docs.length;
}

// Time clock (till PIN clock-in/out): staffName, employeeCode, locationId, clockIn/clockOut, localDate,
// localClockIn/Out, minutes, source, autoClosed. Ops scores lateness against the weekly roster from these.
// Needs scope timeclock:read — tries COUNTERPOINT_TIMECLOCK_KEY, then the registers key, then the main key
// (first one that is not refused). Bookmark: counterpoint_log/last_timeclock_sync (1 h overlap); first run
// reads the last 14 days. Never throws.
async function pullTimeClock(env, full) {
  const keys = [env.COUNTERPOINT_TIMECLOCK_KEY, env.COUNTERPOINT_REGISTERS_KEY, env.COUNTERPOINT_API_KEY].filter(Boolean);
  const last = full ? null : await fsGetDoc(env, 'counterpoint_log', 'last_timeclock_sync').catch(() => null);
  const startedAt = new Date().toISOString();
  const base = new URLSearchParams({ limit: '100' });
  if (last && last.at) base.set('updatedSince', new Date(Date.parse(last.at) - 3600e3).toISOString());
  else base.set('from', new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10));
  let docs = [], cursor = null, error = null, keyIdx = 0;
  for (; keyIdx < keys.length; keyIdx++) {
    docs = []; cursor = null; error = null;
    let pages = 0;
    try {
      do {
        const q = new URLSearchParams(base);
        if (cursor) q.set('cursor', cursor);
        const b = await cp(env, '/time-clock/entries?' + q, {}, keys[keyIdx]);
        const d = b.data !== undefined ? b.data : b;
        const list = Array.isArray(d) ? d : d.entries || d.items || [];
        list.forEach((e) => docs.push({ col: 'counterpoint_timeclock', id: String(e.id), data: { ...e, id: String(e.id) } }));
        cursor = Array.isArray(d) ? null : d.nextCursor || null;
      } while (cursor && ++pages < 20);
      break;
    } catch (e) {
      error = String(e.message || e).slice(0, 300);
      if (!/ 40[13] /.test(error)) break;   // only a refused key moves on to the next key
    }
  }
  if (docs.length) await fsWrite(env, docs);
  const log = { entries_seen: docs.length, error, key: error ? null : ['timeclock', 'registers', 'main'][keyIdx] || null };
  if (!error && !cursor) log.at = startedAt;   // only advance when every page was read
  await fsWrite(env, [{ col: 'counterpoint_log', id: 'last_timeclock_sync', data: log, merge: true }]);
  return docs.length;
}

// full = manual "Sync now": walk the whole sales history. Otherwise (5-minute cron) only what is new
// since the last complete sync, with an hour of overlap so nothing at the boundary is missed.
async function pullAll(env, full) {
  const docs = [];
  const last = full ? null : await fsGetDoc(env, 'counterpoint_log', 'last_sync').catch(() => null);
  const since = last && last.at ? new Date(Date.parse(last.at) - 3600e3).toISOString() : null;
  const [salesRes, products, locations] = await Promise.all([
    fetchSales(env, since), cp(env, '/products?view=catalog'), cp(env, '/locations'),
  ]);
  const saleList = salesRes.sales;
  saleList.forEach((s) => docs.push(saleDoc(s)));
  // The sales LIST has no item lines (only GET /sales/:id does), and stock deduction in the ops app needs them.
  // Fetch the detail for sales whose Firestore doc still has no lines (newest first, capped for the subrequest limit).
  const missing = await salesMissingLines(env, saleList.map((s) => String(s.id)));
  const byId = Object.fromEntries(saleList.map((s) => [String(s.id), s]));
  for (const id of missing.slice(0, 40)) {
    try {
      const d = await cp(env, `/sales/${id}`);
      const full = d.data || d;
      if (full && Array.isArray(full.lines)) docs.push(saleDoc({ ...byId[id], ...full, addons_v: 1 }));
    } catch (e) { /* retried on the next run */ }
  }
  listOf(products).forEach((p) => docs.push(productDoc(p)));
  const locs = listOf(locations);
  locs.forEach((l) => docs.push({ col: 'counterpoint_locations', id: String(l.id), data: l }));
  // Note: recipes (recipeNeeds) are NOT available to this API key on any endpoint (probed 2026-11-16), so ops carries a
  // built-in recipe snapshot (CP_RECIPE_SNAPSHOT in index.html). Stock docs are merged so any recipe already stored survives.
  for (const l of locs) {
    const inv = listOf(await cp(env, `/inventory?locationId=${l.id}`));
    // merge: true so a run never wipes fields (e.g. a recipe) already stored on the doc
    inv.forEach((r) => docs.push({ col: 'counterpoint_stock', id: `${l.id}_${r.sku || r.productId || r.id}`, data: { ...r, locationId: l.id }, merge: true }));
  }
  await fsWrite(env, docs);
  // only move the "since" bookmark when every page was read, otherwise the next run re-reads from the old one
  const log = { counts: docs.length, sales_seen: saleList.length, sales_truncated: salesRes.truncated };
  if (!salesRes.truncated) log.at = new Date().toISOString();
  await fsWrite(env, [{ col: 'counterpoint_log', id: 'last_sync', data: log, merge: true }]);
  const regs = await pullRegisters(env, full).catch(() => 0);
  const clocks = await pullTimeClock(env, full).catch(() => 0);
  return docs.length + regs + clocks;
}

async function handleEvent(env, evt) {
  const { event, data } = evt;
  if (event === 'sale.created' || event === 'refund.created') return fsWrite(env, [saleDoc({ ...data, kind: event })]);
  if (event === 'register.opened' || event === 'register.closed') return fsWrite(env, [{ col: 'counterpoint_registers', id: String(data.id), data }]);
  if (event.startsWith('shift.') && data && data.id != null) return fsWrite(env, [{ col: 'counterpoint_timeclock', id: String(data.id), data: { ...data, id: String(data.id) } }]);
  if (event.startsWith('product.')) return fsWrite(env, [productDoc({ ...data, archived: event === 'product.deleted' || !!data.archived })]);
  if (event === 'inventory.adjusted') return fsWrite(env, [{ col: 'counterpoint_stock', id: `${data.locationId}_${data.sku || data.productId}`, data }]);
  return fsWrite(env, [{ col: 'counterpoint_log', id: `evt_${Date.now()}`, data: { event, data } }]);
}

// ── Firebase ID-token check for calls from the ops site ────
let jwks = { keys: [], exp: 0 };
async function verifyFirebaseUser(env, req) {
  const tok = (req.headers.get('Authorization') || '').replace(/^Bearer /, '');
  const [h, p, s] = tok.split('.');
  if (!s) return null;
  if (Date.now() > jwks.exp) {
    const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
    jwks = { keys: (await r.json()).keys, exp: Date.now() + 3600e3 };
  }
  const header = JSON.parse(atob(h.replace(/-/g, '+').replace(/_/g, '/')));
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const sig = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, enc.encode(`${h}.${p}`)))) return null;
  const claims = JSON.parse(atob(p.replace(/-/g, '+').replace(/_/g, '/')));
  if (claims.aud !== env.FIREBASE_PROJECT || claims.exp < Date.now() / 1000) return null;
  return claims;
}

// ── Router ─────────────────────────────────────────────────
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = req.headers.get('Origin') || '';
    const cors = {
      'Access-Control-Allow-Origin': env.ALLOWED_ORIGINS.split(',').includes(origin) ? origin : '',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
    };
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', ...cors } });
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });

    try {
      if (url.pathname === '/webhook' && req.method === 'POST') {
        const raw = await req.text();
        if (!(await verifyWebhook(env, req, raw))) return json({ error: 'bad signature' }, 401);
        await handleEvent(env, JSON.parse(raw));
        return json({ ok: true });
      }

      if (url.pathname === '/sync' || url.pathname === '/push') {
        const user = await verifyFirebaseUser(env, req);
        const allowed = ['owner', 'manager', 'accountant', 'head_barista'];
        if (!user || !allowed.includes(user.role)) return json({ error: 'not allowed' }, 403);
        if (url.pathname === '/sync' && user.role === 'head_barista') return json({ error: 'not allowed' }, 403);
        if (url.pathname === '/sync') return json({ ok: true, docs: await pullAll(env, true) });

        // /push  { type: 'product'|'customer'|'sale', payload: {...} }
        const { type, payload } = await req.json();
        // Managers and accountants may only RECEIVE stock (a purchase); every other write is owner-only.
        const receiveOnly = type === 'adjust' && user.role !== 'owner' && user.role !== 'head_barista' && payload && payload.reasonCode === 'RECEIVE' && Number(payload.delta) > 0;
        // Event stock usage (events sold without the till): a negative DAMAGE adjustment keyed 'cb-ev-…' is allowed for managers/accountants too.
        const eventUse = type === 'adjust' && user.role !== 'owner' && payload && payload.reasonCode === 'DAMAGE' && Number(payload.delta) < 0 && String(payload.idempotencyKey || '').startsWith('cb-ev-');
        if (user.role !== 'owner' && type !== 'reasons' && !receiveOnly && !eventUse) return json({ error: 'only the owner can write to Counterpoint' }, 403);

        // reasons: list the shop's stock-adjustment reason codes (read-only call)
        if (type === 'reasons') return json({ ok: true, result: await cp(env, '/inventory/adjustment-reasons') });

        // adjust: { sku, locationId, delta, reasonCode, unit?: 'base'|'purchase', idempotencyKey? }
        // delta is added to Counterpoint's on-hand (use a negative number to remove stock).
        if (type === 'adjust') {
          if (!env.COUNTERPOINT_WRITE_KEY) return json({ error: 'write key not configured' }, 500);
          const { idempotencyKey, ...body } = payload || {};
          if (!body.sku || !body.locationId || typeof body.delta !== 'number' || !body.reasonCode) return json({ error: 'sku, locationId, delta (number) and reasonCode are required' }, 400);
          const init = { method: 'POST', body: JSON.stringify(body) };
          if (idempotencyKey) init.headers = { 'Idempotency-Key': String(idempotencyKey).slice(0, 500) };
          let result, err = null;
          try { result = await cp(env, '/inventory/adjust', init, env.COUNTERPOINT_WRITE_KEY); } catch (e) { err = String(e.message || e); }
          await fsWrite(env, [{ col: 'counterpoint_log', id: `adjust_${Date.now()}`, data: { type, by: user.email || user.user_id, body, idempotencyKey: idempotencyKey || null, result: result || null, error: err } }]);
          if (err) return json({ error: err }, 502);
          return json({ ok: true, result });
        }

        const path = { product: '/products', customer: '/customers', sale: '/sales' }[type];
        if (!path) return json({ error: 'unknown type' }, 400);
        const result = await cp(env, path, { method: 'POST', body: JSON.stringify(payload) }, type === 'product' ? env.COUNTERPOINT_API_KEY : (env.COUNTERPOINT_WRITE_KEY || env.COUNTERPOINT_API_KEY));   // catalog writes use the main ops key
        await fsWrite(env, [{ col: 'counterpoint_log', id: `push_${Date.now()}`, data: { type, by: user.email || user.user_id, result } }]);
        return json({ ok: true, dryRun: !!result.dryRun, result });
      }
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: String(e.message || e) }, 500);
    }
  },

  async scheduled(_evt, env, ctx) {
    ctx.waitUntil(pullAll(env));
  },
};
