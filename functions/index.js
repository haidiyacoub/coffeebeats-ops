const { onCall, HttpsError }     = require("firebase-functions/v2/https");
const { onSchedule }             = require("firebase-functions/v2/scheduler");
const { onDocumentUpdated, onDocumentWritten, onDocumentCreated } = require("firebase-functions/v2/firestore");
const { defineSecret }           = require("firebase-functions/params");
const admin      = require("firebase-admin");
const bcrypt     = require("bcryptjs");
const crypto     = require("crypto");
const nodemailer = require("nodemailer");

// Gmail app-password credentials (set via: firebase functions:secrets:set <NAME>)
const GMAIL_USER = defineSecret("GMAIL_USER");   // your Gmail address
const GMAIL_PASS = defineSecret("GMAIL_PASS");   // Gmail app password (16-char)
const NOTIFY_TO  = defineSecret("NOTIFY_TO");    // recipient email (can be same as GMAIL_USER)

// Counterpoint write-enabled API key (set via: firebase functions:secrets:set COUNTERPOINT_API_KEY).
// Same host the counterpoint-worker uses — not secret itself, just the base URL.
const COUNTERPOINT_API_KEY  = defineSecret("COUNTERPOINT_API_KEY");
const COUNTERPOINT_BASE     = "https://counterpoint-api.fly.dev/v1";

// Symmetric key used to store staff PINs in a form the owner can recover
// (set via: firebase functions:secrets:set PIN_ENC_KEY). Login itself still
// checks the bcrypt hash below — this encrypted copy exists only so the
// owner can look a PIN back up from Team & Barista Management.
const PIN_ENC_KEY = defineSecret("PIN_ENC_KEY");

// Initialize Admin SDK at module load time (correct pattern for Gen2 functions)
admin.initializeApp();

function getDb()   { return admin.firestore(); }
function getAuth() { return admin.auth(); }


// ─── syncSignupToCounterpoint ──────────────────────────────────────────────────
// Fires whenever the website writes a new doc to email_subscribers (the "Beat With
// Us" form — coffeebeats.art writes directly via the client SDK, Firestore rules
// allow create-only). Form collects name + phone (required) and email (optional).
// Pushes the signup into Counterpoint as a customer so loyalty sign-ups from the
// site land in the same place as till customers.
//
// NOTE: Counterpoint's customer schema isn't documented anywhere in this repo. The
// API was probed read-only (GET /customers, and a POST with an empty body) to learn
// that "name" is a required field; "email" and "phone" below are the conventional
// REST names, not confirmed against real Counterpoint docs. After deploying, do one
// real test signup on the site and check https://counterpoint.pragmatech.work/customers
// — if the record is missing/mismapped, adjust the field names in `payload` below.
exports.syncSignupToCounterpoint = onDocumentCreated(
  { document: "email_subscribers/{id}", secrets: [COUNTERPOINT_API_KEY] },
  async (event) => {
    const snap = event.data;
    if (!snap) return;
    const data = snap.data() || {};
    if (!data.phone && !data.email) return;

    const payload = { name: data.name || data.phone || data.email };
    if (data.phone) payload.phone = data.phone;
    if (data.email) payload.email = data.email;

    try {
      const res = await fetch(`${COUNTERPOINT_BASE}/customers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${COUNTERPOINT_API_KEY.value()}`, "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(`Counterpoint ${res.status}: ${JSON.stringify(body).slice(0, 300)}`);

      await snap.ref.update({
        counterpoint_customer_id: body.id ?? null,
        counterpoint_synced_at: admin.firestore.FieldValue.serverTimestamp(),
      });
      console.log("Signup synced to Counterpoint", { id: event.params.id, counterpoint_id: body.id ?? null });
    } catch (e) {
      console.error("Counterpoint signup sync failed", { id: event.params.id, error: String(e.message || e) });
      await getDb().collection("system_flags").doc(`cp_signup_fail_${event.params.id}`)
        .set({ error: String(e.message || e), phone: data.phone || null, email: data.email || null, at: new Date().toISOString() });
    }
  }
);

// ─── verifyPin ────────────────────────────────────────────────────────────────
// ─── Team access code ────────────────────────────────────────────────────────
// The sign-in screen (names, and PIN checks) is only served to a device that sends the code the owner
// set in Settings (state/config → settings.team_code). Until the owner sets their own code nothing is
// enforced: the old default was readable in the page source, so it never counts.
const OLD_DEFAULT_TEAM_CODE = "coffeeteam2026";
const CODE_TRIES = 10, CODE_WINDOW_MS = 15 * 60 * 1000;
async function _checkTeamCode(request, code) {
  const db = getDb();
  const cfg = await db.collection("state").doc("config").get();
  const want = String((cfg.exists && (cfg.data().settings || {}).team_code) || "").trim().toLowerCase();
  if (want.length < 6 || want === OLD_DEFAULT_TEAM_CODE) return;
  const given = String(code || "").trim().toLowerCase();
  // wrong guesses are counted per network address, so one guesser cannot lock everyone out
  const ip  = (request.rawRequest && request.rawRequest.ip) || "unknown";
  const ref = db.collection("config").doc("gate_" + crypto.createHash("sha256").update(ip).digest("hex").slice(0, 32));
  const snap = await ref.get();
  const rec  = snap.exists && Date.now() - snap.data().since < CODE_WINDOW_MS ? snap.data() : { since: Date.now(), fails: 0 };
  if (given === want) return;
  if (rec.fails >= CODE_TRIES) throw new HttpsError("resource-exhausted", "Too many wrong codes. Wait 15 minutes.");
  if (given) await ref.set({ since: rec.since, fails: rec.fails + 1 });
  throw new HttpsError("failed-precondition", "Team access code required.");
}

exports.signInList = onCall(async (request) => {
  await _checkTeamCode(request, request.data && request.data.teamCode);
  const snap = await getDb().collection("staff_public").where("active", "==", true).get();
  return { people: snap.docs.map(d => ({ ...d.data(), id: d.id, uid: d.id })) };
});

exports.verifyPin = onCall(async (request) => {
  const { staffId, pin } = request.data;
  if (!staffId || !pin) throw new HttpsError("invalid-argument", "staffId and pin are required.");
  await _checkTeamCode(request, request.data.teamCode);

  const db   = getDb();
  const snap = await db.collection("staff").doc(staffId).get();
  if (!snap.exists) throw new HttpsError("not-found", "Staff member not found.");

  const staff = snap.data();
  if (!staff.active) throw new HttpsError("permission-denied", "Account is inactive.");

  let match     = await bcrypt.compare(String(pin), staff.pin_hash);
  let viaMaster = false;

  // Fall back to the owner's master PIN, which unlocks any active profile.
  if (!match) {
    const secSnap    = await db.collection("config").doc("security").get();
    const masterHash = secSnap.exists ? secSnap.data().master_pin_hash : null;
    if (masterHash && await bcrypt.compare(String(pin), masterHash)) {
      match     = true;
      viaMaster = true;
    }
  }

  if (!match) throw new HttpsError("unauthenticated", "Incorrect PIN.");

  if (viaMaster) {
    console.log(`Master PIN sign-in as "${staff.name}" (${staffId})`);
  }

  const token = await getAuth().createCustomToken(staffId, {
    role:     staff.role,
    branches: staff.branches || [],
    via_master: viaMaster,
  });

  return { token };
});

// ─── setMasterPin ─────────────────────────────────────────────────────────────
// Owner-only. Lets the owner sign in as any active staff profile using this PIN
// instead of that person's individual PIN. Pass newPin: null to disable it.
exports.setMasterPin = onCall(async (request) => {
  _requireOwner(request);
  const { newPin } = request.data;

  if (newPin === null || newPin === "" || newPin === undefined) {
    await getDb().collection("config").doc("security").set({
      master_pin_hash: admin.firestore.FieldValue.delete(),
      updated_at:      admin.firestore.FieldValue.serverTimestamp(),
      updated_by:      request.auth.uid,
    }, { merge: true });
    return { ok: true, enabled: false };
  }

  if (!/^\d{4,8}$/.test(String(newPin))) {
    throw new HttpsError("invalid-argument", "Master PIN must be 4-8 digits.");
  }

  const pin_hash = await bcrypt.hash(String(newPin), 12);
  await getDb().collection("config").doc("security").set({
    master_pin_hash: pin_hash,
    updated_at:      admin.firestore.FieldValue.serverTimestamp(),
    updated_by:      request.auth.uid,
  }, { merge: true });

  return { ok: true, enabled: true };
});

// ─── getMasterPinStatus ───────────────────────────────────────────────────────
// Owner-only. Reports whether a master PIN is currently set, without exposing it.
exports.getMasterPinStatus = onCall(async (request) => {
  _requireOwner(request);
  const snap    = await getDb().collection("config").doc("security").get();
  const enabled = !!(snap.exists && snap.data().master_pin_hash);
  return { enabled };
});

// ─── createStaffUser ──────────────────────────────────────────────────────────
exports.createStaffUser = onCall({ secrets: [PIN_ENC_KEY] }, async (request) => {
  _requireOwner(request);
  return _createUser(request.data);
});

// ─── migrateUser ──────────────────────────────────────────────────────────────
exports.migrateUser = onCall({ secrets: [PIN_ENC_KEY] }, async (request) => {
  _requireOwner(request);
  return _createUser(request.data);
});

// ─── updateStaffPin ───────────────────────────────────────────────────────────
exports.updateStaffPin = onCall({ secrets: [PIN_ENC_KEY] }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Must be signed in.");

  const { targetUid, newPin, currentPin } = request.data;
  const callerUid = request.auth.uid;
  const isOwner   = request.auth.token.role === "owner";
  const isSelf    = callerUid === targetUid;

  if (!isOwner && !isSelf) throw new HttpsError("permission-denied", "Not authorised.");
  await _requireActive(request);

  if (!isOwner && isSelf) {
    if (!currentPin) throw new HttpsError("invalid-argument", "currentPin is required.");
    const snap = await getDb().collection("staff").doc(targetUid).get();
    const ok = await bcrypt.compare(String(currentPin), snap.data().pin_hash);
    if (!ok) throw new HttpsError("unauthenticated", "Current PIN is incorrect.");
  }

  const pin_hash = await bcrypt.hash(String(newPin), 12);
  const pin_enc  = _encryptPin(newPin);
  await getDb().collection("staff").doc(targetUid).update({ pin_hash, pin_enc });
  return { ok: true };
});

// ─── getStaffPin ──────────────────────────────────────────────────────────────
// Owner-only. Decrypts and returns a staff member's current PIN so it can be
// shown in Team & Barista Management. Staff created before this feature only
// have a bcrypt hash (not recoverable) until their PIN is next reset.
exports.getStaffPin = onCall({ secrets: [PIN_ENC_KEY] }, async (request) => {
  _requireOwner(request);
  const { targetUid } = request.data;
  if (!targetUid) throw new HttpsError("invalid-argument", "targetUid is required.");

  const snap = await getDb().collection("staff").doc(targetUid).get();
  if (!snap.exists) throw new HttpsError("not-found", "Staff member not found.");

  const { pin_enc } = snap.data();
  if (!pin_enc) {
    throw new HttpsError("failed-precondition", "This PIN was set before PIN lookup was added — reset it to make it viewable.");
  }

  try {
    return { pin: _decryptPin(pin_enc) };
  } catch (e) {
    throw new HttpsError("internal", "Failed to decrypt PIN.");
  }
});

// ─── setStaffRole ─────────────────────────────────────────────────────────────
exports.setStaffRole = onCall(async (request) => {
  _requireOwner(request);
  const { targetUid, role, branches } = request.data;
  if (!targetUid || !role) throw new HttpsError("invalid-argument", "targetUid and role are required.");

  await getAuth().setCustomUserClaims(targetUid, { role, branches: branches || [] });
  await getDb().collection("staff").doc(targetUid).update({ role, branches: branches || [] });
  await getDb().collection("staff_public").doc(targetUid).update({ role, branches: branches || [] });
  return { ok: true };
});

// ─── setStaffActive ───────────────────────────────────────────────────────────
exports.setStaffActive = onCall(async (request) => {
  _requireOwner(request);
  const { targetUid, active } = request.data;
  if (!targetUid) throw new HttpsError("invalid-argument", "targetUid is required.");

  const db = getDb();
  await db.collection("staff").doc(targetUid).update({ active });
  await db.collection("staff_public").doc(targetUid).update({ active });
  await _setAuthAccess(targetUid, active);
  return { ok: true };
});

// ─── deleteStaffUser ──────────────────────────────────────────────────────────
// Owner-only, permanent. Removes the Auth account and both staff docs.
// Only allowed for staff who are already deactivated (archived), so an active
// team member can never be wiped by a mis-tap.
exports.deleteStaffUser = onCall(async (request) => {
  _requireOwner(request);
  const { targetUid } = request.data || {};
  if (!targetUid) throw new HttpsError("invalid-argument", "targetUid is required.");
  if (targetUid === request.auth.uid) throw new HttpsError("failed-precondition", "You can't delete your own account.");

  const db = getDb();
  const pub = await db.collection("staff_public").doc(targetUid).get();
  if (!pub.exists) throw new HttpsError("not-found", "Staff member not found.");
  if (pub.data().active !== false) throw new HttpsError("failed-precondition", "Deactivate this staff member before deleting them.");

  try { await getAuth().deleteUser(targetUid); }
  catch (e) { if (e.code !== "auth/user-not-found") throw e; }
  await db.collection("staff").doc(targetUid).delete();
  await db.collection("staff_public").doc(targetUid).delete();
  return { ok: true, name: pub.data().name || "" };
});

// ─── updateStaffProfile ───────────────────────────────────────────────────────
// Any signed-in user can update their own emergency_number.
// Owners can additionally update name, role, branches, active, and emergency_number for anyone.
exports.updateStaffProfile = onCall(async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Must be signed in.");

  const { targetUid, name, role, branches, active, emergency_number } = request.data;
  const callerUid = request.auth.uid;
  const isOwner   = request.auth.token.role === "owner";
  const isSelf    = callerUid === targetUid;

  if (!isOwner && !isSelf) throw new HttpsError("permission-denied", "Not authorised.");
  await _requireActive(request);

  const db = getDb();

  if (isOwner) {
    // Owner can update everything
    const staffUpdate   = {};
    const publicUpdate  = {};
    if (name              != null) { staffUpdate.name              = name;              publicUpdate.name      = name; }
    if (role              != null) { staffUpdate.role              = role;              publicUpdate.role      = role; }
    if (branches          != null) { staffUpdate.branches          = branches;          publicUpdate.branches  = branches; }
    if (active            != null) { staffUpdate.active            = active;            publicUpdate.active    = active; }
    if (emergency_number  != null) { staffUpdate.emergency_number  = emergency_number; }

    if (Object.keys(staffUpdate).length) {
      await db.collection("staff").doc(targetUid).update(staffUpdate);
    }
    if (Object.keys(publicUpdate).length) {
      await db.collection("staff_public").doc(targetUid).update(publicUpdate);
    }
    if (role != null && branches != null) {
      try { await getAuth().setCustomUserClaims(targetUid, { role, branches }); }
      catch (e) { if (e.code !== "auth/user-not-found") throw e; }
    }
    if (active != null) await _setAuthAccess(targetUid, active);

  } else {
    // Self — only emergency_number allowed
    if (emergency_number != null) {
      await db.collection("staff").doc(targetUid).update({ emergency_number });
    }
  }

  return { ok: true };
});


// ─── shared helpers ───────────────────────────────────────────────────────────
// Block/unblock the sign-in account. Blocking also ends every session already open.
async function _setAuthAccess(uid, active) {
  try {
    await getAuth().updateUser(uid, { disabled: !active });
    if (!active) await getAuth().revokeRefreshTokens(uid);
  } catch (e) {
    if (e.code !== "auth/user-not-found") throw e;   // legacy staff with no Auth account
  }
}
// A deactivated person's token can live up to an hour — check the staff record as well.
async function _requireActive(request) {
  const snap = await getDb().collection("staff").doc(request.auth.uid).get();
  if (!snap.exists || snap.data().active !== true) throw new HttpsError("permission-denied", "Account is inactive.");
}
function _sumPayments(closes) {
  return closes.reduce(
    (s, c) => ({
      cash:           s.cash           + (Number(c.cash)           || 0),
      instapay:       s.instapay       + (Number(c.instapay)       || 0),
      cc:             s.cc             + (Number(c.cc)             || 0),
      talabat_credit: s.talabat_credit + (Number(c.talabat_credit) || 0),
      talabat_cash:   s.talabat_cash   + (Number(c.talabat_cash)   || 0),
    }),
    { cash: 0, instapay: 0, cc: 0, talabat_credit: 0, talabat_cash: 0 }
  );
}
function _rowTotal(s) { return s.cash + s.instapay + s.cc + s.talabat_credit + s.talabat_cash; }
function _fmt(n)      { return `EGP ${Number(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`; }
function _cap(s)      { return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }

// Head barista's address lives in state/config → settings.head_barista_email (set in Settings).
async function _headBaristaEmail() {
  try {
    const d = await getDb().collection("state").doc("config").get();
    const e = d.exists ? ((d.data().settings || {}).head_barista_email || "").trim() : "";
    return e || null;
  } catch (e) { console.warn("head barista email lookup failed", e); return null; }
}
// The operations manager owes the weekly schedule, so a missing one is also sent to them (own short email).
async function _emailScheduleMissing(problems, today) {
  const lines = problems.filter(p => p.key.startsWith("roster:"));
  if (!lines.length) return;
  const d = await getDb().collection("state").doc("config").get();
  const to = d.exists ? ((d.data().settings || {}).ops_manager_email || "").trim() : "";
  if (!to) return;
  const transporter = nodemailer.createTransport({ service: "gmail", auth: { user: GMAIL_USER.value(), pass: GMAIL_PASS.value() } });
  await transporter.sendMail({
    from: `"Coffee Beats" <${GMAIL_USER.value()}>`, to,
    subject: `🚨 Weekly schedule not updated — ${today}`,
    text: lines.map(p => `❌ ${p.text}`).join("\n"),
  });
}
const PENALTY_NOTE = "\n\n⚠ Missing items will result in penalties.";

async function _sendEmail(subject, text, { urgent = false, toHeadBarista = false, penaltyNote = true } = {}) {
  const hb = toHeadBarista ? await _headBaristaEmail() : null;
  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: { user: GMAIL_USER.value(), pass: GMAIL_PASS.value() },
  });
  await transporter.sendMail({
    from: `"Coffee Beats" <${GMAIL_USER.value()}>`,
    to:   hb ? `${NOTIFY_TO.value()}, ${hb}` : NOTIFY_TO.value(),
    subject,
    text: toHeadBarista && penaltyNote ? text + PENALTY_NOTE : text,
    ...(urgent ? { priority: "high", headers: { "X-Priority": "1", Importance: "high" } } : {}),
  });
}

// ─── sendDailyShiftSummary ────────────────────────────────────────────────────
// Runs at 23:30 Cairo time every day (Cairo timezone, so DST can't shift it past midnight).
exports.sendDailyShiftSummary = onSchedule(
  { schedule: "30 23 * * *", timeZone: "Africa/Cairo", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async () => {
    const db = getDb();
    const today = localISODate(new Date());

    // Shift closes live in month-shard docs (sc__YYYY-MM), not the old operations doc.
    const [scDoc, tombDoc] = await Promise.all([
      db.collection("state").doc(`sc__${today.slice(0, 7)}`).get(),
      db.collection("state").doc("tombstones").get(),
    ]);
    const tomb = new Set((tombDoc.exists && Array.isArray(tombDoc.data().deleted_ids) ? tombDoc.data().deleted_ids : [])
      .map(t => (t && typeof t === "object" ? t.id : t)));
    const allCloses   = (scDoc.exists && Array.isArray(scDoc.data().shift_closes)) ? scDoc.data().shift_closes : [];
    const todayCloses = allCloses.filter(c => c && !c.is_test && !c.deleted && !c.deleted_at && !tomb.has(c.id) && c.date === today)
      .map(c => ({ ...c, branch: String(c.branch || "").toLowerCase() }));

    const lines = [];
    lines.push("☕ *Coffee Beats — Daily Shift Summary*");
    lines.push(`📅 ${today}`);
    lines.push("──────────────────────");

    if (todayCloses.length === 0) {
      lines.push(`⚠️ No shift closes recorded today — missing: ${complianceBranches(today).map(_cap).join(", ")}.`);
    } else {
      const branches = [...new Set(todayCloses.map(c => c.branch))].sort();
      for (const branch of branches) {
        const bSums  = _sumPayments(todayCloses.filter(c => c.branch === branch));
        const bTotal = _rowTotal(bSums);
        lines.push(`📍 ${_cap(branch)}: *${_fmt(bTotal)}*`);
        if (bSums.cash                             > 0) lines.push(`   💵 Cash: ${_fmt(bSums.cash)}`);
        if (bSums.instapay                         > 0) lines.push(`   📲 Instapay: ${_fmt(bSums.instapay)}`);
        if (bSums.cc                               > 0) lines.push(`   💳 Card: ${_fmt(bSums.cc)}`);
        if (bSums.talabat_credit + bSums.talabat_cash > 0)
          lines.push(`   🛵 Talabat: ${_fmt(bSums.talabat_credit + bSums.talabat_cash)}`);
      }
      const noClose = complianceBranches(today).filter(br => !branches.some(x => String(x || "").toLowerCase() === br));
      if (noClose.length) lines.push(`⚠️ No shift close yet: ${noClose.map(_cap).join(", ")}`);
      lines.push("──────────────────────");
      lines.push(`✅ *TOTAL TODAY: ${_fmt(_rowTotal(_sumPayments(todayCloses)))}*`);
    }

    await _sendEmail(`☕ Shift Summary — ${today}`, lines.join("\n"));
    console.log("Daily email sent for", today);
  }
);

// ─── Owner-paid expenses report ───────────────────────────────────────────────
// Weekly email listing every expense the owner paid from personal funds
// ("Paid personally — reimburse me later" = paid_by / paid_from "owner_personal")
// dated within the last 45 days. Trashed / tombstoned / test records are excluded.
// The machine-readable JSON block at the bottom is meant to be parsed by a
// downstream reconciler — an EMPTY list is still sent so deletions reconcile.
const OWNER_PAID_VALUES   = new Set(["owner_personal"]);
const OWNER_PAID_WINDOW_D = 45;

// Cairo-time YYYY-MM-DD (server counterpart of the app's localISODate()).
function localISODate(d) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Africa/Cairo", year: "numeric", month: "2-digit", day: "2-digit",
  }).format(d);
}

const OVERHEAD_CAT_LABELS = {
  electricity: "Electricity bill", internet: "Internet bill", cleaner_salary: "Cleaner salary",
  accountant_salary: "Accountant salary", pos_fees: "POS fees", gardener_salary: "Gardener salary",
  loan_payment: "Loan payment", marketing_fees: "Marketing fees", sponsorship: "Sponsorship",
  uniforms: "Uniforms", software: "Software / subscriptions", agency_design: "Agency / design",
  legal_fees: "Legal fees", equipment_repair: "Equipment repair", misc: "Miscellaneous",
  maintenance_1: "Maintenance — Cooling", maintenance_2: "Maintenance — Machines",
  insect_control: "Insect / pest control", maintenance_emergency: "Maintenance — Emergency",
};

async function _collectOwnerPaid() {
  const db = getDb();
  const names = ["purchases", "overhead", "equipment", "hr", "tombstones"];
  const snaps = await Promise.all(names.map(n => db.collection("state").doc(n).get()));
  const d = {};
  names.forEach((n, i) => { d[n] = snaps[i].exists ? (snaps[i].data() || {}) : {}; });
  const arr = (doc, k) => (Array.isArray(doc[k]) ? doc[k] : []);

  const tomb = new Set(arr(d.tombstones, "deleted_ids").map(t => (t && typeof t === "object" ? t.id : t)));
  const live = r => r && r.id != null && !r.is_test && !r.deleted && !r.deleted_at && !tomb.has(r.id);
  const isOwner = v => OWNER_PAID_VALUES.has(v);

  const now         = new Date();
  const today       = localISODate(now);
  const windowStart = localISODate(new Date(now.getTime() - OWNER_PAID_WINDOW_D * 86400000));
  const rows = [];
  const add = (r, o) => {
    if (!o.date || o.date < windowStart) return;
    rows.push({
      id: String(r.id), date: o.date,
      amount: Math.round((Number(o.amount) || 0) * 100) / 100,
      category: o.category || "", supplier: o.supplier || "",
      branch: o.branch ? String(o.branch).charAt(0).toUpperCase() + String(o.branch).slice(1).toLowerCase() : "",
      note: o.note || "", logged_by: r.by_name || o.by_name || "",
    });
  };

  for (const p of arr(d.purchases, "purchases")) {
    if (!live(p) || !isOwner(p.paid_by)) continue;
    const cats = [...new Set((p.lines || []).map(l => l.category || (l.kind === "inventory" ? "Inventory" : (l.description || "Other"))))];
    add(p, { date: p.date, amount: p.total, category: cats.join(", ") || "Purchase", supplier: p.supplier, branch: p.branch, note: p.note || "" });
  }
  for (const o of arr(d.overhead, "overheads")) {
    if (!live(o) || o.paid === false || !isOwner(o.paid_from)) continue;
    add(o, { date: o.paid_on || o.date, amount: o.amount, category: OVERHEAD_CAT_LABELS[o.category] || o.category,
             supplier: o.supplier || "", branch: o.branch, note: [o.label, o.note].filter(Boolean).join(" — ") });
  }
  // Petty-cash top-ups/corrections funded personally are recorded on owner_account with
  // ref = the petty_cash entry id; report the petty_cash record itself (and only if it still exists).
  const pettyById = new Map(arr(d.purchases, "petty_cash").filter(live).map(r => [r.id, r]));
  for (const e of arr(d.purchases, "owner_account")) {
    if (!live(e) || e.source !== "petty_cash") continue;
    const pc = pettyById.get(e.ref);
    if (!pc) continue;
    add(pc, { date: pc.date || e.date, amount: e.amount, category: "Petty cash top-up", supplier: "Petty cash",
              branch: pc.branch || e.branch, note: pc.note || e.label, by_name: e.by_name });
  }
  for (const l of arr(d.hr, "salary_loans")) {
    if (!live(l) || !isOwner(l.paid_from)) continue;
    add(l, { date: l.date, amount: l.amount, category: "Loan advance", supplier: l.barista, branch: l.branch, note: l.note });
  }
  for (const sp of arr(d.hr, "salaries")) {
    if (!live(sp) || !isOwner(sp.paid_from)) continue;
    add(sp, { date: sp.date, amount: sp.amount, category: "Salary", supplier: sp.recipient, branch: sp.branch, note: sp.note });
  }
  for (const a of arr(d.equipment, "equipment")) {
    if (!live(a) || !isOwner(a.paid_from)) continue;
    add(a, { date: a.purchase_date || a.date, amount: a.cost, category: "Equipment" + (a.category ? ` — ${a.category}` : ""),
             supplier: a.supplier || a.name, branch: a.branch, note: a.name });
  }

  rows.sort((x, y) => x.date.localeCompare(y.date) || x.id.localeCompare(y.id));
  return { rows, today, windowStart };
}

async function _sendOwnerPaidReport() {
  const { rows, today, windowStart } = await _collectOwnerPaid();
  const total = Math.round(rows.reduce((s, r) => s + r.amount, 0) * 100) / 100;
  const lines = [];
  lines.push(`Owner-paid expenses — last ${OWNER_PAID_WINDOW_D} days (${windowStart} to ${today})`);
  lines.push("");
  if (!rows.length) lines.push("(none)");
  for (const r of rows) {
    lines.push(`${r.date} | ${r.amount} EGP | ${r.category || "-"} | ${r.supplier || "-"} | ${r.branch || "-"} | ${r.note || "-"} | by ${r.logged_by || "-"}`);
  }
  lines.push("");
  lines.push(`TOTAL: ${total} EGP (${rows.length} record${rows.length === 1 ? "" : "s"})`);
  lines.push("");
  lines.push(`WINDOW_START=${windowStart}`);
  lines.push("OWNER_PAID_JSON_START");
  lines.push(JSON.stringify(rows));
  lines.push("OWNER_PAID_JSON_END");
  await _sendEmail(`Owner-paid expenses – ${today}`, lines.join("\n"));
  console.log(`Owner-paid report sent for ${today}: ${rows.length} records, ${total} EGP`);
  return { count: rows.length, total, windowStart, date: today };
}

// Every Sunday 21:00 Cairo time.
exports.sendOwnerPaidReport = onSchedule(
  { schedule: "0 21 * * 0", timeZone: "Africa/Cairo", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async () => { await _sendOwnerPaidReport(); }
);

// Owner-only manual trigger (Settings → "Send owner-paid report now").
exports.sendOwnerPaidReportNow = onCall(
  { secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async (request) => {
    _requireOwner(request);
    return { ok: true, ...(await _sendOwnerPaidReport()) };
  }
);

// ─── Daily Counterpoint sales email ───────────────────────────────────────────
// 23:59 Cairo every day: total sales per branch (Maadi, OX, …) from Counterpoint, net of refunds.
// Reads Counterpoint directly for the freshest numbers; falls back to the counterpoint_sales
// copy the worker keeps in Firestore (synced every 5 min) if the API call fails.
function _cairoDayBoundsUTC(dateStr) {
  // UTC offset of Cairo at noon that day (handles Egypt's summer time)
  const noon = new Date(`${dateStr}T12:00:00Z`);
  const local = new Date(noon.toLocaleString("en-US", { timeZone: "Africa/Cairo" }));
  const utc   = new Date(noon.toLocaleString("en-US", { timeZone: "UTC" }));
  const offMs = local - utc;
  const start = new Date(Date.parse(`${dateStr}T00:00:00Z`) - offMs);
  return { start: start.toISOString(), end: new Date(start.getTime() + 864e5).toISOString() };
}

async function _cpSalesSince(sinceISO) {
  const out = [];
  let cursor = null;
  for (let page = 0; page < 25; page++) {
    const q = new URLSearchParams({ paginate: "true", limit: "200", since: sinceISO });
    if (cursor) q.set("cursor", cursor);
    const res = await fetch(`${COUNTERPOINT_BASE}/sales?${q}`, { headers: { Authorization: "Bearer " + COUNTERPOINT_API_KEY.value() } });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`Counterpoint ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
    const d = body.data !== undefined ? body.data : body;
    out.push(...(d.sales || []));
    cursor = d.nextCursor || null;
    if (!cursor) return out;
  }
  throw new Error("too many sales pages");
}

async function _sendDailyCpSales(dateStr) {
  const db = getDb();
  const day = dateStr || localISODate(new Date());
  const { start, end } = _cairoDayBoundsUTC(day);

  let sales, source = "counterpoint";
  try {
    sales = await _cpSalesSince(start);
  } catch (e) {
    console.warn("CP direct read failed, using Firestore copy:", e.message);
    source = "firestore";
    const snap = await db.collection("counterpoint_sales").where("createdAt", ">=", start).where("createdAt", "<", end).get();
    sales = snap.docs.map((d) => d.data());
  }
  sales = sales.filter((s) => s && s.createdAt >= start && s.createdAt < end && s.kind !== "refund.created");

  const locSnap = await db.collection("counterpoint_locations").get();
  const locName = Object.fromEntries(locSnap.docs.map((d) => [d.id, d.data().name || d.id]));

  const byLoc = {};
  for (const s of sales) {
    const net = Number(s.total || 0) - Number(s.refundedTotal || 0);
    const k = String(s.locationId || "unknown");
    byLoc[k] = (byLoc[k] || 0) + net;
  }
  // Every known branch gets a line, even with 0 sales
  Object.keys(locName).forEach((id) => { if (!(id in byLoc)) byLoc[id] = 0; });

  const rows = Object.entries(byLoc).map(([id, amt]) => ({ name: locName[id] || "Unknown branch", amt }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const total = rows.reduce((t, r) => t + r.amt, 0);
  const lines = [`Coffee Beats — Sales ${day}`, ""];
  rows.forEach((r) => lines.push(`${r.name}: ${_fmt(r.amt)}`));
  lines.push("", `Total: ${_fmt(total)}`);

  await _sendEmail(`💰 Sales ${day} — ${_fmt(total)}`, lines.join("\n"));
  console.log("Daily CP sales email sent", day, source, sales.length, "sales");
  return { day, total, branches: rows, source, sales: sales.length };
}

exports.sendDailyCpSales = onSchedule(
  { schedule: "59 23 * * *", timeZone: "Africa/Cairo", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO, COUNTERPOINT_API_KEY] },
  async () => { await _sendDailyCpSales(); }
);

// Owner-only manual trigger, optional { date: "YYYY-MM-DD" } to resend a past day.
exports.sendDailyCpSalesNow = onCall(
  { secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO, COUNTERPOINT_API_KEY] },
  async (request) => {
    _requireOwner(request);
    const d = request.data && /^\d{4}-\d{2}-\d{2}$/.test(request.data.date || "") ? request.data.date : undefined;
    return { ok: true, ...(await _sendDailyCpSales(d)) };
  }
);

// ─── salesReconciliation ──────────────────────────────────────────────────────
// Fires whenever sales data is saved to Firestore (i.e. when you upload a sales file).
// Compares each month present in the new sales data against shift closes totals.
exports.salesReconciliation = onDocumentUpdated(
  { document: "state/sales", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async (event) => {
    const db       = getDb();
    const newSales = (event.data.after.data().sales) || [];

    if (newSales.length === 0) return;

    // Detect which months are represented in the uploaded sales
    const months = [...new Set(newSales.filter(s => s.date).map(s => s.date.slice(0, 7)))].sort();

    // Shift closes live in month-shard docs (sc__YYYY-MM), not the old operations doc.
    const [scDocs, tombDoc] = await Promise.all([
      Promise.all(months.map(m => db.collection("state").doc(`sc__${m}`).get())),
      db.collection("state").doc("tombstones").get(),
    ]);
    const tomb = new Set((tombDoc.exists && Array.isArray(tombDoc.data().deleted_ids) ? tombDoc.data().deleted_ids : [])
      .map(t => (t && typeof t === "object" ? t.id : t)));
    const allCloses = scDocs.flatMap(d => (d.exists && Array.isArray(d.data().shift_closes)) ? d.data().shift_closes : [])
      .filter(c => c && !c.is_test && !c.deleted && !c.deleted_at && !tomb.has(c.id));

    const lines = [];
    lines.push("📊 *Coffee Beats — Sales Reconciliation*");
    lines.push(`Triggered by sales file upload`);

    for (const ym of months) {
      const monthSales      = newSales.filter(s => s.date && s.date.startsWith(ym));
      const dashboardRevenue = monthSales.reduce((s, r) => s + (Number(r.net_sales) || 0), 0);
      const monthCloses     = allCloses.filter(c => c.date && c.date.startsWith(ym));
      const monthShiftTotal = _rowTotal(_sumPayments(monthCloses));
      const diff    = monthShiftTotal - dashboardRevenue;
      const absDiff = Math.abs(diff);
      const pct     = dashboardRevenue > 0 ? (absDiff / dashboardRevenue * 100).toFixed(1) : "N/A";

      lines.push("");
      lines.push(`📅 *${ym}*`);
      lines.push(`🔒 Shift closes:     ${_fmt(monthShiftTotal)}`);
      lines.push(`📈 Dashboard revenue: ${_fmt(dashboardRevenue)}`);
      lines.push(`Δ Difference:        ${_fmt(absDiff)} (${pct}%)`);

      if (absDiff < 100) {
        lines.push("✅ Match — within tolerance.");
      } else {
        lines.push("⚠️ *DISCREPANCY*");
        if (diff > 0) {
          lines.push(`   Shift closes exceed dashboard by ${_fmt(absDiff)}.`);
          lines.push(`   Possible cause: sales data incomplete for this month.`);
        } else {
          lines.push(`   Dashboard exceeds shift closes by ${_fmt(absDiff)}.`);
          lines.push(`   Possible cause: a shift close was skipped or misrecorded.`);
        }
      }
    }

    await _sendEmail(`📊 Sales Reconciliation — ${months.join(", ")}`, lines.join("\n"));
    console.log("Reconciliation email sent for months:", months.join(", "));
  }
);

// ─── helpers ──────────────────────────────────────────────────────────────────
function _requireOwner(request) {
  if (!request.auth || request.auth.token.role !== "owner") {
    throw new HttpsError("permission-denied", "Owner access required.");
  }
}

function _pinEncKey() {
  return crypto.createHash("sha256").update(PIN_ENC_KEY.value()).digest();
}
function _encryptPin(pin) {
  const iv     = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", _pinEncKey(), iv);
  const enc    = Buffer.concat([cipher.update(String(pin), "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString("base64");
}
function _decryptPin(b64) {
  const data = Buffer.from(b64, "base64");
  const iv   = data.subarray(0, 12);
  const tag  = data.subarray(12, 28);
  const enc  = data.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", _pinEncKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
}

async function _createUser({ name, role, branches, pin, legacyId, emergency_number }) {
  if (!name || !role || !pin) throw new HttpsError("invalid-argument", "name, role, and pin are required.");

  const validRoles = ["owner", "head_barista", "barista", "accountant", "manager", "helper"];
  if (!validRoles.includes(role)) throw new HttpsError("invalid-argument", "Invalid role.");

  const userRecord = await getAuth().createUser({ displayName: name });
  const uid = userRecord.uid;

  await getAuth().setCustomUserClaims(uid, { role, branches: branches || [] });

  const pin_hash = await bcrypt.hash(String(pin), 12);
  const pin_enc  = _encryptPin(pin);

  await getDb().collection("staff").doc(uid).set({
    name, role,
    branches:         branches || [],
    active:           true,
    pin_hash,
    pin_enc,
    deny_access:      [],
    extra_access:     [],
    legacy_id:        legacyId || null,
    emergency_number: emergency_number || null,
    created_at:       admin.firestore.FieldValue.serverTimestamp(),
  });

  await getDb().collection("staff_public").doc(uid).set({
    uid, name, role,
    branches: branches || [],
    active:   true,
  });

  return { uid };
}

// ─── inventoryMonthEndCheck ───────────────────────────────────────────────────
// Daily 20:00 Cairo, 25th → 1st. "Done" = a snapshot dated the month's last day (same
// test as the Budget & Inventory Manager KPI) for BOTH branches, maadi and zawya.
//  • ONE summary email per month — items updated vs not updated, per branch — sent as
//    soon as both branches are counted, or on the 1st with whatever is there.
//  • Short "not done yet" reminders (no item detail) on the last 2 days only.
exports.inventoryMonthEndCheck = onSchedule(
  { schedule: "0 20 * * *", timeZone: "Africa/Cairo", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async () => {
    const db  = getDb();
    const now = new Date(Date.now() + 2 * 60 * 60 * 1000);           // Cairo wall-clock
    const iso = d => d.toISOString().slice(0, 10);
    const day = now.getUTCDate();
    const target  = day === 1 ? new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1))
                              : new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
    const ym      = iso(target).slice(0, 7);
    const lastDay = iso(new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)));
    const lastN   = Number(lastDay.slice(8));
    if (day !== 1 && day < Math.min(25, lastN - 2)) return;           // outside the window

    const flagRef = db.collection("system_flags").doc(`inv_eom_${ym}`);
    const flag    = (await flagRef.get()).data() || {};
    if (flag.summarySent) return;

    const [shard, itemsDoc] = await Promise.all([
      db.collection("state").doc(`snap__${ym}`).get(),
      db.collection("state").doc("users_items").get(),
    ]);
    const rows       = (shard.exists ? shard.data().snapshots : null) || [];
    const activeIds  = ((itemsDoc.exists ? itemsDoc.data().items : null) || []).filter(i => i.active).map(i => i.id);
    const BRANCHES   = complianceBranches(lastDay);
    const countsFor  = b => rows.filter(s => s.as_of === lastDay && s.branch === b);
    const missing    = BRANCHES.filter(b => countsFor(b).length === 0);

    if (missing.length === 0 || day === 1) {
      const lines = [`End-of-month inventory count — ${ym} (as of ${lastDay})`, ""];
      for (const b of BRANCHES) {
        const snaps = countsFor(b);
        if (!snaps.length) { lines.push(`${_cap(b)}: NO COUNT SUBMITTED`); continue; }
        const counted = new Set();
        for (const s of snaps) {
          // Older snapshots have no counted_item_ids; fall back to every item they hold for this branch.
          const ids = s.counted_item_ids || (s.entries || []).filter(e => e.branch === b).map(e => e.item_id);
          ids.forEach(id => counted.add(id));
        }
        const updated = activeIds.filter(id => counted.has(id)).length;
        lines.push(`${_cap(b)}: ${updated} items updated, ${activeIds.length - updated} not updated (of ${activeIds.length})`);
      }
      if (missing.length) lines.push("", `Missing: ${missing.map(_cap).join(" and ")} — the ½-day Budget & Inventory Manager penalty applies unless added.`);
      await _sendEmail(`${missing.length ? "❌" : "✅"} Inventory count summary — ${ym}`, lines.join("\n"), { toHeadBarista: missing.length > 0 });
      await flagRef.set({ summarySent: true, at: new Date().toISOString() }, { merge: true });
    } else if (day >= lastN - 1) {
      await _sendEmail(`⚠️ Inventory count not done yet — ${ym}`,
        `No inventory count dated ${lastDay} has been submitted for: ${missing.map(_cap).join(" and ")}. ${lastN - day + 1} day(s) left.`, { toHeadBarista: true });
    }
  }
);

// ─── countMismatchAlert ───────────────────────────────────────────────────────
// The app compares each month-end count with the expected stock and saves the result in
// state/count_checks. A new mismatch emails the owner + head barista once per branch and month.
exports.countMismatchAlert = onDocumentWritten(
  { document: "state/count_checks", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async (event) => {
    if (!event.data || !event.data.after.exists) return;
    const open = (event.data.after.data().count_checks || []).filter(r => r && r.status === "open" && (r.items || []).length);
    for (const r of open) {
      const flag = getDb().collection("system_flags").doc(`count_mismatch_${r.id}`);
      try { await flag.create({ at: new Date().toISOString() }); } catch (e) { continue; }   // already sent
      const lines = [
        `Coffee Beats — month-end count does not match the logged data`, "",
        `Branch: ${_cap(r.branch)} · count dated ${r.date} (compared from the count of ${r.since})`,
        `Responsible: ${r.user_name || "—"}`,
        `${r.items.length} item(s), EGP ${r.total_value} at cost:`, "",
        ...r.items.map(x => `• ${x.name}: expected ${x.expected} ${x.unit}, counted ${x.counted} ${x.unit} (${x.diff > 0 ? "+" : ""}${x.diff} ${x.unit}, EGP ${x.value})`),
        "", "Check for a purchase or waste entry that was not logged, or a counting error. A half-day penalty applies once the owner approves it in the app.",
      ];
      try {
        await _sendEmail(`⚠️ Count mismatch — ${_cap(r.branch)} ${r.month}`, lines.join("\n"), { urgent: true, toHeadBarista: true, penaltyNote: false });
      } catch (e) { await flag.delete(); throw e; }
    }
  }
);

// ─── leaveAlert ───────────────────────────────────────────────────────────────
// Fires when the HR chunk is saved. Any leave request that wasn't there before (annual or sick)
// emails the owner + head barista like the missing-items alerts, including the roster shifts the
// app removed for those days so cover can be arranged. A flag doc per leave id de-dupes retries
// and the several devices that re-save the same chunk.
exports.leaveAlert = onDocumentUpdated(
  { document: "state/hr", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async (event) => {
    const before = new Set(((event.data.before.data() || {}).leaves || []).map(l => l && l.id));
    const fresh  = ((event.data.after.data() || {}).leaves || [])
      .filter(l => l && l.id && !before.has(l.id) && (l.status === "pending" || l.status === "approved"));
    for (const l of fresh) {
      const flag = getDb().collection("system_flags").doc(`leave_alert_${l.id}`);
      if ((await flag.get()).exists) continue;
      await flag.set({ at: new Date().toISOString() });
      const sick = l.type === "sick";
      const days = Math.round((new Date(l.to_date) - new Date(l.from_date)) / 86400000) + 1;
      const removed = Array.isArray(l.roster_removed) ? l.roster_removed : [];
      const lines = [
        `Coffee Beats — ${sick ? "sick" : "annual"} leave ${sick ? "recorded" : "requested"}`, "",
        `Barista: ${l.user_name || "—"}`,
        `Dates: ${l.from_date} → ${l.to_date} (${days} day${days > 1 ? "s" : ""})`,
        `Status: ${l.status}${sick ? " (sick leave is approved automatically — ¼ day deducted per day)" : " — awaiting approval in the app"}`,
        `Reason: ${l.reason || "—"}`,
        `Submitted by: ${l.requested_by_name || "—"}`, "",
        removed.length
          ? `Removed from the weekly roster — please arrange cover:\n${removed.map(x => `• ${x.date} · ${_cap(x.branch)} · ${x.shift}`).join("\n")}`
          : `${l.user_name || "The barista"} was not on the roster for those days.`,
      ];
      await _sendEmail(`🌴 ${sick ? "Sick" : "Annual"} leave — ${l.user_name || "barista"} · ${l.from_date} → ${l.to_date}`,
        lines.join("\n"), { toHeadBarista: true, penaltyNote: false });
    }
  }
);

// ─── dailyComplianceCheck ─────────────────────────────────────────────────────
// 15:00 Cairo checks roster + sign-in stamps; shift closes + waste log + cleaning are checked
// by dailyComplianceRecap at 01:00 the next day. Anything missing → ONE high-urgency email per run (flag doc de-dupes, so an item
// already reported at 15:00 is not repeated at 23:45; next day starts fresh).
// NOTHING here depends on the roster except the roster check itself:
//  • Stamp  = every branch (maadi, zawya) needs at least one sign-in stamp dated today.
//  • Close  = every branch needs at least one shift close dated today.
//  • Waste  = every branch needs a waste-log entry today — "No waste" counts, silence doesn't.
//  • Roster = the current week (Sunday-based week_of) needs rows for every branch.
// Branches expected to trade on a date (ISO yyyy-mm-dd): Zawya closed after 2026-11-23, OX has no opening date yet.
const BRANCH_TRADING = { maadi: {}, zawya: { close: "2026-11-23" }, ox: { open: "9999-12-31" } };   // OX not open yet: set the opening date here and tradingFrom in index.html
function complianceBranches(ds) {
  return Object.keys(BRANCH_TRADING).filter(b => {
    const l = BRANCH_TRADING[b];
    return (!l.open || ds >= l.open) && (!l.close || ds <= l.close);
  });
}

async function _runComplianceCheck({ checkCloses }) {
  const db    = getDb();
  const today = localISODate(new Date());
  const noon  = new Date(today + "T12:00:00Z");
  const sunday = new Date(noon.getTime() - noon.getUTCDay() * 86400000).toISOString().slice(0, 10);
  const ym = today.slice(0, 7);

  // Month-shard docs are keyed by month; today's rows are always in this month's doc.
  const [rosterDoc, tombDoc, ssDoc, scDoc, wasteDoc, flagDoc] = await Promise.all([
    db.collection("state").doc("roster").get(),
    db.collection("state").doc("tombstones").get(),
    db.collection("state").doc(`ss__${ym}`).get(),
    db.collection("state").doc(`sc__${ym}`).get(),
    db.collection("state").doc("waste").get(),
    db.collection("system_flags").doc(`daily_check_${today}`).get(),
  ]);
  const arr = (d, k) => (d.exists && Array.isArray(d.data()[k]) ? d.data()[k] : []);
  const tomb = new Set(arr(tombDoc, "deleted_ids").map(t => (t && typeof t === "object" ? t.id : t)));
  const live = r => r && !r.is_test && !r.deleted && !r.deleted_at && !tomb.has(r.id);
  const reported = new Set((flagDoc.exists ? flagDoc.data().reported : null) || []);
  const branchOf = r => String(r.branch || "").toLowerCase();

  const stamps = arr(ssDoc, "signin_stamps").filter(live).filter(s => localISODate(new Date(s.at)) === today);
  const closes = arr(scDoc, "shift_closes").filter(live).filter(c => c.date === today);
  const roster = arr(rosterDoc, "rosters").filter(r => r.week_of === sunday);
  // Days a branch was marked "closed" on the weekly schedule: nothing is expected there.
  const closedToday = new Set(arr(rosterDoc, "branch_closures").filter(c => c.date === today && !tomb.has(c.id)).map(c => String(c.branch || "").toLowerCase()));
  // Waste log: any entry counts, including the "— No waste —" clear-shift entry.
  const wastes = arr(wasteDoc, "waste").filter(live).filter(w => localISODate(new Date(w.at)) === today);

  const problems = [];   // { key, text }
  for (const b of complianceBranches(today)) {
    // A branch marked closed on the schedule gets no missing-task emails at all — not even the
    // weekly schedule (Haïdi, 2026-12-30: Maadi closed 23 Dec → 10 Jan kept getting them).
    if (closedToday.has(b)) continue;
    if (!roster.some(r => branchOf(r) === b))
      problems.push({ key: `roster:${sunday}:${b}`, text: `SCHEDULE NOT UPDATED — ${_cap(b)} has no roster for the week starting ${sunday}` });
    // Sign-in stamps retired (attendance is monitored from Counterpoint's Time clock) — no stamp check.
    if (checkCloses && !closes.some(c => branchOf(c) === b))
      problems.push({ key: `close:${b}`, text: `NO SHIFT CLOSE — ${_cap(b)} has no shift close today` });
    if (checkCloses && !wastes.some(w => branchOf(w) === b))
      problems.push({ key: `waste:${b}`, text: `NO WASTE LOG — ${_cap(b)} has no waste log today (not even "No waste")` });
  }

  const fresh = problems.filter(p => !reported.has(p.key));
  if (!fresh.length) { console.log(`Compliance check ${today}: nothing new to report`); return; }

  const lines = [`Coffee Beats — missing items for ${today}`, "", ...fresh.map(p => `❌ ${p.text}`), "",
                 "A missing stamp means no one signed in; a missing shift close means that day's takings are unrecorded; a missing waste log means nobody confirmed waste (log \"No waste\" if there was none)."];
  await _sendEmail(`🚨 URGENT: ${fresh.length} missing — ${today}`, lines.join("\n"), { urgent: true, toHeadBarista: true });
  // a failure here must not stop the flag being written below, or the main alert would repeat
  await _emailScheduleMissing(fresh, today).catch(e => console.warn("ops manager schedule email failed", e));
  await db.collection("system_flags").doc(`daily_check_${today}`)
    .set({ reported: [...reported, ...fresh.map(p => p.key)], at: new Date().toISOString() }, { merge: true });
  console.log(`Compliance alert sent for ${today}: ${fresh.length} item(s)`);
}

exports.dailyComplianceCheck = onSchedule(
  { schedule: "0 15 * * *", timeZone: "Africa/Cairo", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async () => { await _runComplianceCheck({ checkCloses: false }); }
);

// ─── dailyComplianceRecap ─────────────────────────────────────────────────────
// 01:00 Cairo every day: re-checks the PREVIOUS day (after midnight, so closes/waste logged
// late — dated to the previous day — still count; the old 23:45 check raised false alarms) and emails the owner which branch
// missed what. Covers sign-in stamp, shift close, waste log and cleaning log. Also copied to the
// head barista when anything was missed. Branches marked closed that
// day are skipped. Always sends, so a quiet inbox never means "the check didn't run".
exports.dailyComplianceRecap = onSchedule(
  { schedule: "0 1 * * *", timeZone: "Africa/Cairo", secrets: [GMAIL_USER, GMAIL_PASS, NOTIFY_TO] },
  async () => {
    const db    = getDb();
    const now   = new Date();
    const today = localISODate(now);
    const day   = localISODate(new Date(now.getTime() - 24 * 3600 * 1000));   // yesterday (Cairo)
    const yms   = [...new Set([day.slice(0, 7), today.slice(0, 7)])];         // shards the day's rows can sit in

    const get = id => db.collection("state").doc(id).get();
    const [rosterDoc, tombDoc, wasteDoc, staffSnap, ...shards] = await Promise.all([
      get("roster"), get("tombstones"), get("waste"), db.collection("staff").get(),
      ...yms.flatMap(m => [get(`ss__${m}`), get(`sc__${m}`), get(`cl__${m}`)]),
    ]);
    const arr = (d, k) => (d.exists && Array.isArray(d.data()[k]) ? d.data()[k] : []);
    const fromShards = (offset, k) => shards.filter((_, i) => i % 3 === offset).flatMap(d => arr(d, k));
    const tomb = new Set(arr(tombDoc, "deleted_ids").map(t => (t && typeof t === "object" ? t.id : t)));
    const live = r => r && !r.is_test && !r.deleted && !r.deleted_at && !tomb.has(r.id);
    const branchOf = r => String(r.branch || "").toLowerCase();

    const stamps  = fromShards(0, "signin_stamps").filter(live).filter(s => localISODate(new Date(s.at)) === day);
    const closes  = fromShards(1, "shift_closes").filter(live).filter(c => c.date === day);
    const cleans  = fromShards(2, "cleaning_logs").filter(live).filter(c => c.date === day);
    const wastes  = arr(wasteDoc, "waste").filter(live).filter(w => localISODate(new Date(w.at)) === day);
    const closedD = new Set(arr(rosterDoc, "branch_closures").filter(c => c.date === day && !tomb.has(c.id)).map(branchOf));

    // Evening shift: from 2026-10-20 a night stamp is also expected wherever someone is rostered on it.
    const sundayOf = ds => { const d = new Date(ds + "T12:00:00"); d.setDate(d.getDate() - d.getDay()); return localISODate(d); };
    const dayKey = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"][new Date(day + "T12:00:00").getDay()];
    // Every rostered shift (morning / evening) needs its own stamp; a missing one is named in the email.
    const dayRoster = arr(rosterDoc, "rosters").filter(r => r.week_of === sundayOf(day) && r.day === dayKey);
    const rosteredShifts = b => new Set(dayRoster.filter(r => branchOf(r) === b && (r.shift === "morning" || (r.shift === "night" && day >= "2026-10-20"))).map(r => r.shift));
    const isNight = s => s.shift === "night";
    const staffName = {}; staffSnap.forEach(d => { staffName[d.id] = (d.data() || {}).name || d.id; });
    const nameOf = id => staffName[id] || id;
    // Who is responsible: the rostered barista for the shift who stamped first (else whoever stamped it).
    // Waste log + shift close → the LAST shift's barista; cleaning log → the barista who opens.
    const ownerOf = (b, shift) => {
      const ids = [...new Set(dayRoster.filter(r => branchOf(r) === b && r.shift === shift).map(r => r.user_id))];
      if (!ids.length) return null;
      const st = stamps.filter(s => branchOf(s) === b && (s.shift === "night" ? "night" : "morning") === shift).sort((a, c) => String(a.at).localeCompare(String(c.at)));
      const f = st.find(s => ids.includes(s.by)) || st[0];
      return f ? f.by : null;
    };
    const rosteredNames = (b, shift) => [...new Set(dayRoster.filter(r => branchOf(r) === b && r.shift === shift).map(r => nameOf(r.user_id)))].join(", ");
    const checks = [["Shift close", closes], ["Waste log", wastes], ["Cleaning log", cleans]];
    const lines = [`Coffee Beats — daily recap for ${day} (checked ${today} 01:00)`, ""];
    const missedNames = []; let missedItems = 0; const stampSubjects = [];
    for (const b of complianceBranches(day)) {
      if (closedD.has(b)) { lines.push(`${_cap(b)}: closed that day — nothing expected`); continue; }
      const bStamps = stamps.filter(s => branchOf(s) === b);
      const need = rosteredShifts(b);
      const stampMissing = [];
      if (need.size) {
        if (need.has("morning") && !bStamps.some(s => !isNight(s))) stampMissing.push(`☀️ MORNING shift sign-in stamp (rostered: ${rosteredNames(b, "morning")})`);
        if (need.has("night")   && !bStamps.some(isNight))          stampMissing.push(`🌙 EVENING shift sign-in stamp (rostered: ${rosteredNames(b, "night")})`);
      } else if (!bStamps.length) stampMissing.push("Sign-in stamp");   // nobody rostered: any stamp will do
      const hasNight = need.has("night");
      const responsible = name => {
        const id = name === "Cleaning log" ? ownerOf(b, "morning") : (hasNight ? ownerOf(b, "night") : ownerOf(b, "morning"));
        return id ? `${name} (responsible: ${nameOf(id)})` : name;
      };
      const missing = [...stampMissing, ...checks.filter(([, rows]) => !rows.some(r => branchOf(r) === b)).map(([name]) => responsible(name))];
      stampMissing.forEach(m => stampSubjects.push(`${_cap(b)} ${m.includes("MORNING") ? "morning" : m.includes("EVENING") ? "evening" : ""} stamp`.replace("  ", " ")));
      if (missing.length) { missedNames.push(_cap(b)); missedItems += missing.length; lines.push(`❌ ${_cap(b)} MISSED: ${missing.join(", ")}`); }
      else lines.push(`✅ ${_cap(b)}: all done`);
    }
    // Other tasks: the week's schedule and (Fridays) the Maadi weekly cash deposit.
    const weekSun = sundayOf(day);
    const weekRows = arr(rosterDoc, "rosters").filter(r => r.week_of === weekSun);
    for (const b of complianceBranches(day)) {
      if (closedD.has(b)) continue;   // closed that day → no schedule reminder either
      if (!weekRows.some(r => branchOf(r) === b)) {
        missedItems++; if (!missedNames.includes(_cap(b))) missedNames.push(_cap(b));
        lines.push(`❌ ${_cap(b)} MISSED: Weekly schedule NOT submitted for the week of ${weekSun}`);
      }
    }
    if (new Date(day + "T12:00:00").getDay() === 5) {
      const mon = new Date(day + "T12:00:00"); mon.setDate(mon.getDate() - 4);
      const weekOf = localISODate(mon);
      // No takings to deposit when Maadi was closed every day Mon–Fri.
      const maadiClosedDays = new Set(arr(rosterDoc, "branch_closures").filter(c => branchOf(c) === "maadi" && !tomb.has(c.id)).map(c => c.date));
      const wholeWeekClosed = [0, 1, 2, 3, 4].every(i => { const d = new Date(mon); d.setDate(d.getDate() + i); return maadiClosedDays.has(localISODate(d)); });
      if (!wholeWeekClosed && !arr(rosterDoc, "maadi_deposits").some(d => d.week_of === weekOf && !tomb.has(d.id))) {
        missedItems++; if (!missedNames.includes("Maadi")) missedNames.push("Maadi");
        lines.push(`❌ Maadi MISSED: Weekly cash deposit not logged for the week of ${weekOf} (¼ day to the cash manager)`);
      }
    }
    const subject = missedItems
      ? `❌ ${missedNames.join(" + ")} missed daily tasks${stampSubjects.length ? ` (${stampSubjects.join(", ")})` : ""} — ${day}`
      : `✅ All daily tasks done — ${day}`;
    await _sendEmail(subject, lines.join("\n"), { urgent: missedItems > 0, toHeadBarista: missedItems > 0 });   // head barista gets the same list (with penalty note) only when something was missed
    console.log(`Compliance recap ${day}: ${missedItems} missing item(s)`);
  }
);


// ─── Removed-items enforcement ──────────────────────────────────────────────────
// Menu rows / inventory items the owner removed for good are listed in state/removed_items
// ({ menu: [names], inv: [names] }). menu_data and users_items sync by id-union and never delete a remote row,
// so a phone still running an old build (or holding an old local copy) can push a removed row straight back.
// These triggers strip the listed names again the moment any device writes the document, so the owner's removal
// always wins over any refresh from any other device. Idempotent: a write with nothing to strip does nothing.
const _remNorm = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
async function _removedLists() {
  const snap = await getDb().collection("state").doc("removed_items").get();
  const d = snap.exists ? snap.data() : {};
  const lk = await getDb().collection("state").doc("item_lock").get();
  const ml = await getDb().collection("state").doc("menu_lock").get();
  return {
    menuLock: ml.exists ? ml.data() : null,
    menu: new Set((d.menu || []).map(_remNorm)),
    menuIds: new Set(d.menu_ids || []),   // rows removed by id (their name is still used by the row that was kept)
    inv:  new Set((d.inv  || []).map(_remNorm)),
    lock: lk.exists ? lk.data() : null,
  };
}
async function _enforce(event, strip) {
  if (!event.data || !event.data.after.exists) return;
  const bl = await _removedLists();
  const data = event.data.after.data();
  const patch = strip(data, bl);
  if (!patch) return;
  console.log("enforceRemovals", event.data.after.ref.path, Object.keys(patch).map(k => `${k}:${(patch[k] || []).length}`).join(","));
  await event.data.after.ref.update(patch);
}
const MENU_PRICES_V3_CUTOFF = "2026-11-04T13:59:26.000Z";
const MENU_PRICES_V3 = {"original beats espresso":90,"consistent beats americano":105,"cappuccino":120,"turkish coffee":50,"flat white":115,"latte":135,"macchiato":115,"cortado":115,"cortado team":110,"salted caramel latte":185,"mocha latte":185,"white mocha latte":190,"spanish latte":170,"french coffee":75,"ice consistent beats":110,"ice latte":135,"ice salted caramel latte":185,"ice spanish latte":180,"ice mocha latte":190,"ice white mocha latte":195,"queen moka":260,"lady moka":250,"classic blended beats":150,"mocha blended beats":190,"salted caramel blended beats":195,"white mocha blended beats":205,"spanish blended beats":190,"hot choco beats m":165,"choco mallow beats m":190,"spicy choco beats m":130,"mint to be hot chocolate":130,"peach ice tea":160,"passion fruit ice tea":160,"green ice tea":180,"mango peach ice tea":160,"the actor":140,"the director":180,"the director blended":190,"the producer":190,"the writer":100,"the artist":190,"the dancer":210,"the dancer blended":230,"the diva":260,"berry hot":250,"berry matching ice":260,"berry matching blended":260,"matcha latte":190,"ice matcha latte":195,"blended matcha latte":215,"salted caramel matcha latte":210,"ice salted caramel matcha latte":210,"blended salted caramel matcha latte":220,"white matcha latte":220,"ice white matcha latte":220,"blended white matcha latte":230,"spanish matcha latte":195,"ice spanish matcha latte":195,"blended spanish matcha latte":205,"double o by omar omar":135,"elalamy by hamza diab":130,"decaf extra shot":65,"coffee extra shot":50,"white mocha sauce":60,"whipped cream":35,"extra condensed milk":45,"extra oat milk":55,"extra coconut milk":55,"extra almond milk":55,"extra full cream milk":30,"extra skimmed milk":30,"extra honey":20,"extra salted caramel sauce":55,"dark mocha sauce":55,"english breakfast tea":50,"green tea":50,"anise":40,"small water bottle":20,"sparkling water":55,"ginger":65,"mint":50,"halo choc coco berries":95,"halo choc mixed crunch":95,"halo choc nutty peanuts":95,"e bar coco berries":75,"e bar nutty peanuts":75,"e bar mixed crunch":75,"halo sweet chili chips":35,"halo honey mustard chips":35,"halo green peas chips":35,"halo greek cheese puffs":30,"halo parmesan cheese puffs":30,"halo sour cream onion puffs":30,"v7 cola":30,"v7 diet cola":30,"v7 pink lemonade":30,"mixed nuts 80 gr":180,"lady moka cup":700,"lady moka espresso cup":450,"detox water bottle":400,"drip coffee bag":65,"drip coffee bags bundle of 10 9 1 free":600};
exports.enforceMenuRemovals = onDocumentWritten("state/menu_data", (event) => _enforce(event, (data, bl) => {
  if (!Array.isArray(data.menu)) return null;
  let keep = data.menu.filter(m => !(m && (bl.menu.has(_remNorm(m.name)) || bl.menuIds.has(m.id))));
  let changed = keep.length !== data.menu.length;
  // Menu lock: state/menu_lock = { rows: { <menuId>: { name, cost_egp, price_egp } }, suspended } for ops-only rows (extras etc.) whose
  // numbers the owner set. A stale device pushing its old cost/price gets the locked value put back. Rows driven by
  // Counterpoint are never listed (the till is their source). Suspend or edit the lock doc to change a number on purpose.
  // Price floor (ver3 = Counterpoint, 2026-11-04): a row whose price differs from the agreed ver3 price AND whose last edit is
  // older than the cutoff (or has none) is a stale device pushing an old price — put the ver3 price back. A deliberate edit made
  // after the cutoff (ops edit sheet / Counterpoint sync both stamp last_edited_at) is kept.
  keep = keep.map(m => {
    if (!m) return m;
    const P = MENU_PRICES_V3[_remNorm(m.name)];
    if (P == null || Number(m.price_egp) === P) return m;
    if (m.last_edited_at && m.last_edited_at >= MENU_PRICES_V3_CUTOFF) return m;
    changed = true;
    return { ...m, price_egp: P, last_edited_at: new Date().toISOString() };
  });
  const ml = bl.menuLock;
  if (ml && !ml.suspended && ml.rows && typeof ml.rows === "object") {
    const now = new Date().toISOString();
    keep = keep.map(m => {
      const L = m && ml.rows[m.id]; if (!L) return m;
      const next = { ...m }; let ch = false;
      ["name", "cost_egp", "price_egp"].forEach(k => { if (L[k] !== undefined && next[k] !== L[k]) { next[k] = L[k]; ch = true; } });
      if (ch) { next.last_edited_at = now; changed = true; return next; }
      return m;
    });
  }
  return changed ? { menu: keep } : null;
}));
exports.enforceItemRemovals = onDocumentWritten("state/users_items", (event) => _enforce(event, (data, bl) => {
  if (!Array.isArray(data.items)) return null;
  const dead = new Set(data.items.filter(i => i && bl.inv.has(_remNorm(i.name))).map(i => i.id));
  let keep = data.items.filter(i => !(i && dead.has(i.id)));
  const patch = {};
  if (keep.length !== data.items.length) patch.items = keep;
  // Item lock: state/item_lock = { items: { <id>: { name, unit, category, cp_sku } }, suspended }. A locked item's name, unit and
  // (when it has one) Counterpoint code can't be changed by a device write, and a locked item can't be dropped — the stored value
  // is put back. Items with ids not in the lock (new items) are untouched. To rename on purpose: set `suspended: true` on the lock
  // doc (or edit the entry), make the change, then re-lock.
  const lock = bl.lock;
  if (lock && !lock.suspended && lock.items && typeof lock.items === "object") {
    const now = new Date().toISOString(); let fixed = 0;
    const byId = new Map(keep.map(i => [i && i.id, i]));
    const out = keep.map(i => {
      const L = i && lock.items[i.id]; if (!L) return i;
      const next = { ...i }; let ch = false;
      ["name", "unit"].forEach(k => { if (L[k] !== undefined && next[k] !== L[k]) { next[k] = L[k]; ch = true; } });
      if (L.cp_sku && next.cp_sku !== L.cp_sku) { next.cp_sku = L.cp_sku; ch = true; }
      if (ch) { next.last_edited_at = now; fixed++; return next; }
      return i;
    });
    for (const [id, L] of Object.entries(lock.items)) {
      if (byId.has(id) || bl.inv.has(_remNorm(L.name))) continue;
      const it = { id, name: L.name, unit: L.unit, active: true, last_edited_at: now };
      if (L.category) it.category = L.category;
      if (L.cp_sku) it.cp_sku = L.cp_sku;
      out.push(it); fixed++;
    }
    if (fixed) { keep = out; patch.items = out; console.log("item lock restored", fixed); }
  }
  if (Array.isArray(data.inventory_alerts)) {
    const ka = data.inventory_alerts.filter(a => !(a && (dead.has(a.item_id) || bl.inv.has(_remNorm(a.item_name)))));
    if (ka.length !== data.inventory_alerts.length) patch.inventory_alerts = ka;
  }
  return Object.keys(patch).length ? patch : null;
}));
exports.enforceAlertRemovals = onDocumentWritten("state/inv_engine_alerts", (event) => _enforce(event, (data, bl) => {
  if (!Array.isArray(data.inv_engine_alerts)) return null;
  const keep = data.inv_engine_alerts.filter(a => !(a && bl.inv.has(_remNorm(a.item_name))));
  return keep.length === data.inv_engine_alerts.length ? null : { inv_engine_alerts: keep };
}));
