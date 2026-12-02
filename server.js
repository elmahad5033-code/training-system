// Civil Protection Institute (Cairo) — training-request system,
// standalone external version.
//
// Same workflow as the Muse version:
//   trainee submits (name, phone, organization, training, receipt photo,
//   Excel sheet) -> coordinator (salem) reviews and approves -> manager
//   (username: محمد الشحات) sets the training date + period
//   (morning/evening) and approves -> request is "scheduled" and its
//   Excel sheet is filed under a folder named by that date. Either role
//   can reject with a note. Trainees track by request number (status
//   only) or by phone number.
//
// Security posture (hardened package — no seeded passwords anywhere):
//   - NO default/seeded accounts. The two staff accounts are created
//     once, securely, at first run: either from the INITIAL_SALEM_PASSWORD
//     / INITIAL_MANAGER_PASSWORD environment variables, or from the
//     one-time setup screen the app shows while no accounts exist yet
//     (it locks forever once the accounts are created). Passwords must
//     be at least 12 characters.
//   - Passwords are hashed with bcrypt (cost 12) — never SHA-256.
//   - Login is throttled: 5 failed attempts lock the account for
//     15 minutes, failed responses are progressively delayed, and every
//     attempt is logged in the login_attempts table.
//   - Sessions expire after at most 7 days; changing a password revokes
//     every other open session of that account.
//   - Receipt uploads accept JPEG/PNG/WebP only, verified by file
//     content (magic bytes) — SVG and everything else is rejected.
//   - helmet security headers + CSP, rate limiting on the API (strict
//     limit on phone-number tracking), and authenticated /files access
//     (short-lived signed links, or a staff session token).
//
// Stack (all free tiers):
//   - App hosting: Render free web service (this file).
//   - Database: Neon Postgres free tier (DATABASE_URL).
//   - Files: Supabase Storage free tier (SUPABASE_URL +
//     SUPABASE_SERVICE_KEY + SUPABASE_BUCKET). Without those, uploads
//     fall back to a local ./uploads folder (fine for a local trial;
//     on Render's free plan the disk is ephemeral, so use Supabase for
//     anything real).
//
// Setup: run schema.sql once against the database, set the env vars
// (see .env.example), then `npm install && npm start`.

const express = require("express");
const multer = require("multer");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");

const PORT = process.env.PORT || 3000;
// Session lifetime: 7 days maximum in the external version.
const SESSION_DAYS = Math.min(
  7,
  Math.max(1, Number(process.env.SESSION_DAYS || 7) || 7),
);
const BCRYPT_ROUNDS = 12;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_LOCK_MINUTES = 15;
const MIN_INITIAL_PASSWORD_LENGTH = 12;
// Secret used to sign the short-lived local /files links. Taken from
// the environment when provided; otherwise an ephemeral per-boot secret
// is generated (links then stop working across restarts, which is safe).
const FILE_LINK_SECRET = process.env.FILE_LINK_SECRET || randomHex(32);
if (!process.env.FILE_LINK_SECRET) {
  console.warn(
    "FILE_LINK_SECRET is not set — using an ephemeral per-boot secret for /files links.",
  );
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

// ---------- helpers ----------

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString("hex");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Receipt images are accepted by CONTENT, not by the name or the
// browser-supplied MIME type: JPEG, PNG and WebP only. SVG (an XML text
// format that can carry script) and everything else is rejected.
function sniffImageType(buf) {
  if (!buf || buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)
    return "image/jpeg";
  if (
    buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
    buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a
  )
    return "image/png";
  if (
    buf.toString("ascii", 0, 4) === "RIFF" &&
    buf.toString("ascii", 8, 12) === "WEBP"
  )
    return "image/webp";
  return null;
}

const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY || "";
const SUPABASE_BUCKET = process.env.SUPABASE_BUCKET || "institute-files";
const storageEnabled = Boolean(SUPABASE_URL && SUPABASE_KEY);
const UPLOAD_DIR = path.join(__dirname, "uploads");
if (!storageEnabled) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

async function storeFile(key, buffer, contentType) {
  if (storageEnabled) {
    const res = await fetch(
      `${SUPABASE_URL}/storage/v1/object/${SUPABASE_BUCKET}/${encodeURIComponent(key)}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${SUPABASE_KEY}`,
          apikey: SUPABASE_KEY,
          "Content-Type": contentType || "application/octet-stream",
          "x-upsert": "true",
        },
        body: buffer,
      },
    );
    if (!res.ok) throw new Error(`Storage upload failed: ${res.status}`);
    return;
  }
  const filePath = path.join(UPLOAD_DIR, key);
  await fs.promises.mkdir(path.dirname(filePath), { recursive: true });
  await fs.promises.writeFile(filePath, buffer);
}

// Local-storage file links are SIGNED and expire after one hour, so the
// /files route is never public. (With Supabase Storage the links are
// Supabase's own signed URLs, also one hour.)
function fileSignature(key, exp) {
  return crypto
    .createHmac("sha256", FILE_LINK_SECRET)
    .update(`${key}:${exp}`)
    .digest("hex");
}

async function signedFileUrl(key, downloadName) {
  if (storageEnabled) {
    const res = await fetch(
      `${SUPABASE_URL}/storage/v1/object/sign/${SUPABASE_BUCKET}/${encodeURIComponent(key)}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${SUPABASE_KEY}`,
          apikey: SUPABASE_KEY,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ expiresIn: 3600 }),
      },
    );
    if (!res.ok) throw new Error(`Storage sign failed: ${res.status}`);
    const data = await res.json();
    return `${SUPABASE_URL}/storage/v1${data.signedURL}`;
  }
  const exp = Date.now() + 3600_000;
  const sig = fileSignature(key, exp);
  return `/files/${encodeURIComponent(key)}?name=${encodeURIComponent(downloadName || key)}&exp=${exp}&sig=${sig}`;
}

// ---------- staff accounts: first-run creation (no seeded passwords) ----------

const STAFF_ACCOUNTS = [
  { username: "salem", role: "coordinator", displayName: "مسؤول استلام الطلبات" },
  { username: "محمد الشحات", role: "manager", displayName: "مدير المعهد" },
];

async function countUsers() {
  const { rows } = await pool.query("SELECT COUNT(*)::int AS n FROM users");
  return rows[0].n;
}

async function createStaffAccounts(salemPassword, managerPassword) {
  const passwords = [salemPassword, managerPassword];
  for (let i = 0; i < STAFF_ACCOUNTS.length; i++) {
    const account = STAFF_ACCOUNTS[i];
    const hash = await bcrypt.hash(passwords[i], BCRYPT_ROUNDS);
    // password_salt is kept only for schema compatibility with the first
    // package version; bcrypt hashes embed their own salt, so it stays ''.
    await pool.query(
      "INSERT INTO users (username, role, display_name, password_hash, password_salt) VALUES ($1, $2, $3, $4, '')",
      [account.username, account.role, account.displayName, hash],
    );
  }
}

// On boot: if no staff accounts exist yet and both initial passwords
// were provided as environment variables, create the accounts from
// them. Otherwise the one-time setup screen (below) stays open until
// the accounts are created from inside the app.
async function bootstrapAccounts() {
  try {
    if ((await countUsers()) > 0) return;
    const salemPassword = process.env.INITIAL_SALEM_PASSWORD || "";
    const managerPassword = process.env.INITIAL_MANAGER_PASSWORD || "";
    if (salemPassword && managerPassword) {
      if (
        salemPassword.length < MIN_INITIAL_PASSWORD_LENGTH ||
        managerPassword.length < MIN_INITIAL_PASSWORD_LENGTH
      ) {
        console.error(
          `INITIAL_* passwords must be at least ${MIN_INITIAL_PASSWORD_LENGTH} characters — accounts NOT created.`,
        );
        return;
      }
      await createStaffAccounts(salemPassword, managerPassword);
      console.log("Staff accounts created from INITIAL_* environment variables.");
    } else {
      console.log(
        "No staff accounts yet — create them from the one-time setup screen on first open.",
      );
    }
  } catch (err) {
    console.error("Staff-account bootstrap check failed:", err.message);
  }
}

// ---------- auth ----------

async function findSessionUser(token) {
  if (!token) return null;
  const { rows } = await pool.query(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token = $1 AND s.created_at > now() - ($2 || ' days')::interval
     LIMIT 1`,
    [token, String(SESSION_DAYS)],
  );
  return rows[0] || null;
}

async function requireStaff(req, res, role) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) {
    res.status(401).json({ error: "انتهت الجلسة أو لم تسجّل الدخول." });
    return null;
  }
  const user = await findSessionUser(token);
  if (!user) {
    res.status(401).json({ error: "انتهت الجلسة أو لم تسجّل الدخول. سجّل دخولك من جديد." });
    return null;
  }
  if (role && user.role !== role) {
    res.status(403).json({ error: "هذا الإجراء متاح لحساب آخر في فريق المعهد." });
    return null;
  }
  return user;
}

function requestOut(r) {
  return {
    id: r.id,
    trainee_name: r.trainee_name,
    phone: r.phone,
    organization: r.organization,
    training_type: r.training_type,
    training_category: r.training_category,
    notes: r.notes,
    receipt_name: r.receipt_name,
    excel_name: r.excel_name,
    status: r.status,
    coordinator_note: r.coordinator_note,
    manager_note: r.manager_note,
    training_date: r.training_date,
    training_time: r.training_time,
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

// ---------- app ----------

const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");

// Security headers + Content-Security-Policy. The single-page UI uses
// inline styles/scripts and Google Fonts, so those two sources are
// allowed explicitly; everything else is same-origin only.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
        imgSrc: ["'self'", "data:", "blob:", "https:"],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  }),
);

const rateLimitHandler = (message) => (req, res) =>
  res.status(429).json({ error: message });

// Broad ceiling for the whole API.
app.use(
  "/api",
  rateLimit({
    windowMs: 15 * 60_000,
    limit: 600,
    standardHeaders: true,
    legacyHeaders: false,
    handler: rateLimitHandler("طلبات كتير في وقت قصير — استنى شوية وحاول مرة أخرى."),
  }),
);
// Login: per-IP ceiling on top of the per-account lockout below.
const loginLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  handler: rateLimitHandler("محاولات دخول كتير — استنى شوية وحاول مرة أخرى."),
});
// Phone-number tracking returns full request rows, so it gets a strict
// limit: 10 lookups per 15 minutes per IP.
const trackPhoneLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  handler: rateLimitHandler("وصلت لحد البحث برقم التليفون دلوقتي — استنى شوية وحاول مرة أخرى، أو تتبّع برقم الطلب."),
});
const trackNumberLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false,
  handler: rateLimitHandler("طلبات كتير في وقت قصير — استنى شوية وحاول مرة أخرى."),
});
const submitLimiter = rateLimit({
  windowMs: 60 * 60_000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false,
  handler: rateLimitHandler("وصلت لحد تقديم الطلبات دلوقتي — حاول مرة أخرى بعد شوية."),
});
const setupLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  handler: rateLimitHandler("محاولات كتير — استنى شوية وحاول مرة أخرى."),
});

app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

// Local-storage file downloads — authenticated: either a valid signed
// link (one hour, issued by getFileUrl to a signed-in staff account) or
// a staff session token in the Authorization header.
if (!storageEnabled) {
  app.get("/files/:key", async (req, res) => {
    const key = req.params.key;
    const exp = Number(req.query.exp || 0);
    const sig = String(req.query.sig || "");
    let authorized = false;
    if (sig && exp > Date.now()) {
      const expected = fileSignature(key, exp);
      authorized =
        sig.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
    }
    if (!authorized) {
      const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
      authorized = Boolean(await findSessionUser(token).catch(() => null));
    }
    if (!authorized)
      return res.status(401).json({ error: "لازم تسجّل دخول فريق المعهد الأول لتنزيل الملفات." });
    const file = path.resolve(UPLOAD_DIR, key);
    if (!file.startsWith(path.resolve(UPLOAD_DIR) + path.sep))
      return res.status(400).send("Bad path");
    if (!fs.existsSync(file)) return res.status(404).send("Not found");
    res.download(file, req.query.name || path.basename(key));
  });
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
});

// ---------- first-run setup (only while no staff accounts exist) ----------

app.get("/api/setupStatus", setupLimiter, async (req, res) => {
  try {
    res.json({ needs_setup: (await countUsers()) === 0 });
  } catch {
    res.json({ needs_setup: false });
  }
});

app.post("/api/setupAccounts", setupLimiter, async (req, res) => {
  try {
    if ((await countUsers()) > 0)
      return res
        .status(403)
        .json({ error: "حسابات الفريق اتعملت خلاص — الإعداد الأولي مقفول." });
    const salemPassword = String(req.body.salemPassword || "");
    const managerPassword = String(req.body.managerPassword || "");
    if (
      salemPassword.length < MIN_INITIAL_PASSWORD_LENGTH ||
      managerPassword.length < MIN_INITIAL_PASSWORD_LENGTH
    )
      return res.status(400).json({
        error: `كلمات المرور لازم تكون ${MIN_INITIAL_PASSWORD_LENGTH} حرف على الأقل — اختر كلمات مرور قوية للحسابين.`,
      });
    await createStaffAccounts(salemPassword, managerPassword);
    res.json({ ok: true });
  } catch (err) {
    // A unique-violation here means a parallel setup already created
    // the accounts — the setup is closed either way.
    if (err.code === "23505")
      return res
        .status(403)
        .json({ error: "حسابات الفريق اتعملت خلاص — الإعداد الأولي مقفول." });
    console.error(err);
    res.status(500).json({ error: "تعذّر إنشاء الحسابات — حاول مرة أخرى." });
  }
});

// Trainee submission (multipart: receipt + excel files).
app.post(
  "/api/submitRequest",
  submitLimiter,
  upload.fields([
    { name: "receipt", maxCount: 1 },
    { name: "excel", maxCount: 1 },
  ]),
  async (req, res) => {
    try {
      const { traineeName, phone, organization, trainingCategory, trainingType, notes } = req.body;
      if (!traineeName || traineeName.trim().length < 2)
        return res.status(400).json({ error: "اكتب الاسم بالكامل." });
      if (!phone || phone.trim().length < 7)
        return res.status(400).json({ error: "اكتب رقم التليفون." });
      if (!organization || organization.trim().length < 2)
        return res.status(400).json({ error: "اكتب اسم الجهة." });
      if (!["internal", "external"].includes(trainingCategory))
        return res.status(400).json({ error: "اختر نوع التدريب: داخلي أو خارجي." });
      if (!["basic", "simulation"].includes(trainingType))
        return res.status(400).json({ error: "اختر دورة متاحة لنوع التدريب الذي اخترته." });
      const receipt = req.files?.receipt?.[0];
      const excel = req.files?.excel?.[0];
      if (!receipt || !excel)
        return res.status(400).json({ error: "ارفع صورة الإيصال وشيت الإكسل." });
      // Content-checked: JPEG/PNG/WebP only — SVG and any other content
      // is rejected whatever the file name or declared type says.
      const receiptType = sniffImageType(receipt.buffer);
      if (!receiptType)
        return res.status(400).json({
          error: "صورة الإيصال لازم تكون صورة JPEG أو PNG أو WebP — ملفات SVG وغيرها مرفوضة.",
        });
      const excelName = excel.originalname.toLowerCase();
      if (!/\.(xlsx|xls|csv)$/.test(excelName))
        return res.status(400).json({ error: "شيت البيانات لازم يكون ملف إكسل (.xlsx أو .xls)." });

      const stamp = `${Date.now()}-${randomHex(4)}`;
      const receiptKey = `requests/${stamp}-receipt`;
      const excelKey = `requests/${stamp}-sheet`;
      await Promise.all([
        storeFile(receiptKey, receipt.buffer, receiptType),
        storeFile(excelKey, excel.buffer, excel.mimetype),
      ]);
      const { rows } = await pool.query(
        `INSERT INTO requests
           (trainee_name, phone, organization, training_type, training_category,
            notes, receipt_name, receipt_mime, receipt_key, excel_name, excel_key)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         RETURNING id`,
        [
          traineeName.trim(), phone.trim(), organization.trim(), trainingType,
          trainingCategory, notes?.trim() || null, receipt.originalname,
          receiptType, receiptKey, excel.originalname, excelKey,
        ],
      );
      res.json({ id: rows[0].id });
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: "تعذّر حفظ الطلب — حاول مرة أخرى." });
    }
  },
);

// Trainee tracking by phone (full rows for the phone's owner) — strict
// rate limit above, since a phone number enumerates a person's rows.
app.post("/api/trackByPhone", trackPhoneLimiter, async (req, res) => {
  const { phone } = req.body;
  const { rows } = await pool.query(
    "SELECT * FROM requests WHERE phone = $1 ORDER BY id DESC LIMIT 10",
    [phone],
  );
  res.json({ requests: rows.map(requestOut) });
});

// Trainee tracking by request number — status-only projection, exactly
// like the Muse version: request numbers are sequential, so no name,
// phone, or organization is exposed here.
app.post("/api/trackByNumber", trackNumberLimiter, async (req, res) => {
  const n = Number(req.body.requestNumber);
  if (!Number.isInteger(n) || n <= 0)
    return res.status(400).json({ error: "اكتب رقم الطلب." });
  const { rows } = await pool.query("SELECT * FROM requests WHERE id = $1", [n]);
  const r = rows[0];
  if (!r) return res.json({ found: false, request: null });
  res.json({
    found: true,
    request: {
      id: r.id,
      training_type: r.training_type,
      training_category: r.training_category,
      status: r.status,
      coordinator_note: r.coordinator_note,
      manager_note: r.manager_note,
      training_date: r.training_date,
      training_time: r.training_time,
      created_at: r.created_at,
    },
  });
});

// ---------- login attempts: logging, progressive delay, lockout ----------

async function logLoginAttempt(username, ip, success) {
  await pool.query(
    "INSERT INTO login_attempts (username, ip, success) VALUES ($1, $2, $3)",
    [username, ip || null, success],
  );
}

// Failed attempts inside the lock window, and when the most recent one
// happened. LOGIN_MAX_FAILURES failures lock the account until
// LOGIN_LOCK_MINUTES have passed since that last failure.
async function recentFailures(username) {
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS n, MAX(created_at) AS last_at
     FROM login_attempts
     WHERE username = $1 AND success = false
       AND created_at > now() - ($2 || ' minutes')::interval`,
    [username, String(LOGIN_LOCK_MINUTES)],
  );
  return { count: rows[0].n, lastAt: rows[0].last_at };
}

// Staff login — same specific error messages as the Muse version.
app.post("/api/staffLogin", loginLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const ip = req.ip || "";
  // Keep the attempts log small: drop rows older than a week.
  await pool.query(
    "DELETE FROM login_attempts WHERE created_at < now() - interval '7 days'",
  ).catch(() => {});
  const { rows } = await pool.query(
    "SELECT * FROM users WHERE username = $1",
    [username],
  );
  const user = rows[0];
  if (!user) {
    await logLoginAttempt(username, ip, false).catch(() => {});
    await sleep(500);
    return res.status(401).json({ error: "اسم المستخدم غير صحيح — تأكد من اسم المستخدم وحاول مرة أخرى." });
  }
  const failures = await recentFailures(username);
  if (failures.count >= LOGIN_MAX_FAILURES) {
    const unlockAt =
      new Date(failures.lastAt).getTime() + LOGIN_LOCK_MINUTES * 60_000;
    if (Date.now() < unlockAt)
      return res.status(429).json({
        error: `تم إيقاف تسجيل الدخول لهذا الحساب مؤقتاً بعد ${LOGIN_MAX_FAILURES} محاولات فاشلة — حاول مرة أخرى بعد ${LOGIN_LOCK_MINUTES} دقيقة.`,
      });
  }
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) {
    await logLoginAttempt(username, ip, false).catch(() => {});
    // Progressive delay: each failure inside the window answers slower
    // (0.5s, 1s, 2s, 4s, capped at 8s).
    const attemptNo = failures.count + 1;
    await sleep(Math.min(250 * 2 ** attemptNo, 8000));
    return res.status(401).json({ error: "كلمة المرور غير صحيحة — تأكد من كلمة المرور وحاول مرة أخرى." });
  }
  // Success clears the failure counter for this account.
  await pool.query(
    "DELETE FROM login_attempts WHERE username = $1 AND success = false",
    [username],
  ).catch(() => {});
  await logLoginAttempt(username, ip, true).catch(() => {});
  const token = randomHex(24);
  await pool.query("INSERT INTO sessions (token, user_id) VALUES ($1, $2)", [token, user.id]);
  res.json({ token, username: user.username, role: user.role, display_name: user.display_name });
});

app.post("/api/staffSession", async (req, res) => {
  const user = await requireStaff(req, res);
  if (!user) return;
  res.json({
    logged_in: true,
    username: user.username,
    role: user.role,
    display_name: user.display_name,
    must_change_password: false,
  });
});

app.post("/api/staffLogout", async (req, res) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  await pool.query("DELETE FROM sessions WHERE token = $1", [token]);
  res.json({ ok: true });
});

app.post("/api/changePassword", async (req, res) => {
  const user = await requireStaff(req, res);
  if (!user) return;
  const { currentPassword, newPassword } = req.body;
  if (!newPassword || newPassword.length < 6)
    return res.status(400).json({ error: "كلمة المرور الجديدة لازم تكون ٦ أحرف على الأقل." });
  const ok = await bcrypt.compare(String(currentPassword || ""), user.password_hash);
  if (!ok)
    return res.status(400).json({ error: "كلمة المرور الحالية غير صحيحة." });
  const hash = await bcrypt.hash(String(newPassword), BCRYPT_ROUNDS);
  await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [
    hash, user.id,
  ]);
  // Changing the password revokes every OTHER open session of this
  // account; the session making the change stays signed in.
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  await pool.query("DELETE FROM sessions WHERE user_id = $1 AND token <> $2", [
    user.id, token,
  ]);
  res.json({ ok: true });
});

app.post("/api/listRequests", async (req, res) => {
  const user = await requireStaff(req, res);
  if (!user) return;
  const { bucket } = req.body;
  let rows;
  switch (bucket) {
    case "inbox":
      ({ rows } = await pool.query(
        "SELECT * FROM requests WHERE status = 'pending_coordinator' ORDER BY id ASC"));
      break;
    case "awaiting_manager":
      ({ rows } = await pool.query(
        "SELECT * FROM requests WHERE status = 'pending_manager' ORDER BY id ASC"));
      break;
    case "scheduled":
      ({ rows } = await pool.query(
        "SELECT * FROM requests WHERE status = 'scheduled' ORDER BY training_date ASC, id ASC"));
      break;
    case "rejected":
      ({ rows } = await pool.query(
        "SELECT * FROM requests WHERE status IN ('rejected_coordinator','rejected_manager') ORDER BY id DESC"));
      break;
    default:
      ({ rows } = await pool.query("SELECT * FROM requests ORDER BY id DESC LIMIT 200"));
  }
  res.json({ requests: rows.map(requestOut) });
});

app.post("/api/getFileUrl", async (req, res) => {
  const user = await requireStaff(req, res);
  if (!user) return;
  const { requestId, kind } = req.body;
  const { rows } = await pool.query("SELECT * FROM requests WHERE id = $1", [requestId]);
  const r = rows[0];
  if (!r) return res.status(404).json({ error: "الطلب غير موجود." });
  const key = kind === "receipt" ? r.receipt_key : r.excel_key;
  const importedUrl = kind === "receipt" ? r.receipt_url : r.excel_url;
  if (key) {
    const name = kind === "receipt" ? r.receipt_name : r.excel_name;
    return res.json({ url: await signedFileUrl(key, name) });
  }
  if (importedUrl) return res.json({ url: importedUrl });
  res.status(404).json({ error: "الملف غير موجود في التخزين." });
});

app.post("/api/coordinatorDecide", async (req, res) => {
  const user = await requireStaff(req, res, "coordinator");
  if (!user) return;
  const { requestId, decision, note } = req.body;
  const { rows } = await pool.query("SELECT * FROM requests WHERE id = $1", [requestId]);
  const r = rows[0];
  if (!r) return res.status(404).json({ error: "الطلب غير موجود." });
  if (r.status !== "pending_coordinator")
    return res.status(400).json({ error: "هذا الطلب تم البتّ فيه من قبل." });
  await pool.query(
    "UPDATE requests SET status = $1, coordinator_note = $2, updated_at = now() WHERE id = $3",
    [decision === "approve" ? "pending_manager" : "rejected_coordinator", note || null, requestId],
  );
  res.json({ ok: true });
});

app.post("/api/managerDecide", async (req, res) => {
  const user = await requireStaff(req, res, "manager");
  if (!user) return;
  const { requestId, decision, trainingDate, trainingTime, note } = req.body;
  const { rows } = await pool.query("SELECT * FROM requests WHERE id = $1", [requestId]);
  const r = rows[0];
  if (!r) return res.status(404).json({ error: "الطلب غير موجود." });
  if (r.status !== "pending_manager")
    return res.status(400).json({ error: "هذا الطلب ليس في انتظار قرار المدير." });
  if (decision === "approve") {
    if (!trainingDate || !/^\d{4}-\d{2}-\d{2}$/.test(trainingDate))
      return res.status(400).json({ error: "اختر تاريخ التدريب" });
    if (!["morning", "evening"].includes(trainingTime))
      return res.status(400).json({ error: "اختر فترة التدريب: صباحي أو مسائي" });
    await pool.query(
      `UPDATE requests SET status = 'scheduled', training_date = $1,
       training_time = $2, manager_note = $3, updated_at = now() WHERE id = $4`,
      [trainingDate, trainingTime, note || null, requestId],
    );
  } else {
    await pool.query(
      "UPDATE requests SET status = 'rejected_manager', manager_note = $1, updated_at = now() WHERE id = $2",
      [note || null, requestId],
    );
  }
  res.json({ ok: true });
});

app.post("/api/listDateFolders", async (req, res) => {
  const user = await requireStaff(req, res);
  if (!user) return;
  const { rows } = await pool.query(
    "SELECT * FROM requests WHERE status = 'scheduled' ORDER BY training_date ASC, id ASC",
  );
  const byDate = new Map();
  for (const r of rows) {
    const key = r.training_date || "—";
    if (!byDate.has(key)) byDate.set(key, []);
    byDate.get(key).push(requestOut(r));
  }
  res.json({
    folders: [...byDate.entries()].map(([date, list]) => ({
      date, count: list.length, requests: list,
    })),
  });
});

// Import the JSON produced by the Muse version's "تصدير بيانات النظام"
// (staff dashboard -> التشغيل الخارجي tab). Staff-only. Rows keep their
// original ids, statuses, dates and notes; receipt/Excel files stay in
// the Muse version's storage and are linked via receipt_url/excel_url
// (a copy of each file can also be downloaded from the Muse dashboard).
// Re-running the import skips ids that already exist.
app.post("/api/importExport", async (req, res) => {
  const user = await requireStaff(req, res);
  if (!user) return;
  const rowsIn = req.body?.requests;
  if (!Array.isArray(rowsIn))
    return res.status(400).json({ error: "ملف التصدير غير صالح." });
  let imported = 0;
  let skipped = 0;
  // Only absolute http(s) URLs are kept as file links. The Muse
  // version's export currently emits storage-relative paths, which
  // cannot resolve from this deployment — those rows import with no
  // file link, and the files themselves are downloaded from the Muse
  // dashboard's request cards and re-uploaded here.
  const absUrl = (u) =>
    typeof u === "string" && /^https?:\/\//.test(u) ? u : null;
  for (const r of rowsIn) {
    const result = await pool.query(
      `INSERT INTO requests
         (id, trainee_name, phone, organization, training_type, training_category,
          notes, receipt_name, excel_name, receipt_url, excel_url, status,
          coordinator_note, manager_note, training_date, training_time,
          created_at, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
       ON CONFLICT (id) DO NOTHING`,
      [
        r.id, r.trainee_name, r.phone, r.organization, r.training_type,
        r.training_category, r.notes, r.receipt_name, r.excel_name,
        absUrl(r.receipt_download_url), absUrl(r.excel_download_url),
        r.status, r.coordinator_note, r.manager_note, r.training_date,
        r.training_time, r.created_at || new Date(), r.updated_at || new Date(),
      ],
    );
    if (result.rowCount > 0) imported += 1; else skipped += 1;
  }
  // Keep the serial sequence ahead of imported ids.
  await pool.query(
    "SELECT setval('requests_id_seq', COALESCE((SELECT MAX(id) FROM requests), 1))",
  );
  res.json({ ok: true, imported, skipped });
});

app.listen(PORT, () => {
  console.log(`Institute training system (external) listening on :${PORT}`);
  console.log(`File storage: ${storageEnabled ? `Supabase bucket "${SUPABASE_BUCKET}"` : "local ./uploads (trial only)"}`);
  bootstrapAccounts();
});
