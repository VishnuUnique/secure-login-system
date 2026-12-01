"use strict";

const express = require("express");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");
const Database = require("better-sqlite3");
const bcrypt = require("bcrypt");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const { authenticator } = require("otplib");
const QRCode = require("qrcode");
const crypto = require("crypto");
const { AsyncLocalStorage } = require("async_hooks");
const path = require("path");
const fs = require("fs");

const app = express();
const requestContext = new AsyncLocalStorage();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";
const sessionSecret = process.env.SESSION_SECRET;

if (!sessionSecret || sessionSecret.length < 32) {
  console.error("Set SESSION_SECRET to a random value of at least 32 characters.");
  process.exit(1);
}

const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "app.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    two_factor_secret TEXT,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const SQLiteStore = SQLiteStoreFactory(session);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(express.json({ limit: "10kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir, table: "sessions" }),
  name: "sid",
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "strict",
    maxAge: 1000 * 60 * 30
  }
}));
app.use(express.static(path.join(__dirname, "public")));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: "Too many attempts. Please wait 15 minutes and try again."
});
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

function escapeHtml(value = "") {
  return String(value).replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[ch]);
}

function page(title, body, user = null, message = "") {
  const nav = user
    ? `<a href="/dashboard">Dashboard</a><form class="inline" method="post" action="/logout">
         <input type="hidden" name="_csrf" value="${csrfToken()}"><button class="nav-button">Log out</button>
       </form>`
    : `<a href="/login">Login</a><a href="/register">Register</a>`;
  return `<!doctype html>
  <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)} | Secure Login</title><link rel="stylesheet" href="/styles.css"></head>
  <body><header class="topbar"><a class="brand" href="/">Secure Login</a><nav>${nav}</nav></header>
  <main class="container">${message ? `<div class="notice" role="status">${escapeHtml(message)}</div>` : ""}${body}</main>
  <footer>Demo project · Use HTTPS and review deployment settings before production use.</footer></body></html>`;
}

function csrfToken() {
  const req = requestContext.getStore();
  if (!req) return "";
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  return req.session.csrfToken;
}
app.use((req, res, next) => requestContext.run(req, next));
// CSRF protection for all state-changing form requests.
app.use((req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const sent = req.body && req.body._csrf;
  const expected = req.session.csrfToken;
  if (!sent || !expected || sent.length !== expected.length ||
      !crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected))) {
    return res.status(403).send(page("Request blocked", "<section class='panel'><h1>Request blocked</h1><p>Refresh the page and try again.</p></section>"));
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.redirect("/login");
  const user = db.prepare("SELECT id, name, email, two_factor_enabled FROM users WHERE id = ?").get(req.session.userId);
  if (!user) {
    req.session.destroy(() => res.redirect("/login"));
    return;
  }
  req.user = user;
  next();
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}
function validPassword(password) {
  return typeof password === "string" && password.length >= 10 &&
    password.length <= 72 && /[a-z]/.test(password) &&
    /[A-Z]/.test(password) && /\d/.test(password);
}
function csrfField() { return `<input type="hidden" name="_csrf" value="${csrfToken()}">`; }

app.get("/", (req, res) => {
  if (req.session.userId) return res.redirect("/dashboard");
  res.send(page("Welcome", `<section class="hero panel"><p class="eyebrow">ACCOUNT SECURITY</p>
    <h1>A safer way to sign in.</h1><p>Create an account, sign in with a securely hashed password, and optionally add an authenticator-app verification step.</p>
    <div class="actions"><a class="button" href="/register">Create account</a><a class="button secondary" href="/login">Sign in</a></div>
  </section>`));
});

app.get("/register", (req, res) => {
  res.send(page("Register", `<section class="panel narrow"><h1>Create account</h1>
    <form method="post" action="/register">
      ${csrfField()}
      <label>Full name<input name="name" required maxlength="80" autocomplete="name"></label>
      <label>Email address<input type="email" name="email" required maxlength="254" autocomplete="email"></label>
      <label>Password<input type="password" name="password" required minlength="10" maxlength="72" autocomplete="new-password"></label>
      <p class="hint">At least 10 characters, including uppercase, lowercase and a number.</p>
      <label>Confirm password<input type="password" name="confirmPassword" required maxlength="72" autocomplete="new-password"></label>
      <button class="button full">Register</button>
    </form><p class="muted">Already registered? <a href="/login">Sign in</a></p></section>`));
});

app.post("/register", registerLimiter, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = req.body.password || "";
  const confirm = req.body.confirmPassword || "";
  if (name.length < 2 || name.length > 80 || /[<>]/.test(name))
    return res.status(400).send(page("Register", "<section class='panel narrow'><h1>Invalid name</h1><p>Enter a name between 2 and 80 characters.</p><a href='/register'>Try again</a></section>"));
  if (!validEmail(email))
    return res.status(400).send(page("Register", "<section class='panel narrow'><h1>Invalid email</h1><p>Enter a valid email address.</p><a href='/register'>Try again</a></section>"));
  if (!validPassword(password))
    return res.status(400).send(page("Register", "<section class='panel narrow'><h1>Password does not meet the rules</h1><p>Use 10–72 characters with uppercase, lowercase and a number.</p><a href='/register'>Try again</a></section>"));
  if (password !== confirm)
    return res.status(400).send(page("Register", "<section class='panel narrow'><h1>Passwords do not match</h1><a href='/register'>Try again</a></section>"));
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)").run(name, email, hash);
    req.session.regenerate(err => {
      if (err) return res.status(500).send("Could not create session.");
      req.session.userId = Number(result.lastInsertRowid);
      req.session.save(() => res.redirect("/dashboard"));
    });
  } catch (err) {
    if (String(err.code).includes("SQLITE_CONSTRAINT"))
      return res.status(409).send(page("Register", "<section class='panel narrow'><h1>Email already registered</h1><a href='/login'>Sign in instead</a></section>"));
    console.error(err);
    res.status(500).send("Something went wrong.");
  }
});

app.get("/login", (req, res) => {
  res.send(page("Login", `<section class="panel narrow"><h1>Welcome back</h1>
    <form method="post" action="/login">
      ${csrfField()}
      <label>Email address<input type="email" name="email" required autocomplete="email"></label>
      <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
      <button class="button full">Sign in</button>
    </form><p class="muted">New here? <a href="/register">Create an account</a></p></section>`));
});

app.post("/login", loginLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
  const ok = user ? await bcrypt.compare(password, user.password_hash) : false;
  if (!ok) return res.status(401).send(page("Login", "<section class='panel narrow'><h1>Sign-in failed</h1><p>Email or password is incorrect.</p><a href='/login'>Try again</a></section>"));
  req.session.regenerate(err => {
    if (err) return res.status(500).send("Could not create session.");
    req.session.pendingUserId = user.id;
    if (user.two_factor_enabled) {
      req.session.save(() => res.redirect("/verify-2fa"));
    } else {
      req.session.userId = user.id;
      delete req.session.pendingUserId;
      req.session.save(() => res.redirect("/dashboard"));
    }
  });
});

app.get("/verify-2fa", (req, res) => {
  if (!req.session.pendingUserId) return res.redirect("/login");
  res.send(page("Two-factor verification", `<section class="panel narrow"><h1>Two-factor verification</h1>
    <p>Enter the 6-digit code from your authenticator app.</p>
    <form method="post" action="/verify-2fa">${csrfField()}
      <label>Authenticator code<input name="token" inputmode="numeric" pattern="[0-9]{6}" minlength="6" maxlength="6" required autocomplete="one-time-code"></label>
      <button class="button full">Verify</button>
    </form></section>`));
});
app.post("/verify-2fa", loginLimiter, (req, res) => {
  const userId = req.session.pendingUserId;
  if (!userId) return res.redirect("/login");
  const user = db.prepare("SELECT id, two_factor_secret FROM users WHERE id = ? AND two_factor_enabled = 1").get(userId);
  const token = String(req.body.token || "");
  if (!user || !/^\d{6}$/.test(token) || !authenticator.check(token, user.two_factor_secret))
    return res.status(401).send(page("Verification failed", "<section class='panel narrow'><h1>Code not accepted</h1><a href='/verify-2fa'>Try again</a></section>"));
  req.session.userId = user.id;
  delete req.session.pendingUserId;
  req.session.save(() => res.redirect("/dashboard"));
});

app.get("/dashboard", requireAuth, (req, res) => {
  const twoFa = req.user.two_factor_enabled
    ? `<span class="status enabled">Enabled</span><form method="post" action="/2fa/disable">${csrfField()}<label>Current password<input type="password" name="password" required></label><label>Authenticator code<input name="token" inputmode="numeric" pattern="[0-9]{6}" required></label><button class="button danger">Disable 2FA</button></form>`
    : `<span class="status">Not enabled</span><form method="post" action="/2fa/setup">${csrfField()}<button class="button secondary">Set up optional 2FA</button></form>`;
  res.send(page("Dashboard", `<section class="panel"><p class="eyebrow">SIGNED IN</p><h1>Hello, ${escapeHtml(req.user.name)}</h1>
    <p>Your account is active. Your password is stored as a bcrypt hash, not plain text.</p>
    <div class="security-row"><div><strong>Two-factor authentication</strong><p class="muted">Add an authenticator-app code as a second sign-in step.</p></div><div>${twoFa}</div></div>
    <p class="hint">For this demo, use a private device and sign out when finished.</p></section>`, req.user));
});

app.post("/2fa/setup", requireAuth, async (req, res) => {
  const secret = authenticator.generateSecret();
  db.prepare("UPDATE users SET two_factor_secret = ?, two_factor_enabled = 0 WHERE id = ?").run(secret, req.user.id);
  req.session.pending2faSecret = secret;
  const otpauth = authenticator.keyuri(req.user.email, "Secure Login Demo", secret);
  const qr = await QRCode.toDataURL(otpauth);
  res.send(page("Set up 2FA", `<section class="panel narrow"><h1>Set up two-factor authentication</h1>
    <p>Scan this QR code with an authenticator app, then enter its current 6-digit code to enable 2FA.</p>
    <img class="qr" src="${qr}" alt="Authenticator setup QR code">
    <p class="hint">If scanning is unavailable, enter this setup key manually: <code>${escapeHtml(secret)}</code></p>
    <form method="post" action="/2fa/confirm">${csrfField()}
      <label>6-digit code<input name="token" inputmode="numeric" pattern="[0-9]{6}" minlength="6" maxlength="6" required></label>
      <button class="button full">Confirm and enable</button>
    </form></section>`, req.user));
});
app.post("/2fa/confirm", requireAuth, (req, res) => {
  const secret = req.session.pending2faSecret;
  const token = String(req.body.token || "");
  if (!secret || !/^\d{6}$/.test(token) || !authenticator.check(token, secret))
    return res.status(400).send(page("2FA setup", "<section class='panel narrow'><h1>Code not accepted</h1><a href='/dashboard'>Return to dashboard and retry setup</a></section>", req.user));
  db.prepare("UPDATE users SET two_factor_enabled = 1, two_factor_secret = ? WHERE id = ?").run(secret, req.user.id);
  delete req.session.pending2faSecret;
  res.redirect("/dashboard");
});
app.post("/2fa/disable", requireAuth, async (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  const passwordOk = await bcrypt.compare(String(req.body.password || ""), user.password_hash);
  const tokenOk = authenticator.check(String(req.body.token || ""), user.two_factor_secret || "invalid");
  if (!passwordOk || !tokenOk)
    return res.status(401).send(page("Disable 2FA", "<section class='panel narrow'><h1>Verification failed</h1><p>Password or authenticator code is incorrect.</p><a href='/dashboard'>Return</a></section>", req.user));
  db.prepare("UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = ?").run(req.user.id);
  res.redirect("/dashboard");
});

app.post("/logout", requireAuth, (req, res) => {
  req.session.destroy(err => {
    res.clearCookie("sid", { httpOnly: true, secure: isProduction, sameSite: "strict" });
    res.redirect("/");
  });
});

app.use((req, res) => res.status(404).send(page("Not found", "<section class='panel'><h1>Page not found</h1><a href='/'>Go home</a></section>")));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send("An unexpected error occurred.");
});

app.listen(PORT, () => console.log(`Secure Login System running at http://localhost:${PORT}`));
