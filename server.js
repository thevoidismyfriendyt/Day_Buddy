const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');

const PORT = process.env.PORT || 3002;
const DB_PATH = path.join(__dirname, 'daybuddy.sqlite');
const SESSION_COOKIE = 'daybuddy_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 60; // 60 days

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    name_lower TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS account_state (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id),
    data TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
`);

function sanitizeId(name){
  return name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'buddy';
}
function uniqueAccountId(name){
  let id = sanitizeId(name);
  let n = 2;
  const exists = db.prepare('SELECT 1 FROM accounts WHERE id = ?');
  while (exists.get(id)) { id = sanitizeId(name) + '_' + n; n++; }
  return id;
}
function createSession(accountId){
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  db.prepare('INSERT INTO sessions (token, account_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(token, accountId, now, now + SESSION_TTL_MS);
  return token;
}
function getSessionAccount(token){
  if (!token) return null;
  const row = db.prepare('SELECT account_id, expires_at FROM sessions WHERE token = ?').get(token);
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  return db.prepare('SELECT id, name FROM accounts WHERE id = ?').get(row.account_id);
}

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

function requireAuth(req, res, next){
  const account = getSessionAccount(req.cookies[SESSION_COOKIE]);
  if (!account) return res.status(401).json({ error: 'Not logged in.' });
  req.account = account;
  next();
}

app.post('/api/signup', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !username.trim()) return res.status(400).json({ error: 'Please enter a username.' });
  if (!password || password.length < 4) return res.status(400).json({ error: 'Password should be at least 4 characters.' });
  const nameLower = username.trim().toLowerCase();
  const existing = db.prepare('SELECT 1 FROM accounts WHERE name_lower = ?').get(nameLower);
  if (existing) return res.status(409).json({ error: 'That username is taken, try another.' });

  const id = uniqueAccountId(username);
  const hash = bcrypt.hashSync(password, 10);
  const now = Date.now();
  db.prepare('INSERT INTO accounts (id, name, name_lower, password_hash, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(id, username.trim(), nameLower, hash, now);
  db.prepare('INSERT INTO account_state (account_id, data, updated_at) VALUES (?, ?, ?)')
    .run(id, '{}', now);

  const token = createSession(id);
  res.cookie(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'lax', maxAge: SESSION_TTL_MS });
  res.json({ id, name: username.trim() });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Enter your username and password.' });
  const account = db.prepare('SELECT * FROM accounts WHERE name_lower = ?').get(username.trim().toLowerCase());
  if (!account) return res.status(404).json({ error: 'No account found with that username.' });
  if (!bcrypt.compareSync(password, account.password_hash)) {
    return res.status(401).json({ error: "That password doesn't match. Try again." });
  }
  const token = createSession(account.id);
  res.cookie(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'lax', maxAge: SESSION_TTL_MS });
  res.json({ id: account.id, name: account.name });
});

app.post('/api/logout', (req, res) => {
  const token = req.cookies[SESSION_COOKIE];
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.clearCookie(SESSION_COOKIE);
  res.json({ ok: true });
});

app.post('/api/change-password', requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(req.account.id);
  if (!bcrypt.compareSync(currentPassword || '', account.password_hash)) {
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }
  if (!newPassword || newPassword.length < 4) {
    return res.status(400).json({ error: 'New password should be at least 4 characters.' });
  }
  const hash = bcrypt.hashSync(newPassword, 10);
  db.prepare('UPDATE accounts SET password_hash = ? WHERE id = ?').run(hash, account.id);
  res.json({ ok: true });
});

app.get('/api/me', (req, res) => {
  const account = getSessionAccount(req.cookies[SESSION_COOKIE]);
  if (!account) return res.status(401).json({ error: 'Not logged in.' });
  res.json({ id: account.id, name: account.name });
});

app.get('/api/state', requireAuth, (req, res) => {
  const row = db.prepare('SELECT data FROM account_state WHERE account_id = ?').get(req.account.id);
  res.json({ data: row ? JSON.parse(row.data) : {} });
});

app.put('/api/state', requireAuth, (req, res) => {
  const data = JSON.stringify(req.body || {});
  db.prepare('INSERT INTO account_state (account_id, data, updated_at) VALUES (?, ?, ?) ON CONFLICT(account_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at')
    .run(req.account.id, data, Date.now());
  res.json({ ok: true });
});

// Serve only index.html — never the whole project directory (that would leak
// server.js, package.json, and the SQLite database itself, including every
// account's password hash, to anyone who requests it by name).
app.get(['/', '/index.html'], (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.listen(PORT, () => console.log('DayBuddy server listening on port ' + PORT));
