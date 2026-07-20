// server.js  —  GreenThumb (STARTER / VULNERABLE build)
// CYSE 411 · Assignment 3
//
// This file ships with intentional security defects, tagged FIX 1 .. FIX 5 in
// the comments below. Each tag matches a task in README.md. Your job is to
// close every one of them WITHOUT breaking the feature it belongs to.
// Search this file for "FIX 1", "FIX 2", ... to find each defect.

const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { initDb, all, get, run } = require('./lib/db');

const app = express();
const PORT = process.env.PORT || 3000;

// ---- FIX 5 (part B): CONTENT SECURITY POLICY --------------------------------
// Sent on every response, ABOVE the routes, so the browser gets it for all
// pages and static assets. All of this app's JS lives in /app.js and all its
// CSS in /styles.css — there are no inline <script>, style="", or on...=
// handlers — so a 'self'-only policy locks the page down without breaking it.
// Because inline handlers are refused, an injected onerror= will not run even
// if some encoding bug ever let markup through: defense in depth.
app.use((req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; " +
      "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  );
  next();
});

app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

// Encode the five HTML-significant characters so untrusted text is rendered as
// literal text, never parsed as markup. Used everywhere user input reaches a page.
function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Allow-list of user-selectable sort options → known-safe SQL fragments. An
// identifier/keyword like a column name or DESC cannot be bound with "?", so
// the only safe way to accept a "sort" input is to map it to a vetted fragment.
const SORT_OPTIONS = {
  'created_at DESC': 'created_at DESC',
  'created_at ASC': 'created_at ASC',
  title: 'title ASC',
  'title DESC': 'title DESC',
  species: 'species ASC',
  'species DESC': 'species DESC',
};

// ---------------------------------------------------------------------------
// Tiny in-memory session store:  token -> username
// ---------------------------------------------------------------------------
const sessions = new Map();

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((pair) => {
    const i = pair.indexOf('=');
    if (i > -1) out[pair.slice(0, i).trim()] = decodeURIComponent(pair.slice(i + 1).trim());
  });
  return out;
}

function currentUser(req) {
  const sid = parseCookies(req).sid;
  return sid && sessions.has(sid) ? sessions.get(sid) : null;
}

// ---------------------------------------------------------------------------
// HTML layout helper. All pages share this shell.
// ---------------------------------------------------------------------------
function layout(title, body, req) {
  const user = currentUser(req);
  const nav = user
    ? `<a href="/me">${user}</a> · <a href="/logout">log out</a>`
    : `<a href="/login">log in</a>`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} · GreenThumb</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header class="topbar">
    <a class="brand" href="/">🌱 GreenThumb</a>
    <form class="search" action="/search" method="get">
      <input name="q" placeholder="Search listings…" aria-label="Search listings">
    </form>
    <nav>${nav}</nav>
  </header>
  <main>${body}</main>
  <footer>GreenThumb · a CYSE 411 teaching app · not for production use</footer>
  <script src="/app.js"></script>
</body>
</html>`;
}

// ===========================================================================
// Home
// ===========================================================================
app.get('/', (req, res) => {
  const listings = all(
    `SELECT id, title, species, location FROM listings ORDER BY created_at DESC`
  );
  const cards = listings
    .map(
      (l) => `<article class="card">
        <h2><a href="/listing/${l.id}">${l.title}</a></h2>
        <p class="species">${l.species}</p>
        <p class="meta">📍 ${l.location}</p>
      </article>`
    )
    .join('');
  res.send(layout('Home', `<h1>Recent swaps</h1><div class="grid">${cards}</div>`, req));
});

// ===========================================================================
// Search
// ===========================================================================
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  const sort = req.query.sort || 'created_at DESC';

  // ---- FIX 2: SQL INJECTION (data extraction) ---------------------------
  // The search value is now bound with "?" placeholders, so the engine treats
  // it as pure data — a UNION payload is searched for literally, not executed.
  // The ORDER BY cannot be bound (it is an identifier/keyword, not a value), so
  // the raw "sort" input is mapped through an allow-list and never reaches SQL.
  const orderBy = SORT_OPTIONS[sort] || 'created_at DESC';
  const like = `%${q}%`;
  const sql =
    `SELECT id, title, species, location FROM listings ` +
    `WHERE title LIKE ? OR species LIKE ? ` +
    `ORDER BY ${orderBy}`;

  let rows = [];
  let error = null;
  try {
    rows = all(sql, [like, like]);
  } catch (e) {
    error = e.message;
  }

  const results = rows
    .map(
      (r) => `<article class="card">
        <h2><a href="/listing/${r.id}">${r.title}</a></h2>
        <p class="species">${r.species}</p>
        <p class="meta">📍 ${r.location}</p>
      </article>`
    )
    .join('');

  // ---- FIX 3: REFLECTED XSS ---------------------------------------------
  // The search term is HTML-encoded before it is echoed, so a payload like
  // <img src=x onerror=...> is shown as literal text instead of being parsed
  // as a tag by the browser.
  const heading = `<h1>Search</h1><p class="note">Showing results for “${escapeHtml(q)}”</p>`;

  const bodyErr = error ? `<p class="error">Query error: ${error}</p>` : '';
  const list = rows.length ? `<div class="grid">${results}</div>` : '<p>No matches.</p>';
  res.send(layout('Search', heading + bodyErr + list, req));
});

// ===========================================================================
// Login / logout
// ===========================================================================
app.get('/login', (req, res) => {
  const failed = req.query.failed ? '<p class="error">Invalid credentials.</p>' : '';
  res.send(
    layout(
      'Log in',
      `<h1>Log in</h1>${failed}
       <form class="stack" action="/login" method="post">
         <label>Username <input name="username" autocomplete="username"></label>
         <label>Password <input name="password" type="password" autocomplete="current-password"></label>
         <button type="submit">Log in</button>
       </form>`,
      req
    )
  );
});

app.post('/login', (req, res) => {
  const { username = '', password = '' } = req.body;

  // ---- FIX 1: SQL INJECTION (authentication bypass) ---------------------
  // The credentials are now bound as parameters, so the engine treats them as
  // pure data. A username of  curator' --  is looked up as that literal string
  // (which does not exist), and the password comparison always runs.
  let user = null;
  try {
    user = get(
      `SELECT id, username FROM users WHERE username = ? AND password = ?`,
      [username, password]
    );
  } catch (e) {
    // fall through to failure
  }

  if (!user) return res.redirect('/login?failed=1');

  const token = crypto.randomBytes(16).toString('hex');
  sessions.set(token, user.username);

  // ---- FIX 5 (part A): SESSION COOKIE HARDENING -------------------------
  // HttpOnly  → document.cookie can no longer read sid, so an XSS payload
  //             cannot exfiltrate the session id.
  // SameSite=Strict → the browser will not attach sid to requests originating
  //             from other sites (a CSRF safeguard).
  // Secure    → only added behind HTTPS; on plain-HTTP localhost the browser
  //             would drop a Secure cookie, so we set it conditionally.
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  let cookie = `sid=${token}; Path=/; HttpOnly; SameSite=Strict`;
  if (isHttps) cookie += '; Secure';
  res.setHeader('Set-Cookie', cookie);
  res.redirect('/me');
});

app.get('/logout', (req, res) => {
  const sid = parseCookies(req).sid;
  if (sid) sessions.delete(sid);
  res.setHeader('Set-Cookie', 'sid=; Path=/; Max-Age=0');
  res.redirect('/');
});

// ===========================================================================
// Profile (requires a session — proves what a stolen cookie is worth)
// ===========================================================================
app.get('/me', (req, res) => {
  const user = currentUser(req);
  if (!user) return res.redirect('/login');
  const mine = all(
    `SELECT id, title, species FROM listings WHERE user_id = (SELECT id FROM users WHERE username = ?) ORDER BY created_at DESC`,
    [user]
  );
  const list = mine.length
    ? mine.map((l) => `<li><a href="/listing/${l.id}">${l.title}</a> — ${l.species}</li>`).join('')
    : '<li>You have no listings yet.</li>';
  res.send(
    layout('Profile', `<h1>Hello, ${user}</h1><p>Your listings:</p><ul>${list}</ul>`, req)
  );
});

// ===========================================================================
// Listing detail (comments are rendered server-side)
// ===========================================================================
app.get('/listing/:id', (req, res) => {
  const l = get(`SELECT * FROM listings WHERE id = ?`, [Number(req.params.id)]);
  if (!l) return res.status(404).send(layout('Not found', '<h1>Listing not found</h1>', req));

  const comments = all(
    `SELECT author, body, created_at FROM comments WHERE listing_id = ? ORDER BY created_at ASC`,
    [l.id]
  );

  // ---- FIX 4: STORED XSS ------------------------------------------------
  // Comments are still stored verbatim, but every untrusted field (body AND
  // author — an author can be a guest-controlled value too) is HTML-encoded on
  // output, so stored markup is rendered as text and can never execute.
  const commentsHtml = comments.length
    ? comments
        .map(
          (c) => `<div class="comment">
             <p class="comment-body">${escapeHtml(c.body)}</p>
             <p class="comment-meta">— ${escapeHtml(c.author)}, ${escapeHtml(c.created_at)}</p>
           </div>`
        )
        .join('')
    : '<p>No comments yet. Be the first!</p>';

  // Description comes from a trusted seed row, so it is printed as-is.
  const body = `
    <a class="back" href="/">← all swaps</a>
    <h1>${l.title}</h1>
    <p class="species">${l.species}</p>
    <p class="meta">📍 ${l.location} · posted ${l.created_at}</p>
    <p class="desc">${l.description}</p>

    <div id="share-banner" data-listing="${l.id}"></div>

    <section class="comments">
      <h2>Comments</h2>
      <div id="comments">${commentsHtml}</div>
      <form class="stack" action="/listing/${l.id}/comments" method="post">
        <label>Add a comment
          <textarea name="body" rows="3" placeholder="Say something nice…"></textarea>
        </label>
        <button type="submit">Post comment</button>
      </form>
    </section>`;
  res.send(layout(l.title, body, req));
});

// Post a comment (body is stored verbatim — see FIX 4)
app.post('/listing/:id/comments', (req, res) => {
  const id = Number(req.params.id);
  const author = currentUser(req) || 'guest';
  const body = req.body.body || '';
  run(`INSERT INTO comments (listing_id, author, body, created_at) VALUES (?, ?, ?, ?)`, [
    id,
    author,
    body,
    new Date().toISOString().slice(0, 16).replace('T', ' '),
  ]);
  res.redirect(`/listing/${id}`);
});

// ---------------------------------------------------------------------------
// FIX 5 (part B): CONTENT SECURITY POLICY — implemented as the middleware at
// the top of this file (above the routes) so it applies to every response.
// ---------------------------------------------------------------------------

initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`GreenThumb (vulnerable build) → http://localhost:${PORT}`);
  });
});
