# Assignment 3 - Securing GreenThumb

Notes on the five defects: what was wrong, the payload I used, the fix, and what
the fix doesn't cover.

## FIX 1 - SQL injection, auth bypass (POST /login)

The login query glued the username and password straight into the SQL:

```js
`SELECT id, username FROM users WHERE username = '${username}' AND password = '${password}'`
```

A single quote in the username closes the string early, so anything after it is
read as SQL. The username `curator' -- ` turns the query into
`... WHERE username = 'curator' -- ' AND password = '...'`. The `--` comments out
the password check, so it returns the curator row and logs me in with no
password (exploits/01).

Fix: parameterized query, so the values go to the engine separately from the SQL.

```js
get(`SELECT id, username FROM users WHERE username = ? AND password = ?`, [username, password]);
```

The query is parsed before my input is attached, so each `?` is only ever a
value. `curator' -- ` gets looked up as a literal username that doesn't exist.

Limit: this only stops injection, not weak or plaintext passwords.

## FIX 2 - SQL injection, UNION dump + ORDER BY (GET /search)

Both the search term and the sort column were concatenated in:

```js
`SELECT id, title, species, location FROM listings
 WHERE title LIKE '%${q}%' OR species LIKE '%${q}%' ORDER BY ${sort}`
```

Search term `zzz%' UNION SELECT id, username, password, 'x' FROM users -- ` adds
a second SELECT. The first query returns four columns so the UNION needs four
too. username shows up where the title goes and password where the species goes,
so every user's password prints in the results (exploits/02).

Fix: bind the search value, and pick ORDER BY from an allow-list.

```js
const orderBy = SORT_OPTIONS[sort] || 'created_at DESC';
rows = all(`... WHERE title LIKE ? OR species LIKE ? ORDER BY ${orderBy}`, [like, like]);
```

The LIKE value is bound, so the UNION is just searched for as text. ORDER BY
can't be bound because it's a column/keyword, not a value, so sort is matched
against a fixed list and anything else falls back to the default. sort=species
and sort=title DESC still reorder.

Why ORDER BY needs the allow-list: a bound parameter is always a single value,
but ORDER BY needs an identifier or ASC/DESC, which are part of the query itself.
Left raw, an attacker can sort on an expression that's only valid under some
condition and read the true/false result to pull data out one piece at a time,
even when nothing is printed.

Limit: this stops the injection but isn't access control - a query allowed to
read a table can still read it.

## FIX 3 - Reflected XSS (GET /search)

The search term was printed back into the page as-is:

```js
`<p class="note">Showing results for “${q}”</p>`
```

Searching `<img src=x onerror=alert(document.domain)>` renders a real img tag;
the broken src fires onerror and runs the script. I used img/onerror instead of a
script tag because a script tag added this way usually won't run (exploits/03).

Fix: HTML-encode the term with an escapeHtml() helper before printing it, so
`<img ...>` shows as text.

Limit: this encoding is right for HTML text; a different spot (an attribute, a
script block, a URL) would need different encoding.

## FIX 4 - Stored XSS in comments + DOM XSS in the note

Stored (GET /listing/:id): comments are saved as typed and printed into
everyone's page:

```js
`<p class="comment-body">${c.body}</p> ... — ${c.author}`
```

Posting `<img src=x onerror=alert('marker')>` runs for every visitor who opens
the listing (exploits/04). Fix: run the body and author through escapeHtml() on
output. Encoding is enough since comments are plain text.

DOM (public/app.js): the URL fragment was written with .innerHTML, which parses
HTML, so `/listing/1#note=<img src=x onerror=alert('dom-xss')>` runs in the
browser without ever reaching the server. Fix: use .textContent, which shows the
value as text. Checked in the browser - it prints literally now, no alert.

Limit: .textContent works because the note is always text; showing real user
HTML would need a sanitizer.

## FIX 5 - Cookie flags + CSP

Cookie (POST /login): the session cookie was set with no flags (`sid=...; Path=/`).
Fix:

```js
let cookie = `sid=${token}; Path=/; HttpOnly; SameSite=Strict`;
if (isHttps) cookie += '; Secure';
```

HttpOnly stops JavaScript reading the cookie, SameSite=Strict stops it being sent
from other sites, and Secure is only added over HTTPS since it would be dropped
on plain localhost (exploits/05).

CSP: a middleware above the routes sends this on every response:

```js
res.setHeader('Content-Security-Policy',
  "default-src 'self'; script-src 'self'; style-src 'self'; " +
  "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
```

All the JS and CSS are in their own files, so a 'self' policy doesn't break
anything but blocks inline scripts and onerror handlers.

Limit: CSP only reduces what injected scripts can do; it doesn't remove the
injection.

## Plaintext passwords

Passwords are stored in plaintext, which is what makes the UNION dump work. It's
left that way on purpose for this assignment, but a real app should store a
salted hash (bcrypt/argon2) instead.
