# Express.js Security Audit Reference

## Secure Patterns
- Apply `helmet()` as the first middleware to set security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options
- Use `express-validator` for all route input — validate `req.body`, `req.query`, `req.params` before handling
- Rate limit endpoints with `express-rate-limit` to prevent brute-force and DoS
- Protect state-changing requests with CSRF tokens via `csurf` (legacy) or `csrf-csrf` (modern)
- Use parameterized queries through database adapters — never interpolate user input into SQL strings
- Configure CORS restrictively: specific origin(s), no credentials wildcard
- Set `trust proxy` only when behind a known reverse proxy
- Configure `express.json()` / `express.urlencoded()` with explicit `limit` option

## Insecure Patterns
- No `helmet()` middleware enabled
- CORS configured with `origin: '*'` combined with `credentials: true`
- `req.body` / `req.query` values passed directly to eval, exec, or database queries
- `res.send()` or `res.json()` reflecting unsanitized user input (Stored/Reflected XSS)
- Missing CSRF protection on state-changing endpoints
- Error handler leaking internal state via `err.stack` in production

## Sinks (Dangerous APIs)
| API | Risk |
|-----|------|
| `res.send(tainted)` / `res.json(tainted)` | XSS (HTML/JSONP callback) |
| `res.render(template, userData)` | SSTI in Pug/EJS/Handlebars |
| `next(err)` leaking stack | Information disclosure |
| `app.param(name, fn)` w/ unsanitized data | Injection via param callback |
| `express.static(root, opts)` w/ user path | Directory traversal |
| `res.redirect(userUrl)` | Open redirect |
| `res.download(file, userFilename)` | Path traversal |
| `req.accepts()` parsing | DoS via complex Accept headers |

## Sanitizers
- `helmet.contentSecurityPolicy()` — CSP directive to block XSS
- `helmet.hsts({maxAge: 31536000, includeSubDomains: true})`
- `helmet.xssFilter()` — legacy X-XSS-Protection header
- `express-validator.sanitize*()` methods — `trim()`, `escape()`, `stripLow()`, `toInt()`, `blacklist()`
- `mongo-sanitize` — stripping `$` and `.` from MongoDB input keys

## Validations
- `express-validator` — `body()`, `query()`, `param()`, `header()`, `cookie()` chains with `.isEmail()`, `.isInt()`, `.matches()`, `.custom()`
- `validationResult(req)` — collects and formats validation errors
- `express-validation` (by Andrew Keig) — schema wrapper for joi in routes
- Custom validation middleware using `joi`/`zod` schemas with `req.validate` pattern

## Common Errors
- CORS misconfiguration — `origin: '*'` with `credentials: true` throws an error but still exposes preflight
- Default error handler `(err, req, res, next)` exposing `err.stack` in production
- JSONP injection via `res.jsonp()` callback parameter reflection
- Regex denial-of-service via complex route patterns like `app.get(/^\/user\/(.+)$/, ...)`
- Body parser `limit` not set — allows large payload DoS
- `cookie-parser` without `secret` — unsigned cookies can be forged
- `app.use()` serving static or body parser before `helmet()`
- HTTP parameter pollution — duplicate parameters overriding intended values

## Specific Vulnerabilities
- **CVE-2022-24999**: `qs` (query string parser used by Express) — prototype pollution via nested `__proto__` and `constructor.prototype` keys in query strings.
- **CVE-2017-16119**: `fresh` package — regex DoS via crafted `If-None-Match` header values causing catastrophic backtracking.
- **CVE-2024-29041**: Express path traversal via URL-encoded backslash (`%5c`) in Windows environments.
- **CVE-2017-1000048**: `qs` denial of service via deeply nested parameter objects.
