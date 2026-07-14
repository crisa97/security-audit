# Node.js Security Audit Reference

## Secure Patterns
- Use parameterized queries via `pg`, `mysql2`, `mongoose`, `prisma` — never concatenate user input into SQL/NoSQL queries
- Apply `helmet` middleware to set secure HTTP headers (CSP, HSTS, X-Frame-Options, etc.)
- Generate tokens/secrets with `crypto.randomBytes()` — never `Math.random()`
- Validate all input with `joi`, `zod`, or `validator.js` before processing
- Use `child_process.execFile()` or `spawn()` without `{shell: true}` for external commands
- Implement rate limiting with `express-rate-limit` or `bottleneck`
- Set `httpOnly`, `secure`, `sameSite` flags on cookies

## Insecure Patterns
- `eval()`, `new Function()`, or `Function()` constructor on user input
- `child_process.exec()` with user input (implicit shell=true)
- `fs.readFileSync/fs.writeFileSync` with user-controlled paths
- No input validation before database or system calls
- `crypto.createHash('md5'/'sha1')` for security-sensitive hashing
- `Buffer.from(userInput)` without explicit encoding checks
- `http.request()`, `axios()`, or `fetch()` with user-supplied URLs
- `vm.runInNewContext()` or `vm.Script()` for sandboxing untrusted code

## Sinks (Dangerous APIs)
| API | Risk |
|-----|------|
| `child_process.exec/spawn/execSync` (shell mode) | Command injection |
| `eval()` / `new Function()` / `Function()` | Arbitrary code execution |
| `fs.readFileSync/writeFileSync` (user paths) | Path traversal |
| `crypto.createHash('md5'/'sha1')` | Weak crypto |
| `Buffer.from(str, 'ascii'/'ucs2')` | Encoding confusion |
| `http.request/fetch/axios.get(userUrl)` | SSRF |
| `vm.runInNewContext(code, sandbox)` | Sandbox escape |
| `require(userControlledPath)` | Path traversal / code injection |

## Sanitizers
- `DOMPurify.sanitize(dirty)` — HTML sanitization
- `helmet.contentSecurityPolicy()` — CSP header enforcement
- `helmet.xssFilter()` — legacy XSS filter header
- `validator.js` — `escape()`, `stripLow()`, `trim()`, `whitelist()`
- `mongo-sanitize` — blocks `$` and `.` in MongoDB query keys
- `encodeURIComponent()` — URL component encoding

## Validations
- `joi` — schema-based validation with custom error messages
- `zod` — TypeScript-first schema validation
- `validator.js` — string validators (isEmail, isURL, isInt, etc.)
- `express-validator` — Express middleware wrapper around validator.js
- `ajv` — JSON Schema validation (AJV)
- `class-validator` — decorator-based validation for TypeScript/NestJS

## Common Errors
- Prototype pollution via `Object.assign(a, b)`, `_.merge()`, `lodash.merge()`
- Command injection via `{shell: true}` or `exec()` with strings
- Path traversal in `express.static` misconfiguration
- SSRF in `axios.get(userUrl)` or `fetch(userUrl)` without allowlist
- Insecure random generation using `Math.random()` for tokens
- Timing attacks on string comparison (use `crypto.timingSafeEqual`)
- Directory traversal via `..` in file paths (use `path.resolve` + prefix check)
- HTTP parameter pollution via duplicate query params

## Specific Vulnerabilities
- **CVE-2021-21315**: `systeminformation` package — command injection via user-controlled parameters to `si.inetChecksite()` and others.
- **CVE-2020-7608**: `yargs-parser` — prototype pollution via `__proto__` key in parsed arguments.
- **CVE-2023-26136**: `vm` module sandbox escapes — using `vm.runInNewContext()` with untrusted code can leak global `constructor` chains to escape the sandbox.
- **CVE-2022-21804**: `shelljs` — command injection via unescaped input in `exec()`.
