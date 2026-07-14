# Go Security Audit Reference

## Secure Patterns
- **`database/sql` with parameterized queries**: `db.Prepare("SELECT * FROM users WHERE id = $1")`.
- **`html/template`**: Context-aware auto-escaping (HTML, JS, CSS, URL).
- **`crypto/rand`**: `rand.Read()` for tokens, keys, nonces.
- **`net/http` with `Timeout`**: `&http.Server{ReadTimeout: 5s, WriteTimeout: 10s}`.
- **`bcrypt` / `argon2`**: Password hashing (not `sha256`).
- **`crypto/aes` + `crypto/cipher`**: AES-GCM for encryption.
- **`go-playground/validator`**: Struct tag validation.

## Insecure Patterns
- **`fmt.Sprintf` in SQL**: `fmt.Sprintf("SELECT * FROM users WHERE id = %s", input)` → SQLi.
- **`text/template` with user input**: No auto-escaping, SSTI.
- **`net/http.Server` without timeouts**: Slowloris DoS.
- **`crypto/md5` / `crypto/sha1` for security**: Collision attacks.
- **`math/rand` for security-sensitive uses**: Predictable output.
- **`template.HTML(userInput)`**: Marks unsafe string as safe HTML.
- **`http.Get(userURL)`**: SSRF if URL is user-controlled.

## Sinks
| Sink | Risk |
|------|------|
| `db.Query(fmt.Sprintf("...%s", input))` | SQL injection |
| `db.Exec(rawSQL)` | SQL injection |
| `tmpl.Execute(w, userData)` with `text/template` | SSTI, XSS |
| `os/exec.Command("bash", "-c", input)` | Command injection |
| `os.Open(userPath)` | Path traversal |
| `http.Get(userURL)` | SSRF |
| `json.Unmarshal([]byte(userInput), &v)` | Schema manipulation |
| `sqlx.In("...?", userSlice)` (unsafe) | SQL injection |
| `gorm.DB.Raw(fmt.Sprintf(...))` | SQL injection |
| `ioutil.ReadAll(userBody)` without limit | Memory DoS |

## Sanitizers
- **`html/template`**: Context-aware escaping — HTML, JS, CSS, URL contexts.
- **`template.URL`**: Marks string as safe URL (dangerous with user data).
- **`template.HTML`**: Marks string as safe HTML (dangerous with user data).
- **`template.JS`**: Marks string as safe JS (dangerous with user data).
- **`url.QueryEscape()`**: Percent-encode query values.
- **`url.PathEscape()`**: Percent-encode path segments.
- **`httputil.ReverseProxy`**: Sanitize headers for X-Forwarded-*.
- **`mime/multipart`**: Limit file size via `MaxBytesReader`.

## Validations
- **`go-playground/validator`**: Struct tags — `required`, `min`, `max`, `email`, `len`, `regex`, `oneof`.
- **Handler-layer validation functions**: Manual checks before processing.
- **Custom validators**: `validator.RegisterValidation("custom", fn)`.
- **`github.com/asaskevich/govalidator`**: Utility validators.
- **JSON struct tags + `json.Decoder.DisallowUnknownFields()`**: Reject unexpected fields.

## Common Errors
1. **`text/template` used instead of `html/template`**: No escaping, XSS.
2. **`fmt.Sprintf` in SQL queries**: SQL injection via string interpolation.
3. **`path.Clean` bypass**: Path traversal via encoded `..` or double encoding.
4. **No TLS configuration**: Missing `tls.Config` on HTTP server.
5. **Goroutine leaks**: Unbounded goroutines leading to DoS.
6. **`template.URL` with user input**: Marks user input as safe URL.
7. **CORS misconfig**: Custom handler writing permissive `Access-Control-Allow-Origin: *`.
8. **Unlimited body read**: Memory exhaustion via `ioutil.ReadAll()`.

## Specific CVEs
| CVE | Description |
|-----|-------------|
| **CVE-2023-44487** | HTTP/2 Rapid Reset (multiple implementations) |
| **CVE-2022-29526** | syscall stub attack via ptrace |
| **CVE-2023-24532** | `crypto/internal` side-channel in P384 |
| **CVE-2022-41717** | `net/http` HTTP/2 memory consumption |
| **CVE-2023-24534** | `net/textproto` MIME header parsing DoS |
| **CVE-2022-29526** | `syscall.Alloc` race condition |
