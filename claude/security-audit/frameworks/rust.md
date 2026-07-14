# Rust — Security Audit Reference

## Secure Patterns
- **sqlx** — compile-time checked queries via `query!()` / `query_as!()` macros; type-safe, no injection
- **diesel ORM** — parameterized queries via `diesel::sql_query` with bind vars or typed DSL
- **rustls** — TLS implementation in pure Rust; no OpenSSL dependency
- **secrecy** crate — `Secret<T>` prevents secret leaking via `Debug`/`Display`/`Drop` zeroing
- **argon2 / bcrypt** — password hashing via `argon2` or `bcrypt` crates (not raw SHA)
- **ammonia** — HTML sanitization for user-generated content

## Insecure Patterns
- `unsafe` blocks that dereference raw pointers derived from untrusted user data
- String formatting (`format!`) in SQL query construction (SQLi)
- Manual pointer arithmetic / `std::mem::transmute` on user-controlled types
- `std::process::Command::new("sh").arg("-c").arg(user_input)` — shell injection
- `HashMap<K, V>` with user-controlled keys without DoS protection (HashDoS)
- `unwrap()` / `expect()` on `Result`/`Option` populated from user input (panic -> DoS)

## Sinks (dangerous functions receiving user data)
| Sink | Risk |
|------|------|
| `diesel::sql_query(format!(...))` | SQLi |
| `rusqlite::Connection::execute(format!(...))` | SQLi |
| `std::process::Command::new("sh").arg("-c").arg(&user_input)` | Cmd injection |
| `std::fs::read(path)` / `std::fs::write(path, ...)` with user path | Path traversal |
| `reqwest::get(user_url)` | SSRF |
| `std::io::stdin().read_to_string()` piped to `unsafe` operations | Memory safety |
| `format!("...{}...", user_input)` in SQL string building | SQLi |
| `Path::new(user_input).join(...)` without canonicalization | Path traversal |

## Sanitizers
- **ammonia** — `ammonia::clean(&dirty_html)` — safe HTML fragment sanitization
- **rust-embed** / **askama** — compile-time template rendering with auto-escaping
- **handlebars-rust** — `handlebars::Handlebars::register_escape_fn()` for auto-escaping
- **url::percent_encoding** — `percent_encode(input, NON_ALPHANUMERIC)` for URL encoding
- **regex** crate — with strict, pre-compiled patterns (avoid ReDoS via bounded automata)

## Validations
- **validator** crate — `#[derive(Validate)]` with `validate_email`, `validate_length`, `validate_range`, custom `validate_with`
- **regex** crate — for format/pattern validation of strings before processing
- **sqlx** type system — compile-time validation of SQL queries against live/offline DB schema
- **serde** — custom `#[serde(deserialize_with = "...")]` for input validation at parse time

## Common Errors
- `format!()` / `format_args!()` in SQL query strings → SQL injection
- `unsafe` blocks for "performance" when safe alternatives (safe transmute, `Box::leak`) exist
- `unwrap()` / `expect()` on user-supplied values → panic-based DoS
- Incorrect bounds/length checks in `unsafe` code → buffer overflow / out-of-bounds access
- `HashMap<K, V>` with attacker-controlled keys → HashDoS (O(n²) insertion)
- Integer overflow in arithmetic with user-supplied lengths → logic bypass / memory corruption
- `Path::new(user_input)` without `canonicalize()` / `parent()` constraints → path traversal
- `Command::new("sh").arg("-c").arg(...)` — the Rust equivalent of `shell=True`

## Specific CVEs
| CVE | Component | Impact |
|-----|-----------|--------|
| CVE-2023-44487 | **hyper** (HTTP/2 rapid reset) | DoS via rapid stream resets |
| CVE-2022-24713 | **regex** crate | ReDoS via exponential backtracking |
| CVE-2023-22496 | **actix-web** | Request smuggling via malformed Transfer-Encoding |
| CVE-2024-24576 | **std::process::Command** (Windows) | Argument injection on Windows when `bat`/`cmd` is the binary |
