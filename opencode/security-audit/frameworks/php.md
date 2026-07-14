# PHP — Security Audit Reference

## Secure Patterns
- Use `password_hash(PASSWORD_BCRYPT)` + `password_verify()` for credential storage and comparison
- Validate/filter input with `filter_var($input, FILTER_VALIDATE_EMAIL)` and similar filters
- Use PDO prepared statements with named placeholders (`:param`) or positional (`?`)
- Apply `htmlspecialchars($output, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` on all HTML output
- Restrict file inclusion to an allowlist; avoid dynamic `include`/`require` paths
- Use `hash_equals()` for timing-safe string comparison (e.g., HMAC validation)

## Insecure Patterns
- `extract($_GET)` / `extract($_POST)` — variable injection and overwriting, leads to auth bypass / RCE
- `register_globals` (removed in PHP 5.4 but legacy apps still exist) — auto-imports superglobals as vars
- `unserialize()` on user-controlled data — trivial gadget-chain RCE
- `mysql_*` functions (removed PHP 7) — no parameterised queries, all concatenation
- `exec()`, `system()`, `shell_exec()`, `` `backticks` `` with unsanitized user input
- `preg_replace()` with `e` modifier (`/e` — removed PHP 7) — code execution

## Sinks (Dangerous APIs)
- `mysql_query()` / `mysqli_query()` — SQL injection if any input is concatenated
- `PDO::query($rawSql)`, `PDO::exec($rawSql)` — same risk without prepared statement
- `eval($userCode)` — arbitrary code execution
- `assert($userExpression)` — code execution (assert in PHP evaluates strings)
- `system()`, `exec()`, `shell_exec()`, `passthru()`, `popen()` — command injection
- `include $userPath` / `require $userPath` — LFI / RFI
- `unserialize($userInput)` — deserialization RCE
- `preg_replace($pattern, $replacement, $subject)` with `\0` backtrack references + user pattern — ReDoS
- `create_function($args, $code)` — code injection via string eval (deprecated, removed PHP 8)

## Sanitizers
- `htmlspecialchars($data, ENT_QUOTES, 'UTF-8')` — HTML entity encoding
- `filter_var($input, FILTER_SANITIZE_STRING)` — strips tags (weak, removed PHP 8.1)
- `strip_tags($input, '<b><i>')` — removes HTML tags except allowlist (simple, not context-aware)
- `mysqli_real_escape_string($conn, $input)` — SQL context escaping (insufficient for LIKE, column names)
- `escapeshellarg($arg)` / `escapeshellcmd($cmd)` — shell argument/command escaping

## Validations
- `filter_var($input, FILTER_VALIDATE_EMAIL)`, `FILTER_VALIDATE_URL`, `FILTER_VALIDATE_IP`
- `ctype_digit()`, `ctype_alpha()`, `preg_match('/^[a-zA-Z0-9]+$/', $input)` — allowlist patterns
- `is_numeric()` — numeric check (weak against hex/octal edge cases)
- Custom validation functions called on `$_POST` / `$_GET` before any business logic

## Common Errors
- **LFI/RFI in `include`/`require`** — `include("pages/" . $_GET['page'] . ".php")` still exploitable with null bytes or path traversal (affected older PHP)
- **Type juggling bypass** — `$password == "0e12345"` vs. stored hash `"0e..."` → loose comparison evaluates both as 0
- **`unserialize()` RCE** — calling `unserialize()` on cookie/session data with known gadget chains
- **`extract()` variable overwriting** — `extract($_GET)` overwrites `$authenticated`, `$role`, etc.
- **Loose comparison in auth** — `if ($user->password == $input)` treats type-coerced true values specially
- **File upload extension bypass** — checking only extension not MIME type / magic bytes

## Specific Vulnerabilities
| CVE | Description |
|-----|-------------|
| CVE-2018-5711 | PHP imap extension — mirror /mailbox path injection leading to RCE |
| PHP type juggling | Hash strings like `"0e999999"` == `"0e123456"` under `==` (both coerce to float 0) |
| CVE-2019-11043 | PHP-FPM — path info underflow in `fpm_get_status()` leading to RCE |
| CVE-2012-1823 | PHP CGI — query string parameter injection (`-d`, `-s`, `-T`) leading to source disclosure |
