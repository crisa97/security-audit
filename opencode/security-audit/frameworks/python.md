# Python Security Audit Reference

## Secure Patterns
- **Parameterized queries**: `cursor.execute("SELECT * FROM t WHERE id = ?", (id,))`.
- **`cryptography` library**: Modern crypto (Fernet, AES-GCM).
- **`subprocess.run(["ls", "-la"])`**: List args, no `shell=True`.
- **`yaml.safe_load()` / `yaml.load(..., Loader=yaml.SafeLoader)`**: Safe YAML.
- **`defusedxml`**: Parse XML with XXE protection.
- **`hashlib` with SHA-256+**: Over MD5/SHA-1.
- **`secrets` module**: Cryptographically secure random for tokens.

## Insecure Patterns
- **`eval()` / `exec()` with user input**: Code injection.
- **`%` formatting in SQL**: `"WHERE id = %s" % user_input` → SQLi.
- **`pickle.loads()` with untrusted data**: Arbitrary code execution.
- **`yaml.load()` (default loader)**: Arbitrary object instantiation.
- **`os.system()` / `shell=True`**: Command injection.
- **`assert` for auth/security**: Disabled with `python -O`.
- **`input()` in Python 2**: Evaluates as code.

## Sinks
| Sink | Risk |
|------|------|
| `eval()`, `exec()`, `compile()` | Code injection |
| `os.system()`, `os.popen()` | Command injection |
| `subprocess.Popen(shell=True)` | Command injection |
| `pickle.loads()`, `cPickle.loads()` | Deserialization RCE |
| `yaml.load()` (unrestricted) | Deserialization RCE |
| `shelve.open()` | Deserialization RCE |
| `sqlite3.execute(f"...")` | SQL injection |
| `MySQLdb.execute("%s" % ...)` | SQL injection |
| `jsonpickle.decode()` | Deserialization RCE |
| `xml.etree.ElementTree.parse()` | XXE (without defusedxml) |

## Sanitizers
- **`html.escape()`**: Escape HTML special chars.
- **`markupsafe.escape()`**: Jinja2-compatible, faster than stdlib.
- **`bleach.clean()`**: Whitelist-based HTML sanitizer.
- **`defusedxml`**: Protect all XML parsers from XXE/billion laughs.
- **`cgi.escape()` (deprecated 3.8+)**: Use `html.escape()` instead.
- **Jinja2 autoescape**: Enabled by default in modern Flask.

## Validations
- **Pydantic**: `BaseModel` with type validation, constraints.
- **Marshmallow**: Schema-based serialization/validation.
- **Cerberus**: Lightweight, dict-based schema validation.
- **Voluptuous**: Human-friendly schema validation.
- **`re.match()` / fullmatch**: Regex validation patterns.
- **attrs / cattrs**: Validation via `__attrs_post_init__`.

## Common Errors
1. **`try/except ValueError` too broad**: Swallows important errors.
2. **`eval()` in CLI calculators**: Code injection vector.
3. **`assert` for auth checks**: Disabled in optimized mode.
4. **`yaml.load()` without SafeLoader**: RCE via `!!python/object`.
5. **Pickle for session data**: RCE if session tampered.
6. **`%` formatting in SQL**: SQL injection with user input.
7. **`flask.json.loads()` (old versions)**: Unsafe deserialization.
8. **ReDoS via `re.match()`**: Unbounded regex on user input.

## Specific CVEs
| CVE | Description |
|-----|-------------|
| **CVE-2021-3737** | urllib HTTP request splitting via CRLF |
| **CVE-2023-24329** | urllib.parse hostname bypass via square brackets |
| **CVE-2022-28346** | SQLAlchemy CrateDB SQL injection |
| **CVE-2023-37271** | Pydantic ReDoS via email validation |
| **CVE-2020-27619** | Python CGI `urllib` memory exhaustion |
| **CVE-2024-3651** | idna library ReDoS (affects `urlsplit`) |
