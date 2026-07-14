# Flask Security Audit Reference

## Secure Patterns
- **Jinja2 auto-escape enabled**: Default in Flask ≥ 0.11.1 (`.html` templates).
- **Flask-Login**: `login_required`, `current_user` for session auth.
- **Flask-WTF / Flask-SeaSurf**: CSRF protection for forms.
- **Talisman**: `flask-talisman` for HSTS, CSP, X-Frame-Options.
- **`url_for`**: URL generation, safe from open redirect.
- **`escape()` / `markupsafe.escape()`**: HTML-escape user content.
- **`jsonify()`**: Safe JSON response (unlike `json.dumps()`).

## Insecure Patterns
- **`Markup()` or `|safe` filter in templates**: Marks untrusted HTML safe.
- **`@app.route` without auth decorator**: Public endpoint.
- **Weak `SECRET_KEY` / default key**: Session forging.
- **`debug=True` in production**: Debugger console RCE.
- **Client-side session (default)**: Cookie-based, tamperable if unsigned.
- **`render_template_string(user_input)`**: Server-Side Template Injection.

## Sinks
| Sink | Risk |
|------|------|
| `render_template_string(user_input)` | SSTI |
| `Markup(user_input)` | XSS |
| `flask.json.dumps(user_data)` with callback | JSONP XSS |
| `request.data` → SQL directly | SQL injection |
| `redirect(request.args.get("next"))` | Open redirect |
| `send_file(user_path)` | Path traversal |
| `make_response(user_input)` | XSS |
| `Response(user_input, mimetype="text/html")` | XSS |

## Sanitizers
- **Jinja2 auto-escape**: Context-aware (`.html` vs `.txt` extensions).
- **`markupsafe.escape()`**: HTML-escape for manual use.
- **`bleach.clean()`**: Whitelist-based rich HTML sanitization.
- **`html.escape()`**: stdlib HTML escaping.
- **`flask.Security`**: (via Flask-Security) password hashing.

## Validations
- **Flask-WTF forms**: `validators=[DataRequired(), Email(), Length(min=3), Regexp(r"..."), EqualTo("field")]`.
- **Marshmallow schemas**: `Schema.load()` with validation.
- **Webargs**: Decorator-based request parsing with validation.
- **`marshmallow.validate`**: `Length`, `Range`, `Regexp`, `Email`, `OneOf`.
- **Custom validation functions**: Raise `ValidationError`.

## Common Errors
1. **SSTI via `render_template_string()`**: Never pass user input as template.
2. **`SECRET_KEY` exposed in Git**: Env var via `os.environ.get("SECRET_KEY")`.
3. **Session cookie without HttpOnly/Secure/SameSite**: `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_SAMESITE`.
4. **`debug=True` in production**: Werkzeug debugger allows console RCE.
5. **Open redirect via `next` parameter**: Whitelist allowed URLs.
6. **XSS via JSONP in `json.dumps`**: Use `jsonify()` instead.
7. **Mass assignment via `request.form`**: Use a schema/library.

## Specific CVEs
| CVE | Description |
|-----|-------------|
| **CVE-2020-28724** | SSTI in `render_template_string` via Jinja2 |
| **CVE-2023-25577** | Werkzeug debugger console RCE |
| **CVE-2023-23934** | Werkzeug multipart form parsing bypass |
| **CVE-2024-32476** | Flask-Security CIPHER password hardening bypass |
| **CVE-2022-40897** | Jinja2 Python sandbox escape via `lipsum.__globals__` |
| **CVE-2021-28088** | Open redirect via `url_for` with external hosts |
