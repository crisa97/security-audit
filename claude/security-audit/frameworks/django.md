# Django Security Audit Reference

## Secure Patterns
- **ORM querysets**: `User.objects.filter(id=user_id)` — parameterized SQL.
- **`@login_required` decorator**: Enforces authentication on views.
- **CSRF middleware**: `CsrfViewMiddleware` included by default.
- **`SecurityMiddleware`**: Enforces HTTPS, HSTS, X-Content-Type-Options.
- **`PasswordChangeForm`**: Built-in password change with validation.
- **`user_passes_test` / `@permission_required`**: Custom auth checks.
- **`django.utils.html.escape()` / `format_html()`**: Safe HTML construction.

## Insecure Patterns
- **`raw()` / `extra()` with string interpolation**: `raw("WHERE id = %s" % inp)` → SQLi.
- **`mark_safe()` on user content**: Marks untrusted HTML as safe.
- **`{% autoescape off %}`**: Disables template escaping.
- **`@csrf_exempt` on state-changing views**: Disables CSRF protection.
- **`DEBUG = True` in production**: Exposes stack traces and settings.
- **`Meta.exclude` instead of `Meta.fields`**: Mass assignment risk.
- **`SECRET_KEY` in version control**: Session forging, RCE.

## Sinks
| Sink | Risk |
|------|------|
| `Model.objects.raw("SELECT ... %s" % inp)` | SQL injection |
| `queryset.extra(where=["field = '%s'" % inp])` | SQL injection |
| `mark_safe(user_input)` | XSS |
| `format_html(user_input)` if args not escaped | XSS |
| `HttpResponse(user_input)` | XSS |
| `Template(user_input).render(Context())` | SSTI |
| `SimpleTemplateEngine().from_string(inp)` | SSTI |

## Sanitizers
- **Django template engine auto-escape**: Enabled by default per variable.
- **`django.utils.html.escape()`**: Escapes `&<>"'`.
- **`django.utils.html.strip_tags()`**: Strips HTML tags.
- **`bleach.clean()`**: Whitelist-based HTML sanitization.
- **`markupsafe.escape()`**: Jinja2-compatible alternative.

## Validations
- **Django Forms**: `is_valid()` → `cleaned_data`.
- **DRF Serializers**: `ModelSerializer`, `Serializer` with validation rules.
- **Model field validators**: `validators=[RegexValidator(...), EmailValidator()]`.
- **`RegexValidator`**: Regex-based string validation.
- **`EmailValidator`**: Email format checks.
- **`URLValidator`**: URL format + reachability checks.
- **Custom validators**: Callable passed to `validators=[]`.

## Common Errors
1. **SQL injection via `raw()`/`extra()`**: Always pass params separately.
2. **XSS via `mark_safe()` or `{% autoescape off %}`**: Sanitize first.
3. **CSRF bypass on API views**: Use `@csrf_protect` or DRF's SessionAuth.
4. **Mass assignment via ModelForm without `Meta.fields`**: Use explicit whitelist.
5. **Clickjacking without `X-Frame-Options`**: `django.middleware.clickjacking.XFrameOptionsMiddleware`.
6. **Broken HttpOnly cookie config**: `SESSION_COOKIE_HTTPONLY = True`.
7. **Insecure `SECRET_KEY` committed**: Rotate and use env vars.

## Specific CVEs
| CVE | Description |
|-----|-------------|
| **CVE-2023-31047** | Bypass in `django.utils.http.escape_leading_slashes` |
| **CVE-2022-36359** | File upload path traversal via malicious filename |
| **CVE-2021-35042** | SQL injection via `QuerySet.order_by(%s)` with user input |
| **CVE-2024-45230** | Database DoS via large numeric inputs |
| **CVE-2021-3281** | `utils.http.urlize()` XSS via malicious URL |
| **CVE-2022-34265** | Truncated `SECRET_KEY` validation in PBKDF2 |
