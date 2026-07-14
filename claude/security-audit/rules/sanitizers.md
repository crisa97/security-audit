# Sanitizers Rule

## Purpose
Define how Claude must evaluate input sanitization and output encoding functions. A sanitizer is any function that transforms untrusted data to make it safe for a specific context. No universal sanitizer exists — each context requires context-specific encoding.

## Sanitizer Classification

### Context-Specific Encoders

#### HTML Body Context
- OWASP Java Encoder: `Encoder.encodeForHTML()`
- `htmlspecialchars()` with ENT_QUOTES and UTF-8 (PHP)
- `html.escape()` (Python)
- `HtmlEncoder.Default.Encode()` (.NET)
- `template.HTMLEscapeString()` (Go)
- `escapeHtml()` (npm/helmet)
- JSX escapes by default (React)
- Angular `[$sanitize]` (ng-bind escapes; innerHTML needs bypass)

#### HTML Attribute Context
- `encodeForHTMLAttribute()` (OWASP)
- Must quote attribute values
- Must NOT use unquoted attributes with user data
- Must escape: `"`, `'`, `` ` ``, `<`, `>`, `&`
- Watch for: href/src attributes with `javascript:` URLs

#### JavaScript Context
- `encodeForJavaScript()` (OWASP)
- Never insert user data in `<script>` tags or event handlers
- `JSON.stringify()` for JS string literals
- Must escape: `\`, `'`, `"`, newlines, `</script>`
- Never use: string concatenation in JavaScript context

#### URL Context
- `encodeForURL()` (OWASP)
- `encodeURI()` / `encodeURIComponent()` (JS)
- `urllib.parse.quote()` (Python)
- `url.QueryEscape()` (Go)
- Must validate protocol (reject `javascript:`, `data:`, `vbscript:`)
- Must encode all special characters

#### CSS Context
- `encodeForCSS()` (OWASP)
- Never allow user data in CSS values without strict validation
- Must escape: `\`, `'`, `"`, newlines

#### SQL Context
- NO HTML encoding works for SQL — use parameterized queries
- Prepared statements with bound parameters
- ORM parameter binding: `WHERE name = ?` (not string formatting)
- Stored procedures with parameters
- Escape functions are FLAWED for SQL (blacklist bypass, encoding issues)

#### OS Command Context
- NO encoding is sufficient for shell commands
- Must use: parameterized exec (e.g., `subprocess.run(['cmd', arg])` not `subprocess.run(f'cmd {arg}', shell=True)`)
- Must NOT use: `shell=True`, `cmd /c`, string formatting with user input

#### LDAP Context
- LDAP encoding for DN and filter components
- Escape: `\`, `*`, `(`, `)`, `\0`, `/`

#### XML Context
- XML entity encoding for element content
- Attribute encoding for XML attributes
- Never use user data in XML structure (tags, comments, DTD)

### Validation-Based Sanitization

Validation can act as sanitization IF:
1. The input is validated against a strict allowlist (not denylist)
2. The validation is context-appropriate
3. The validation cannot be bypassed by encoding tricks

**Acceptable validation sanitizers:**
- Email: regex + length limits + domain verification
- UUID: regex `/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i`
- Integer: `int()` / `intval()` / `Integer.parseInt()` (safe for SQL only when used as number, not concatenated)
- Boolean: strict comparison to expected values
- Enum: strict comparison against allowed values list
- Date: parse and reformat with strict format

**Unacceptable validation sanitizers:**
- HTML tag stripping (bypassed by encoding, nested tags, attributes)
- SQL keyword stripping (case variation, encoding, comments)
- Profanity filters (trivial bypass)
- Length limits alone (truncation + injection)
- File extension allowlist (MIME type mismatch, double extensions)

### Framework-Specific Sanitizers

See individual framework files in `frameworks/`. Common framework sanitizers:

| Framework | Sanitizer Type | Function/Module |
|-----------|---------------|-----------------|
| Django | Template | `{{ var }}` auto-escapes; `|safe` disables |
| Flask | Template | Jinja2 auto-escape; `Markup()` marks safe |
| React | DOM | JSX escapes; `dangerouslySetInnerHTML` bypasses |
| Vue | DOM | `{{ }}` escapes; `v-html` bypasses |
| Angular | DOM | `{{ }}` escapes (built-in); `DomSanitizer.bypassSecurityTrustHtml` bypasses |
| Spring | Validation | `@Valid`, `@Validated` with Bean Validation |
| Express | Body | `express-validator`, `joi`, `zod`, `validator.js` |
| FastAPI | Validation | Pydantic models with type/constraint validation |

## How Claude Should Evaluate Sanitization

```
For each source-to-sink path:
  1. IDENTIFY all sanitization/transformation operations between source and sink
  2. CLASSIFY each operation:
     - CONTEXT-APPROPRIATE SANITIZER: Correct for the sink context (e.g., HTML encoder before HTML injection)
     - WRONG-CONTEXT SANITIZER: Used for wrong sink (e.g., HTML encoder before SQL query)
     - VALIDATION-ONLY: Accepts/rejects but does not transform (effective for strict allowlists)
     - TRANSFORMATION: String manipulation (substring, replace, concat) — rarely effective sanitization
     - SANITIZER INVOCATION: Library function + parameters
  3. EVALUATE completeness:
     - Is the sanitizer applied to the FULL value? (Check for truncation before sanitization)
     - Is the sanitizer applied BEFORE concatenation with other tainted data?
     - Is the sanitizer bypassable? (Known bypasses for the specific function + context)
     - Are there encoding issues? (Double encoding, charset mismatches)
  4. VERDICT:
     - PROPERLY SANITIZED: Safe — no further action needed
     - WRONG CONTEXT: Vulnerable — flag with correct sanitizer recommendation
     - INCOMPLETE: Vulnerable — specify what's missing
     - BYPASSABLE: Vulnerable — specify bypass technique
     - UNKNOWN: Flag for manual review
```

## Sanitizer Bypass Techniques to Check

1. **Double encoding**: `%253C` → decoded to `%3C` → decoded to `<` (if sanitizer runs between decodes)
2. **Unicode normalization**: UTF-8 overlong sequences, normalization form differences (NFC vs NFD)
3. **Null byte injection**: `%00` to truncate sanitizer input
4. **Nesting**: `<scr<script>ipt>` after strip
5. **Encoding tricks**: Base64, quoted-printable, UTF-7
6. **Context switch**: Sanitizer for HTML body but used in attribute or script context
7. **Case variation**: `<SCRIPT>` vs `<script>` (some sanitizers are case-sensitive)
8. **Alternate tags**: `<img>`, `<svg>`, `<iframe>`, `<object>`, `<embed>` for XSS
9. **Event handlers**: `onerror`, `onload`, `onfocus`, `onmouseover` with different capitalization
10. **Protocol bypass**: `javas cript:`, `javascript :`, `java\nscript:`

## Default Stance

**NO sanitizer is assumed effective until proven otherwise.** Claude MUST verify:
1. The sanitizer function is correctly implemented
2. It is applied correctly in the right context
3. It covers the complete tainted value
4. No bypass exists for the specific context
