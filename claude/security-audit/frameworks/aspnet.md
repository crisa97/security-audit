# ASP.NET / ASP.NET Core — Security Audit Reference

## Secure Patterns
- **`[Authorize]`** attribute on controllers/actions (with policies, roles, claims)
- **`AntiForgeryToken`** + `[ValidateAntiForgeryToken]` on POST actions (CSRF)
- **ASP.NET Core Identity** — built-in auth (password hashing, lockout, 2FA)
- **Data Protection API** (`IDataProtector`) for encrypting cookies, tokens, state
- **CORS** — `WithOrigins("https://trusted.example.com")` not `AllowAnyOrigin()`
- **Middleware pipeline** — `UseHttpsRedirection()`, `UseHsts()`, `UseXXssProtection()` via security headers
- **`app.UseHttpsRedirection()`** + **`app.UseHsts()`** — production defaults

## Insecure Patterns
- **`[AllowAnonymous]`** on controller with `[Authorize]` expected on some actions (but missing)
- **`@Html.Raw()`** in Razor views with user-supplied content → XSS
- **CORS `AllowAnyOrigin()`** in production → cross-origin data exfiltration
- **`app.UseDeveloperExceptionPage()`** in production → information disclosure
- Weak cookie config: no `HttpOnly`, no `Secure`, no `SameSite`, short expiration

## Sinks (dangerous functions receiving user data)
| Sink | Risk |
|------|------|
| `@Html.Raw(userInput)` in Razor view | XSS |
| `IUrlHelper.Action("Action", "Controller", values)` with user input | Open redirect |
| `Redirect(userInput)` / `LocalRedirect(userInput)` | Open redirect |
| `Response.WriteAsync(userInput)` | XSS |
| `HttpClient.GetAsync(userUrl)` with user-controlled URL | SSRF |
| `[FromBody] string` without typed DTO | Mass assignment / over-posting |
| `IFormFile.CopyToAsync(path)` with user-controlled path | Path traversal |
| `ViewBag.UserContent` / `ViewData["UserContent"]` rendered without encoding | XSS |
| `JavaScriptResult` (MVC5/obsolete) | XSS via JS injection |

## Sanitizers
- **Razor `@` syntax** — auto-HTML-escapes output by default (never use `HtmlString` unless sanitized)
- **`HtmlEncoder.Default.Encode()`** — `System.Text.Encodings.Web`
- **`UrlEncoder.Default.Encode()`** — URL-safe encoding
- **`JavaScriptEncoder.Default.Encode()`** — JS string literal encoding
- **AntiXssEncoder** — NuGet `AntiXSS` package (more restrictive allow-list)
- **HtmlSanitizer** — NuGet `HtmlSanitizer` (AngusSanitizer) for safe rich HTML
- **`System.Web.Security.AntiXss`** — legacy .NET Framework encoder

## Validations
- **Data Annotations**: `[Required]`, `[StringLength]`, `[Range]`, `[RegularExpression]`, `[EmailAddress]` on ViewModel/DTO
- **`[FromBody]` with typed DTOs** — prevents mass assignment / string injection
- **FluentValidation** — `RuleFor(x => x.Email).EmailAddress()` (composable, testable)
- **`IValidatableObject`** — cross-field validation logic on view models
- **Custom `ValidationAttribute`** — reusable validation logic
- **`ModelState.IsValid`** check in every POST handler (fail fast)
- **Razor Pages handler validation** — `OnPostAsync()` checks `ModelState.IsValid`

## Common Errors
- `@Html.Raw()` for rich text without `HtmlSanitizer` → stored/persistent XSS
- Missing `[ValidateAntiForgeryToken]` on POST actions → CSRF
- `IFormFile` saved to `Path.Combine(uploadDir, userFileName)` → path traversal
- `[AllowAnonymous]` on whole controller with only specific actions needing auth
- No session regeneration on login → **session fixation**
- **Serilog** / **Microsoft.Extensions.Logging** logging `HttpContext.Request.Body` → sensitive data leak
- CORS `AllowAnyOrigin()` + `AllowCredentials()` → **credentialed cross-origin attacks**
- **OData query** injection via `$filter`, `$orderby`, `$expand` with user input → data enumeration

## Specific CVEs
| CVE | Component | Impact |
|-----|-----------|--------|
| CVE-2023-36052 | ASP.NET Core (Kestrel) | DoS via malformed HTTP/3 request |
| CVE-2022-21986 | ASP.NET Core | Privilege escalation via crafted request headers |
| CVE-2023-33135 | Data Protection API | Tampering of protected payloads |
| CVE-2023-38176 | ASP.NET Core OData | Information disclosure via crafted OData query |
