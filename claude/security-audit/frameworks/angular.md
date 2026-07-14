# Angular Security Audit Reference

## Secure Patterns
- Rely on Angular's built-in template escaping `{{ value }}` — automatically encodes HTML entities
- Use `DomSanitizer.sanitize(SecurityContext.HTML, value)` if raw HTML is required (prefer DOMPurify)
- Implement HTTP interceptors for attaching auth tokens and logging requests
- Apply route guards (`CanActivate`, `CanLoad`) to restrict access to protected routes
- Use Reactive Forms with `Validators` for type-safe, validated input handling
- Set CSP headers server-side to block inline scripts and eval
- Use `HttpClient` with typed responses and error handling — avoid `any`
- Configure `[src]` bindings with safe URL validation via `DomSanitizer`

## Insecure Patterns
- `bypassSecurityTrustHtml/Script/Style/Url/ResourceUrl()` — disables Angular sanitization
- `[innerHTML]` binding with unsanitized user content
- `[src]` or `[href]` bound to user input without `DomSanitizer.sanitize(SecurityContext.URL, ...)`
- Direct `ElementRef.nativeElement` manipulation — innerHTML, insertAdjacentHTML
- `document.createElement()` and `document.body.appendChild()` in component/directive code
- `eval()` or `new Function()` inside HTTP interceptors or service logic
- iFrame `[src]` binding without sandbox attributes

## Sinks (Dangerous APIs)
| API | Risk |
|-----|------|
| `bypassSecurityTrustHtml(value)` | XSS via unsanitized HTML |
| `bypassSecurityTrustScript(value)` | Script injection |
| `bypassSecurityTrustStyle(value)` | CSS injection / data exfiltration |
| `bypassSecurityTrustUrl(value)` | Open redirect / javascript: XSS |
| `bypassSecurityTrustResourceUrl(value)` | iFrame XSS / script loading |
| `[innerHTML]="userValue"` | HTML injection |
| `[src]="userUrl"` without sanitization | javascript: XSS |
| `ElementRef.nativeElement.innerHTML = userValue` | DOM-based XSS |
| `document.createElement(tag)` + `appendChild` | DOM clobbering / XSS |
| `location.href = userValue` | Open redirect / XSS |

## Sanitizers
- `DomSanitizer.sanitize(SecurityContext.HTML, value)` — strips dangerous tags/attrs
- `DomSanitizer.sanitize(SecurityContext.URL, value)` — validates URL schemes
- `DomSanitizer.sanitize(SecurityContext.STYLE, value)` — validates CSS values
- `DOMPurify.sanitize()` — used inside `bypassSecurityTrustHtml` as a compensating control
- `Validators.pattern(regex)` — regex-based input constraint on form controls
- `HttpInterceptor` response sanitization — strip sensitive fields from API responses

## Validations
- Reactive Forms validators: `Validators.required`, `Validators.minLength`, `Validators.maxLength`, `Validators.pattern`, `Validators.email`, `Validators.min`, `Validators.max`
- Custom validators — functions returning `ValidationErrors` or `null`
- Template-driven form validators via directives: `required`, `minlength`, `maxlength`, `pattern`
- `FormGroup` / `FormArray` with nested validation structures
- Async validators for server-side uniqueness checks

## Common Errors
- `bypassSecurityTrustHtml()` used for rich text without `DOMPurify` pre-sanitization
- URL validation bypass in `[src]` bindings — `javascript:alert(1)` passes simple prefix checks
- Route guard bypass via URL hash / fragment manipulation (guards only check path)
- Insecure direct DOM access via `ElementRef` — breaks SSR and bypasses sanitizer
- `HttpClient` with user-supplied URL in `get<T>(userUrl)` (SSRF from client-side browser)
- iFrame `[src]` without sandbox attribute — full parent page access
- `innerHtml` typo (missing `e`) — silent property binding fallback to attribute
- `Sanitizer.bypassSecurityTrust*` called in constructor or `ngOnInit` without user input check
- Prototype pollution via Angular's internal merge utilities or spread in services

## Specific Vulnerabilities
- **CVE-2022-21866**: Angular CDK (Component Dev Kit) — clipboard and drag-drop APIs could be used in XSS attacks when processing unsanitized user content.
- **Angular DOM Sanitizer Bypass via SVG**: Certain SVG elements and attributes (`<use>`, `<animate>`, `<a>`, `<foreignObject>`) can bypass `DomSanitizer` sanitization and execute JavaScript when used with `[innerHTML]` or `bypassSecurityTrustHtml`.
- **Prototype Pollution**: Angular's `ɵsetClassDebugInfo` and internal merge patterns can be exploited via `__proto__` injection in deeply nested form/object inputs, affecting application-level logic.
- **Template Injection**: Server-side rendering with Angular Universal can be vulnerable to template injection if user input reflects into server-rendered HTML templates without proper escaping.
