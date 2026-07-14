# Vue.js Security Audit Reference

## Secure Patterns
- **`{{ }}` double-mustache syntax**: Auto-escapes HTML. Safe for rendering user text.
- **`v-bind` attribute binding**: Escapes attribute values. Safe for dynamic attributes.
- **Computed properties**: Use for sanitizing/transforming data before render.
- **Route navigation guards**: `beforeEach`, `beforeEnter` for auth checks.
- **`v-pre` directives**: Render static content without compilation overhead.
- **Server-side rendering with `@vue/server-renderer`**: Use with context sanitization.
- **`v-once`**: Static content that should never change.

## Insecure Patterns
- **`v-html="userContent"`**: Renders raw HTML. XSS vector.
- **`:href="userUrl"` with `javascript:` URLs**: Allows script execution.
- **`dangerouslySetInnerHTML`** in render functions (JSX): XSS via raw HTML.
- **`:src="userUrl"`**: Open redirect or script injection.
- **`v-bind` with user-controlled object keys**: Dynamic property injection.
- **`:style` with user object**: CSS injection (data exfiltration).

## Sinks (Dangerous Functions/APIs)
| Sink | Risk |
|------|------|
| `v-html="userContent"` | XSS via raw HTML |
| `:href="userUrl"` | `javascript:` URL XSS |
| `:src="userUrl"` | Open redirect, XSS |
| `dangerouslySetInnerHTML` | JSX raw HTML XSS |
| `this.$refs.el.innerHTML = ...` | DOM XSS |
| `eval()` in template expressions | RCE (pre-v2.6 mitigated) |
| `:style="userObject"` | CSS injection |
| `new Function()` in templates | RCE in SSR contexts |
| `window.__INITIAL_STATE__` | SSR XSS if unsanitized |

## Sanitizers
- **DOMPurify** (`npm/dompurify`): Gold standard. `DOMPurify.sanitize(dirty)`.
- **vue-sanitize**: Vue plugin wrapping DOMPurify.
- **xss npm package** (`filterXSS`): Alternative. Configure whitelist.
- **DOMPurify with SVG stripping**: Prevent SVG-based XSS.
- **Server-side DOMPurify**: Use `jsdom` to run on Node.

## Validations
- **VeeValidate**: Built-in rules (`required`, `email`, `min`, `max`, `regex`).
- **Vuelidate**: Lightweight, composable validators.
- **Custom validators in computed/watch**: Pattern for real-time validation.
- **HTML5 input validation**: `type`, `pattern`, `minlength`, `maxlength`.
- **Vue Formulate**: Form library with built-in validation.

## Common Errors
1. **`v-html` without sanitization**: Most common Vue XSS.
2. **`:href`/`:src` URL injection**: Accepting full URLs without protocol whitelist.
3. **Prototype pollution via deepMerge**: Vue.use merges options unsafely.
4. **Template injection in `:style`**: CSS expression injection in old IE.
5. **SSR XSS via `window.__INITIAL_STATE__`**: Serialized state must be sanitized.
6. **Vuex store with sessionStorage**: Unencrypted sensitive data.

## Specific CVEs
| CVE | Description |
|-----|-------------|
| **CVE-2020-22669** | Vue template compiler RCE via malicious template strings |
| **CVE-2023-26484** | Template injection in `v-pre` directive context |
| **CVE-2021-23368** | Vue SSR XSS via `window.__INITIAL_STATE__` |
| **CVE-2020-8151** | Vue CLI served files with directory traversal |
