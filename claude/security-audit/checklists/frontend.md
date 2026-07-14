# Frontend Security Checklist

## Objective
Identify client-side vulnerabilities including XSS, DOM-based attacks, client-side injection, insecure client storage, and CSP bypasses.

## Scope
JavaScript/TypeScript source files, HTML templates, client-side routing, client storage usage, CSP headers, and third-party script integration.

## Methodology

1. Map all client-side entry points (user input from forms, URL params, hash fragments, postMessage)
2. Trace data flow through DOM manipulation, template rendering, and storage
3. Evaluate Content Security Policy and other security headers
4. Review third-party script dependencies and SRI usage

## Checks

### Cross-Site Scripting (XSS)
- [ ] Reflected XSS: URL parameters rendered in HTML without encoding
- [ ] Stored XSS: user content stored and rendered without encoding
- [ ] DOM-based XSS: `innerHTML`, `outerHTML`, `document.write()`, `eval()`, `setTimeout(string)`
- [ ] XSS in SVG, MathML, or foreignObject
- [ ] XSS via script injection in JSONP responses
- [ ] XSS via mXSS (mutated XSS) in sanitizer bypass
- [ ] Template injection in client-side templates (Angular `{{}}`, Vue `{{}}`, JSX)

### Client-Side Injection
- [ ] HTML injection via `dangerouslySetInnerHTML` (React), `v-html` (Vue), `[innerHTML]` (Angular)
- [ ] CSS injection: `style` attributes with user input
- [ ] URL injection: `javascript:` URLs in `href`/`src`
- [ ] Prototype pollution: unsafe merge/extend with user-controlled objects
- [ ] Script injection via `import()` with dynamic paths

### Client Storage
- [ ] Sensitive data in localStorage (accessible via XSS)
- [ ] Tokens in localStorage (prefer httpOnly cookies)
- [ ] sessionStorage used for sensitive data
- [ ] Cache-control headers preventing sensitive data caching
- [ ] IndexedDB stores accessible to any page on origin

### Content Security Policy
- [ ] CSP not using `unsafe-inline` or `unsafe-eval`
- [ ] CSP restricts `script-src`, `object-src`, `base-uri`
- [ ] CSP nonce or hash used for inline scripts
- [ ] CSP reporting endpoint configured for violation reports
- [ ] CSP not bypassable via JSONP endpoints on allowlisted origins

### Third-Party Dependencies
- [ ] SRI (Subresource Integrity) on all CDN scripts
- [ ] No known-vulnerable frontend libraries
- [ ] No loading scripts over HTTP
- [ ] Iframes use `sandbox` attribute
- [ ] postMessage `origin` validated (not `*`)

### DOM Manipulation
- [ ] `location.hash`, `location.search`, `location.pathname` used safely
- [ ] `window.name` not used for sensitive data
- [ ] `postMessage` listener validates origin and input
- [ ] `eval()` / `new Function()` not used with dynamic input
- [ ] `setTimeout` / `setInterval` with string argument not used

### CSRF
- [ ] Anti-CSRF tokens on state-changing requests
- [ ] SameSite cookies (Lax or Strict) configured
- [ ] CSRF token tied to session, not reusable across sessions
- [ ] Double-submit cookie pattern implemented correctly

### WebSockets
- [ ] WSS enforced (not WS)
- [ ] Origin header validated on connection
- [ ] No sensitive data in WebSocket URL

### Frame Protection
- [ ] `X-Frame-Options: DENY` or `frame-ancestors` in CSP
- [ ] No clickjacking vulnerabilities
- [ ] Framebusting code present if framing allowed

## Evidence Required
- CSP headers and meta tags
- Client-side rendering code (React, Vue, Angular templates)
- Client storage read/write calls
- postMessage event listeners
- Third-party script inclusion
- Cookie configuration

## Expected Outcome
- XSS vulnerability identification (all 3 types)
- CSP bypass assessment
- Client-side injection risk evaluation
- Secure client storage recommendations
