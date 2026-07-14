# Next.js Security Audit Reference

## Secure Patterns
- Use `getServerSideProps` with server-side validation before passing data to page components
- Implement API route authentication middleware — check sessions/JWT in every `pages/api/*` handler
- Apply Next.js middleware (`middleware.ts`) for request-level auth, redirects, and header enforcement
- Set secure cookie config in `next.config.js` with `httpOnly`, `secure`, `sameSite: 'lax'`
- Use `next/script` with `strategy: 'afterInteractive'` for third-party scripts — avoid user-controlled `src`
- Configure `Content-Security-Policy` in `next.config.js` headers for defense in depth
- Validate `getServerSideProps` context params (`params`, `query`) with zod/joi before DB queries

## Insecure Patterns
- API routes in `pages/api/` without authentication middleware
- SSRF in `getServerSideProps` via `fetch(userUrl)` or `http.get(userUrl)`
- XSS via `dangerouslySetInnerHTML` in server-rendered components (no client-side re-escaping)
- Middleware bypass through path manipulation (trailing slash, URL encoding)
- Exposing secrets in `next.config.js` `publicRuntimeConfig` or `env` block
- ISR/SSG with user-triggered revalidation — DoS / cache poisoning
- Using `next/image` with user-supplied `src` URL (SSRF / open redirect)

## Sinks (Dangerous APIs)
| API | Risk |
|-----|------|
| `getServerSideProps` context `req`/`res` direct access | Bypass middleware |
| API route `req`, `res` objects | Injection, stack leak |
| `NextResponse.redirect(userUrl)` | Open redirect |
| `next/script src={userUrl}` | Script injection |
| `next/image src={userUrl}` | SSRF, image bomb |
| `revalidate` trigger from user | Cache poisoning |
| `getStaticProps` with user params | SSRF in build |
| `publicRuntimeConfig` secret | Client-side exposure |

## Sanitizers
- `DOMPurify.sanitize()` — sanitize rich text before `dangerouslySetInnerHTML` in SSR
- `next/script` careful `strategy` usage — restrict third-party origins
- `Content-Security-Policy` in `next.config.js` `async headers()` — mitigate XSS
- `encodeURIComponent()` / `URL` constructor — URL validation and encoding
- Server-side HTML entity encoding for SSR-rendered user content
- `validator.js` / `escape-html` for inline string sanitization in API routes

## Validations
- TypeScript types on `GetServerSidePropsContext`, `GetStaticPropsContext` — compile-time checking
- Middleware `matcher` configuration — restrict which routes middleware runs on
- API route validation with `zod` / `joi` schemas on `req.body`, `req.query`
- `next/navigation` `redirect()` and `notFound()` — safe navigation patterns
- Environment variable validation with `zod` (`envSchema`) at startup

## Common Errors
- API routes in `pages/api/` missing authentication — exposed to public internet
- Sensitive data leaked in `getServerSideProps` return (props appear in HTML source)
- SSRF via user-controlled URL in `getServerSideProps` — `fetch(\`https://api.example.com/data?url=${userInput}\`)`
- XSS via `dangerouslySetInnerHTML` in SSR — no browser DOM parser to auto-escape
- Secrets exposed in `publicRuntimeConfig` — bundled into client-side JS
- Middleware bypass via `x-middleware-subrequest` header, trailing slash, or double-encoding
- `next/image` SSRF via user-supplied `src` — fetches arbitrary URLs from server
- Server Action input not validated — `'use server'` functions accepting raw FormData

## Specific Vulnerabilities
- **CVE-2023-34246**: Next.js Middleware bypass — sending `x-middleware-subrequest: true` header allowed attackers to skip middleware authentication checks entirely in certain versions.
- **CVE-2024-34351**: Next.js 14 Server Actions — SSRF via redirect in Server Actions allowing attackers to make arbitrary server-side HTTP requests via crafted FormData redirects.
- **CVE-2024-34350**: Next.js path traversal in `start-server` — directory traversal via crafted URL segments exposing arbitrary files.
- **CVE-2025-29927**: Next.js Middleware bypass in versions 15.2.3 and below — specially crafted `x-middleware-subrequest` headers could skip middleware execution entirely.
