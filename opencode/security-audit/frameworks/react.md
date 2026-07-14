# React Security Audit Reference

## Secure Patterns
- Default JSX auto-escaping `{userInput}` safely encodes HTML entities — rely on this for display
- Avoid `dangerouslySetInnerHTML` entirely; use React components or sanitized Markdown renderers
- Use controlled components with `onChange` validation for form inputs
- Store auth tokens in `httpOnly` cookies, never in `localStorage` or `sessionStorage`
- Use `encodeURIComponent()` for user-supplied URL parameters
- Apply CSP headers via server (helmet) to block inline scripts and eval
- Validate props with TypeScript interfaces rather than `prop-types`
- Use `useCallback`/`useMemo` carefully — avoid deriving functions from user input

## Insecure Patterns
- `dangerouslySetInnerHTML={{__html: userContent}}` with unsanitized rich text
- `eval()` / `new Function()` patterns in state derivation or callbacks
- `componentDidMount` or `useEffect` fetching from user-controlled URLs
- `onClick="javascript:..."` or `href` attributes with `javascript:` protocol
- `window.open(userUrl)` without URL validation
- `postMessage(target, data, '*')` with wildcard origin
- `document.write()` or `innerHTML` assignment through refs
- Storing JWTs in `localStorage` (accessible to any JS on the page)

## Sinks (Dangerous APIs)
| API | Risk |
|-----|------|
| `dangerouslySetInnerHTML={{__html: userContent}}` | XSS via raw HTML |
| `eval()` / `new Function()` in state | Arbitrary code execution |
| `href={userInput}` with `javascript:` | XSS via protocol handler |
| `window.open(userUrl)` | Open redirect / phishing |
| `postMessage(target, data, '*')` | Message injection |
| `ref.current.innerHTML = userContent` | DOM-based XSS |
| `document.write(userContent)` | DOM clobbering / XSS |
| `navigator.sendBeacon(userUrl)` | Data exfiltration |

## Sanitizers
- `DOMPurify.sanitize(dirty, options)` — allows safe HTML subset, configurable tags/attrs
- `sanitize-html` npm package — configurable tag/attribute allowlists
- `he` npm package — `he.encode(str)` / `he.decode(str)` for HTML entities
- `encodeURIComponent(str)` — safe URL parameter insertion
- `validator.js` — `escape()`, `stripLow()`, `whitelist()` for text content
- CSS-in-JS libraries (emotion, styled-components) auto-escape string values

## Validations
- TypeScript prop interfaces — compile-time type checking on component props
- Controlled component `onChange` handlers — `pattern` attribute, `setState` with validation
- `prop-types` runtime checks (limited, not security-focused)
- Form libraries (React Hook Form + zod/yup resolvers) with schema validation
- URL validation: built-in `URL` constructor, regex allowlists, origin matching

## Common Errors
- `dangerouslySetInnerHTML` used for rich text display without `DOMPurify`
- Auth tokens stored in `localStorage` — exposed to all JS in the same origin
- No Content-Security-Policy — inline scripts and eval allowed
- `postMessage` without `origin` validation in `message` event listener
- Direct DOM manipulation via refs (`ref.current.innerHTML`, `ref.current.insertAdjacentHTML`)
- User input passed to `React Router`'s `navigate()` / `history.push()` (open redirect)
- Arrow functions calling `eval`-like patterns: `new Function('return ' + userInput)()`
- Spread operator on user objects: `setState({...userObj})` — prototype pollution
- Using `user input` in `dangerouslySetInnerHTML` via SVG namespace tricks bypassing sanitizers

## Specific Vulnerabilities
- **CVE-2018-6341**: React SSR (Server-Side Rendering) — XSS via injection in server-rendered HTML attributes when React's SSR does not properly escape special characters.
- **XSS via SVG/Namespace**: `dangerouslySetInnerHTML` + SVG `<use href="...">` or `<a><animate>` elements can bypass simple sanitizers and execute JavaScript.
- **Prototype Pollution**: Spreading user-controlled objects into component state: `setState({...userObj})` can pollute `Object.prototype` if user input contains `__proto__` or `constructor` keys.
- **Third-party script injection**: Loading scripts from user-controlled `src` in `<script>` tags or dynamic import paths.
