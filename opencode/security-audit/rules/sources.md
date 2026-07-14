# Sources Rule

## Purpose
Identify every untrusted entry point where external data enters the application. Sources define the attack surface — every source is a potential injection point.

## Complete Source Classification

### HTTP/TCP Layer (Web Applications)

#### Request Body
- `request.body`, `request.data`, `@RequestBody`, `req.body`
- Form data: `request.form`, `request.formData()`, `req.body.form`
- JSON body: `request.json()`, `req.body.json`, `@RequestBody Map`
- XML body: `request.xml`, XML parsers
- Multipart: `request.files`, `request.file`, `@RequestParam MultipartFile`
- GraphQL: `args`, `variables`, `rootValue`, GraphQL variables

#### URL Parameters
- Query: `request.query`, `req.query`, `request.GET`, `@RequestParam`
- Path: `request.params`, `req.params`, `@PathVariable`, request.args
- Fragment: `request.fragment`, `window.location.hash`
- Full URL: `request.url`, `req.url`, `request.path`

#### Headers
- `request.headers`, `req.headers`, `@RequestHeader`
- `Authorization`, `Cookie`, `X-Forwarded-For`, `X-Real-IP`, `Origin`
- `Referer`, `User-Agent`, `Content-Type`, `Accept`
- Custom headers: `X-Client-Id`, `X-Correlation-Id`
- `Host` header (host header injection)
- `X-Forwarded-Host`, `X-Forwarded-Proto`

#### Cookies
- `request.cookies`, `req.cookies`, `@CookieValue`
- `document.cookie` (client-side)
- Parsed session cookies

#### WebSocket Messages
- `websocket.on('message')`, `@OnMessage`, `ws.onmessage`
- Channel messages in real-time frameworks (Socket.IO, SignalR)
- WebSocket handshake parameters

### File System Sources
- File uploads: `req.files`, uploaded file content
- File reads: `fs.readFile()`, `file_get_contents()`, `File.ReadAllText()`
- CSV/Excel parsing: `csv.parse()`, parsed spreadsheet cells
- XML/JSON file parsing
- Archive extraction: unzipped/unpacked file contents
- Symbolic link targets (if followed)

### External Service Sources
- HTTP responses from third-party APIs
- Database query results (if previously written with tainted data)
- Message queue messages (Kafka, RabbitMQ, SQS, Pub/Sub)
- gRPC responses from other services
- GraphQL response from downstream services
- Webhook payloads from external services

### Internal Communication Sources
- IPC messages (pipes, sockets, D-Bus)
- Shared memory segments
- Signal handlers
- stdin (CLI tools)

### Environment & Configuration
- Environment variables (if user-configurable)
- Configuration files (if user-writable)
- Feature flags (if user-controllable)
- Command-line arguments

### Client-Side Sources (Frontend)
- `document.cookie`, `localStorage.getItem()`, `sessionStorage.getItem()`
- `window.location.{href,search,hash,pathname}`
- `window.name`
- `postMessage` event
- `history.state`
- `navigator.{sendBeacon,share,clipboard}`
- `fetch`/`XMLHttpRequest` responses
- User input events: `onchange`, `oninput`, `onsubmit`, keypress
- `document.referrer`
- `document.documentURI`
- `window.opener` (cross-origin)
- Web Worker messages
- Service Worker events (`fetch`, `message`, `push`)
- WebRTC data channels
- IndexedDB reads
- Cache API reads

### Authentication/Identity Sources
- JWT claims (if not properly verified)
- SAML assertions (if not properly verified)
- OAuth tokens (if not properly verified)
- Session data (if session was created from tainted data)

## How Claude Should Reason

```
For each file being analyzed:
  1. Scan for patterns matching the source categories above
  2. For each identified source, record:
     - Source type (HTTP param, file, header, etc.)
     - Specific parameter/field name
     - File and line number
     - Any initial processing (trim, normalize, decode)
     - Framework-specific annotation (e.g., @RequestParam, req.query)
  3. Assign a source ID (S1, S2, ...) for cross-referencing in taint analysis
  4. Group sources by trust level:
     - Untrusted: All external input (HTTP, files, third-party, env)
     - Semi-trusted: Authenticated user data, internal service data (still verify)
     - Trusted: Application configuration, compile-time constants (still verify if config is mutable)
```

## Critical Paths to Check

1. **Input that skips controllers**: Static files, direct DB access, CLI tools, admin scripts
2. **Input that bypasses serialization**: Binary protocols, custom wire formats
3. **Input that arrives via side channels**: DNS, email, carrier pigeon
4. **Input that's assumed safe**: "This is an internal API" — but what if it's exposed via a new gateway?
5. **Indirect injection points**: $http parameters → SQL query via ORM "helper" function

## Source Confidence Criteria

| Confidence | Criteria |
|------------|----------|
| High | Direct user input at an application entry point (HTTP handler, CLI, file upload handler) |
| Medium | Derived input (processed, stored, then re-read) or semi-trusted sources |
| Low | Potential input via unusual paths or speculative sources |

## Default Stance

**ALL INPUT IS TAINTED until proven otherwise.** The absence of evidence of sanitization is evidence of absence of sanitization.
