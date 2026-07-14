# OWASP API Security Top 10 (2023) — Reference

## API1: Broken Object Level Authorization (BOLA)
- **Description**: API endpoints exposing object IDs without verifying user authorization
- **Detection**: Check UUID/user ID in URL paths and query params against current session
- **Prevention**: Use random UUIDs, verify ownership on every object access, test with User A tokens accessing User B resources
- **Testing**: `GET /api/users/1234/orders` → try with User B's token

## API2: Broken Authentication
- **Description**: Weak auth mechanisms, credential stuffing, token forgery
- **Detection**: Check JWT verification (alg=none, weak secret), password policies, rate limiting on login
- **Prevention**: Strong password policies, MFA, rate limiting, secure JWT implementation, credential hashing (bcrypt/argon2)

## API3: Broken Object Property Level Authorization
- **Description**: API exposes properties the user should not be able to read/write (mass assignment)
- **Detection**: Check DTOs vs entities (are they the same?), check if user can set `role`, `is_admin`, `password`
- **Prevention**: DTOs/ViewModels separate from entities, allowlist of modifiable fields, input validation

## API4: Unrestricted Resource Consumption
- **Description**: No rate limiting, no pagination limits, expensive operations unconstrained
- **Detection**: Check rate limiter config, pagination parameters, max page size, expensive DB queries
- **Prevention**: Rate limiting per user/IP, limit pagination (max 100 items), timeout on operations

## API5: Broken Function Level Authorization
- **Description**: Admin/privileged endpoints accessible by regular users, HTTP method manipulation
- **Detection**: Check for admin endpoints without @PreAuthorize/requires_role, check HTTP method override
- **Prevention**: Role-based access on every function, deny by default, consistent authorization middleware

## API6: Unrestricted Access to Sensitive Business Flows
- **Description**: Automated abuse of business processes (web scraping, bulk operations, voting)
- **Detection**: Check for business-critical flows without rate limiting, CAPTCHA, or human verification
- **Prevention**: Rate limiting, CAPTCHA, anomaly detection, device fingerprinting

## API7: Server Side Request Forgery (SSRF)
- **Description**: API fetches remote resources based on user-controlled URLs
- **Detection**: Check URL parameters passed to http.get/fetch/curl/open, check file uploads that fetch URLs
- **Prevention**: URL allowlist, disable URL fetching where not needed, network segmentation, validate URL schema/protocol

## API8: Security Misconfiguration
- **Description**: CORS misconfig, verbose errors, unnecessary HTTP methods, missing security headers
- **Detection**: Check CORS headers, error responses, OPTIONS response for enabled methods
- **Prevention**: CORS allowlist, disable verbose errors, restrict HTTP methods, add security headers

## API9: Improper Inventory Management
- **Description**: Exposed API versions, staging/QA endpoints in production, undocumented endpoints
- **Detection**: Check for `/v1`, `/v2`, `/api-test`, `/debug`, `/graphql` endpoint exposure
- **Prevention**: API inventory management, old version retirement, gateways to hide internal APIs

## API10: Unsafe Consumption of APIs
- **Description**: Blindly trusting third-party API responses without validation
- **Detection**: Check where third-party API responses are consumed; are they validated? Sanitized? Treated as untrusted?
- **Prevention**: Validate all third-party API responses, treat them as untrusted input, limit data passed to sinks

## Common API Vulnerabilities Across All Categories
- Weak authentication (no MFA, password spraying)
- JWT: none algorithm, weak secret, no expiration, no jti
- OAuth: missing state parameter, redirect URI manipulation
- API keys: transmitted over HTTP, hardcoded in source, no rotation
- Mass assignment: user can set fields they shouldn't
- Missing object-level authorization
- No input validation on array/object parameters
- Injection via NoSQL operators ($where, $regex, $gt)
- GraphQL introspection enabled in production
- Insecure WebSocket messages
