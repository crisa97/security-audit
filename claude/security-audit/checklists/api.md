# API Security Checklist

## Objective
Identify vulnerabilities in REST, GraphQL, gRPC, and SOAP API implementations including injection, broken authentication, excessive data exposure, mass assignment, and rate-limiting issues.

## Scope
All API endpoint definitions, controllers, route handlers, middleware, serializers, and API configuration files.

## Methodology

1. **Endpoint Enumeration**: Map all routes/endpoints from router files, decorators, annotations, or OpenAPI specs
2. **Input Tracing**: For each endpoint parameter (path, query, body, header), trace through controllers, validators, services, and sinks
3. **Auth Verification**: Confirm authentication and authorization are enforced at every endpoint
4. **Response Analysis**: Check serializers/DTOs for over-fetching and data exposure
5. **Rate Limiting**: Verify throttling is configured on mutation endpoints

## Checks

### Injection (SQL, NoSQL, LDAP, Command)
- [ ] Dynamic query construction with string concatenation
- [ ] Parameterized queries / prepared statements absent
- [ ] ORM methods using raw strings (e.g., `Model.where("name = '#{params[:name]}'")`)
- [ ] NoSQL query operators exposed (`$where`, `$gte`, `$ne`)
- [ ] LDAP filter construction with unsanitized input
- [ ] System command execution with user input

### Authentication
- [ ] Endpoints missing authentication decorators/middleware
- [ ] JWT: weak secret, alg=none, missing expiration, missing signature verification
- [ ] Session: predictable tokens, missing HttpOnly/Secure flags, no rotation
- [ ] OAuth: missing state parameter, CSRF in flow, redirect URI validation
- [ ] Basic auth over HTTP

### Authorization
- [ ] IDOR / BOLA: object references not validated against current user
- [ ] BFLA: function-level access control absent
- [ ] Missing role/permission checks on admin endpoints
- [ ] Vertical privilege escalation paths
- [ ] Mass assignment on create/update operations

### Data Exposure
- [ ] API returns full database entities instead of DTOs
- [ ] Stack traces or debug info in error responses
- [ ] Verbose error messages revealing existence of resources
- [ ] PII/PHI in URLs or response bodies without need

### Rate Limiting & DoS
- [ ] No rate limiting on login/registration/password reset
- [ ] No request size limits
- [ ] No pagination or pagination without max limits
- [ ] Expensive operations without caching

### GraphQL-Specific
- [ ] Introspection enabled in production
- [ ] No depth limiting on queries
- [ ] No query cost analysis
- [ ] Batching attacks on authentication
- [ ] Field-level authorization missing

### REST-Specific
- [ ] HTTP method override headers accepted
- [ ] CORS misconfigured (wildcard with credentials)
- [ ] Cache headers exposing sensitive data
- [ ] HSTS missing

### gRPC-Specific
- [ ] TLS disabled
- [ ] No authentication on RPC calls
- [ ] Reflection enabled in production
- [ ] No message size limits

## Evidence Required
- Route definitions and handler mappings
- Authentication middleware configuration
- Parameterized vs. non-parameterized queries
- Serializer/DTO definitions
- Rate limiter configuration
- CORS and security headers configuration
- Error response samples

## Expected Outcome
- Complete inventory of API endpoints with risk ratings
- Identified injection, auth, authorization, and data exposure vulnerabilities
- Prioritized remediation recommendations for each finding
