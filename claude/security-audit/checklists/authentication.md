# Authentication Security Checklist

## Objective
Verify the implementation of authentication mechanisms including credential management, session handling, token lifecycle, multi-factor authentication, and password policies.

## Scope
Login flows, registration, password reset, session management, JWT/OAuth/token handling, MFA implementation, remember-me functionality, and account recovery.

## Methodology

1. Map all authentication entry points (login, register, reset, MFA setup, social login)
2. Trace credential flow from client through transport, server validation, and storage
3. Review session/token generation, storage, transmission, and invalidation
4. Check all authentication bypass paths (direct object access, debug endpoints, internal networks)

## Checks

### Password Management
- [ ] Minimum password length and complexity enforced server-side
- [ ] Passwords hashed with bcrypt/scrypt/argon2 (not MD5, SHA-1, SHA-256)
- [ ] Password hashing cost factor adequate (bcrypt >= 10, argon2 >= 3 iterations)
- [ ] No password length maximum (or >= 128 chars)
- [ ] Password change requires current password verification
- [ ] No password in response bodies or logs
- [ ] Account lockout after N failed attempts (N <= 10)
- [ ] Lockout duration increases with repeated failures
- [ ] Credential stuffing protections (rate limiting, CAPTCHA)

### Session Management
- [ ] Session ID generated with CSPRNG (not predictable, not timestamp-based)
- [ ] Session ID length >= 128 bits
- [ ] Session cookie has Secure, HttpOnly, SameSite flags
- [ ] Session timeout (idle and absolute) enforced
- [ ] Session invalidated on logout (server-side)
- [ ] Session invalidated on password change
- [ ] Concurrent session limit enforced
- [ ] Session fixation prevented (new session on login)

### JWT / Token Management
- [ ] JWT signed with strong algorithm (RS256/ES256, not HS256 for multi-service)
- [ ] Algorithm verification prevents alg=none attacks
- [ ] Expiration (exp) claim enforced server-side
- [ ] Not-before (nbf) and issued-at (iat) validated
- [ ] JWT ID (jti) used for replay prevention
- [ ] Token stored securely (httpOnly cookie, not localStorage)
- [ ] Refresh token rotation on each use
- [ ] Token revocation mechanism exists for breaches

### Multi-Factor Authentication
- [ ] MFA enforced for privileged operations
- [ ] TOTP secrets stored encrypted
- [ ] Backup codes are single-use and hashed
- [ ] SMS MFA not used (prefer TOTP or hardware keys)
- [ ] MFA bypass via alternate login paths prevented

### Password Reset / Recovery
- [ ] Reset tokens are cryptographically random (CSPRNG)
- [ ] Reset tokens expire (<= 15 minutes)
- [ ] Reset token invalidated after use
- [ ] No email address enumeration in reset flow
- [ ] Security questions not used
- [ ] Account recovery requires identity verification

### OAuth / Social Login
- [ ] State parameter present and validated (CSRF prevention)
- [ ] Redirect URI: exact match validation, not prefix match
- [ ] No authorization code interception vulnerability
- [ ] PKCE enforced for public clients
- [ ] Scope validation on token exchange

### Remember-Me / Persistent Login
- [ ] Remember-me token is random and stored hashed in database
- [ ] Token tied to specific device/browser fingerprint
- [ ] Token expires after defined period or uses rolling rotation

## Evidence Required
- Password hashing configuration and algorithm details
- Session cookie attributes (Secure, HttpOnly, SameSite, Domain, Path)
- JWT signing key management and algorithm handling
- Rate limiting configuration for auth endpoints
- MFA implementation details
- Password reset token generation and storage

## Expected Outcome
- Authentication mechanism risk assessment
- Identification of weak credential policies, session flaws, token mismanagement
- Specific recommendations for hardening authentication
