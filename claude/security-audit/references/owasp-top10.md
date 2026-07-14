# OWASP Top 10 (2021) — Reference

## A01: Broken Access Control
- **Description**: Failures in enforcing user permissions (IDOR, BOLA, BFLA, privilege escalation)
- **Common CWEs**: CWE-200, CWE-284, CWE-285, CWE-639
- **Detection**: Check every endpoint for auth middleware, check object ownership, check role checks
- **Prevention**: Deny by default, centralized access control, rate limiting, validate ownership

## A02: Cryptographic Failures
- **Description**: Weak crypto, exposed keys, missing TLS, improper certificate validation
- **Common CWEs**: CWE-259, CWE-311, CWE-312, CWE-327, CWE-328, CWE-330, CWE-338
- **Detection**: Check algorithm choices, key lengths, key storage, TLS versions, CSPRNG use
- **Prevention**: Use modern AEAD (AES-GCM, ChaCha20-Poly1305), bcrypt/argon2 for passwords, enforce TLS 1.2+

## A03: Injection
- **Description**: SQL, NoSQL, OS, LDAP, XPath, SSTI, XXE injection
- **Common CWEs**: CWE-77, CWE-78, CWE-79, CWE-89, CWE-90, CWE-94, CWE-113, CWE-116, CWE-917
- **Detection**: Trace all user input to sinks; check parameterization, escaping, context-aware sanitization
- **Prevention**: Parameterized queries, context-aware encoding, allowlist validation, safe APIs

## A04: Insecure Design
- **Description**: Architecture-level flaws, missing threat modeling, unprotected workflows
- **Common CWEs**: CWE-209, CWE-256, CWE-501, CWE-522, CWE-540, CWE-637, CWE-656
- **Detection**: Reconstruct architecture from code, identify missing controls, review design docs
- **Prevention**: Threat modeling in design phase, security requirements, secure design patterns

## A05: Security Misconfiguration
- **Description**: Default configs, debug mode in prod, unnecessary features, CORS misconfig
- **Common CWEs**: CWE-2, CWE-11, CWE-13, CWE-15, CWE-16, CWE-260, CWE-315
- **Detection**: Check config files, environment variables, framework defaults, cloud console
- **Prevention**: Hardening guides, automated config scanning, minimal features enabled

## A06: Vulnerable and Outdated Components
- **Description**: Using components with known CVEs, unmaintained dependencies
- **Common CWEs**: CWE-937, CWE-1035, CWE-1040, CWE-1104
- **Detection**: Check package manifests against CVE databases, check for EOL versions
- **Prevention**: Software Bill of Materials (SBOM), dependency scanning, regular updates

## A07: Identification and Authentication Failures
- **Description**: Weak passwords, credential stuffing, session fixation, missing MFA
- **Common CWEs**: CWE-255, CWE-259, CWE-287, CWE-288, CWE-307, CWE-613, CWE-620, CWE-798
- **Detection**: Check password policies, session management, token handling, MFA implementation
- **Prevention**: Strong password policy, MFA, rate limiting, secure session management, CSPRNG for tokens

## A08: Software and Data Integrity Failures
- **Description**: Unsafe deserialization, CI/CD pipeline compromise, supply chain attacks
- **Common CWEs**: CWE-345, CWE-353, CWE-426, CWE-494, CWE-502, CWE-565, CWE-784, CWE-829
- **Detection**: Check deserialization patterns, CI/CD config, dependency signing, artifact verification
- **Prevention**: Signed artifacts, integrity verification, safe deserialization, CI/CD security

## A09: Security Logging and Monitoring Failures
- **Description**: Insufficient logging, missing monitoring, no incident response
- **Common CWEs**: CWE-223, CWE-532, CWE-778
- **Detection**: Check log coverage, log accessibility, sensitive data in logs, monitoring alerts
- **Prevention**: Comprehensive audit logging, centralized SIEM, automated alerting, incident response plan

## A10: Server-Side Request Forgery (SSRF)
- **Description**: Server fetches URL from user input without proper validation
- **Common CWEs**: CWE-918
- **Detection**: Trace URLs from user input to HTTP client calls (fetch, curl, requests, http.get)
- **Prevention**: Allowlist of allowed URLs/domains, URL validation, network segmentation, disable unnecessary redirects
