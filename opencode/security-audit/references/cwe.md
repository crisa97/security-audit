# CWE (Common Weakness Enumeration) Reference

## CWE ID to Vulnerability Type Mapping

| CWE ID | Name | Description |
|--------|------|-------------|
| CWE-20 | Improper Input Validation | Insufficient validation of user input |
| CWE-22 | Path Traversal | User input used in file path operations |
| CWE-77 | Command Injection | User input in shell commands |
| CWE-78 | OS Command Injection | OS command execution with user input |
| CWE-79 | XSS | Cross-Site Scripting |
| CWE-89 | SQL Injection | SQL query injection |
| CWE-90 | LDAP Injection | LDAP filter injection |
| CWE-91 | XML Injection | XML content injection |
| CWE-94 | Code Injection | eval(), dynamic code execution |
| CWE-95 | Eval Injection | eval() with user input |
| CWE-113 | HTTP Response Splitting | CRLF injection in headers |
| CWE-134 | Format String | printf format string with user input |
| CWE-200 | Information Exposure | Sensitive info in errors, responses |
| CWE-201 | Information Exposure Through Sent Data | PII in responses |
| CWE-250 | Execution with Unnecessary Privileges | Running as root/admin |
| CWE-259 | Hardcoded Password | Password in source code |
| CWE-269 | Improper Privilege Management | Missing privilege checks |
| CWE-276 | Incorrect Default Permissions | Files/dirs with world-writable perms |
| CWE-284 | Improper Access Control | Missing authorization |
| CWE-287 | Improper Authentication | Missing auth checks |
| CWE-295 | Improper Certificate Validation | Disabled TLS verification |
| CWE-297 | Improper Hostname Verification | Hostname mismatch in TLS |
| CWE-306 | Missing Auth for Critical Function | No auth on admin endpoints |
| CWE-307 | Improper Restriction of Auth Attempts | No rate limiting on login |
| CWE-310 | Cryptographic Issues | Weak crypto |
| CWE-311 | Missing Encryption | Plaintext data transmission |
| CWE-312 | Cleartext Storage | Plaintext sensitive data storage |
| CWE-326 | Inadequate Key Size | RSA < 2048, AES < 128 |
| CWE-327 | Broken/Risky Algorithm | MD5, SHA-1, RC4, DES |
| CWE-328 | Weak Hash | Reversible hashing for passwords |
| CWE-330 | Insufficient Randomness | Math.random for security |
| CWE-338 | Weak PRNG | Predictable random numbers |
| CWE-345 | Insufficient Verification | No integrity check |
| CWE-346 | Origin Validation Error | CORS misconfiguration |
| CWE-352 | CSRF | Cross-Site Request Forgery |
| CWE-362 | Race Condition | Concurrent execution issues |
| CWE-367 | TOCTOU | Time-of-check Time-of-use |
| CWE-377 | Insecure Temp File | Predictable temp file names |
| CWE-400 | Uncontrolled Resource Consumption | DoS |
| CWE-404 | Improper Resource Shutdown | Resource leak |
| CWE-434 | Unrestricted File Upload | RCE via file upload |
| CWE-444 | HTTP Request Smuggling | Inconsistent parsing |
| CWE-502 | Deserialization of Untrusted Data | RCE via deserialization |
| CWE-521 | Weak Password Requirements | No complexity rules |
| CWE-522 | Insufficiently Protected Credentials | Credentials in plaintext |
| CWE-532 | Info Exposure Through Logs | Sensitive data in logs |
| CWE-539 | Persistent Cookies | Cookie without expiry |
| CWE-601 | Open Redirect | URL redirect with user input |
| CWE-611 | XXE | XML External Entity |
| CWE-613 | Insufficient Session Expiration | Session never times out |
| CWE-614 | Sensitive Cookie Without Secure | Cookie over HTTP |
| CWE-639 | Authorization Bypass | IDOR/BOLA |
| CWE-640 | Weak Password Recovery | Reset token predictable |
| CWE-643 | XPath Injection | XPath query injection |
| CWE-652 | XQuery Injection | XQuery injection |
| CWE-703 | Improper Exception Handling | Stack traces exposed |
| CWE-706 | Use of Incorrectly-Resolved Name or Reference | SSRF |
| CWE-732 | Incorrect Permission for Critical Resource | World-readable secrets |
| CWE-754 | Improper Check for Exceptions | Missing error handling |
| CWE-759 | Unsalted Hash | Password hash without salt |
| CWE-770 | Allocation of Resources Without Limits | DoS |
| CWE-776 | Entity Expansion (XML bomb) | Billion Laughs attack |
| CWE-798 | Hardcoded Credentials | Credentials in code |
| CWE-807 | Untrusted Inputs in Security Decisions | User input in auth decisions |
| CWE-829 | Inclusion from Untrusted Source | Loading external scripts |
| CWE-863 | Incorrect Authorization | Broken access control |
| CWE-912 | Backdoor | Hidden access mechanisms |
| CWE-915 | Improperly Controlled Modification | Mass assignment |
| CWE-917 | Expression Language Injection | SSTI/SpEL |
| CWE-918 | SSRF | Server-Side Request Forgery |
| CWE-921 | Storage of Sensitive Data in Mechanics | Insecure key storage |
| CWE-940 | Man-in-the-Middle | MITM vulnerabilities |
| CWE-1021 | Improper Restriction of Rendered UI | Clickjacking |
| CWE-1284 | Improper Validation of Specified Quantity | Integer overflow |

## Mapping Audit Findings to CWE

Use the CWE that most accurately describes the root cause, not the symptom.
For example, a SQL injection that leaks data is CWE-89 (root cause = injection),
not CWE-200 (symptom = information exposure). Group findings by CWE for
consistent trending and remediation tracking across audits.
