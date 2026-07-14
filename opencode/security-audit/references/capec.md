# CAPEC (Common Attack Pattern Enumeration and Classification) Reference

## Key Attack Patterns for Code Review

| CAPEC ID | Name | Description |
|----------|------|-------------|
| CAPEC-7 | Blind SQL Injection | Inferring data via boolean/ time-based SQLi |
| CAPEC-8 | Buffer Overflow | Memory corruption via overflow (C/C++) |
| CAPEC-15 | Command Delimiters | Injection via shell metacharacters |
| CAPEC-18 | XSS | Cross-Site Scripting (all types) |
| CAPEC-19 | SQL Injection | Classic SQL injection |
| CAPEC-22 | Exploiting Trust in Client | Bypassing client-side validation |
| CAPEC-23 | Path Traversal | Directory traversal |
| CAPEC-32 | XSS Through HTTP Headers | Header-based XSS |
| CAPEC-36 | Using Unpublished or Obsolete APIs | Deprecated/risky API usage |
| CAPEC-37 | LFI | Local File Inclusion |
| CAPEC-38 | RFI | Remote File Inclusion |
| CAPEC-41 | Email Header Injection | SMTP header injection |
| CAPEC-43 | RESTful API Manipulation | API parameter tampering |
| CAPEC-48 | Session Credential Falsification | Session hijacking |
| CAPEC-53 | POST as GET | HTTP method tampering |
| CAPEC-59 | Session Fixation | Forcing a known session ID |
| CAPEC-60 | Reusing Session IDs | Session reuse after logout |
| CAPEC-63 | CSRF | Cross-Site Request Forgery |
| CAPEC-66 | SQL Injection via Config Files | Injection through config |
| CAPEC-73 | User-Controlled Filename | File operation with user input |
| CAPEC-77 | Manipulating User State | State parameter tampering |
| CAPEC-83 | XPath Injection | XPath query injection |
| CAPEC-88 | OS Command Injection | OS command injection |
| CAPEC-94 | MITM | Man-in-the-Middle |
| CAPEC-98 | Phishing | Open redirect for phishing |
| CAPEC-108 | SQL Injection → Command Line | SQLi to RCE |
| CAPEC-109 | ORM Injection | ORM query injection |
| CAPEC-113 | Clickjacking | UI redress attack |
| CAPEC-114 | Open Redirect | Unvalidated redirect |
| CAPEC-115 | Authentication Bypass | Auth logic bypass |
| CAPEC-116 | JWT Attack | JWT alg=none or weak key |
| CAPEC-118 | Mass Assignment | Parameter binding abuse |
| CAPEC-119 | SSTI | Server-Side Template Injection |
| CAPEC-120 | XXE | XML External Entity |
| CAPEC-121 | Type Juggling | PHP loose comparison |
| CAPEC-124 | Race Condition | Concurrent execution |
| CAPEC-126 | Path Traversal | Path traversal (detailed) |
| CAPEC-131 | Resource Injection | Resource identifier tampering |
| CAPEC-133 | SSRF | Server-Side Request Forgery |
| CAPEC-134 | Email Injection | SMTP injection |
| CAPEC-151 | IDOR | Insecure Direct Object Reference |
| CAPEC-157 | NoSQL Injection | MongoDB/NoSQL injection |
| CAPEC-160 | Prototype Pollution | JS prototype chain pollution |
| CAPEC-162 | Manipulating Hidden Fields | Hidden form field tampering |
| CAPEC-166 | Unsafe Deserialization | Deserialization to RCE |
| CAPEC-169 | Zip Slip | Archive extraction path traversal |
| CAPEC-175 | Code Inclusion | Dynamic code include |
| CAPEC-176 | Configuration Manipulation | Config file tampering |
| CAPEC-207 | ReDoS | Regex DoS |
| CAPEC-261 | Known Vulnerable Components | Supply chain |
| CAPEC-437 | Dependency Confusion | Package name squatting |
| CAPEC-440 | Typosquatting | Typo-squatted package names |
| CAPEC-510 | SSRF (detailed) | SSRF with URL schema abuse |
| CAPEC-538 | File Upload XSS | XSS via uploaded file |
| CAPEC-541 | MIME Type Mismatch | Upload MIME validation |
| CAPEC-586 | Object Injection | Deserialization |
| CAPEC-588 | DOM-Based XSS | Client-side XSS |
| CAPEC-624 | Reverse Tabnabbing | target=_blank abuse |
| CAPEC-649 | TOCTOU | Time-of-check Time-of-use |
| CAPEC-650 | CSRF via Token Fixation | CSRF token fixation |
| CAPEC-652 | Prototype Pollution (detailed) | Deep pollution |
| CAPEC-664 | SSTI | Server-Side Template Injection |
| CAPEC-665 | JWT Alg Confusion | Algorithm confusion |
| CAPEC-666 | Deserialization of Untrusted Data | Deserialization RCE |
| CAPEC-691 | SSRF via URL Schema | Protocol handler abuse |
| CAPEC-692 | BOLA | Broken Object Level Auth |
| CAPEC-693 | BFLA | Broken Function Level Auth |
| CAPEC-695 | OAuth State Parameter Spoofing | OAuth CSRF |
| CAPEC-696 | IDOR | Direct object reference |

## Usage

Map each finding to the CAPEC attack pattern that best describes the exploitation
method. Pair with CWE for root cause. Example: SQLi finding → CAPEC-19 + CWE-89.
