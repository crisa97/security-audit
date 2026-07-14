# MITRE ATT&CK Reference (Software Supply Chain & Cloud)

## Key Techniques for Code Audit Findings

| ID | Name | Description |
|----|------|-------------|
| T1190 | Exploit Public-Facing Application | SQLi, RCE, SSRF in web apps |
| T1195 | Supply Chain Compromise | Third-party component compromise |
| T1195.001 | Compromise Software Dependencies | Malicious dependency injection |
| T1195.002 | Compromise Software Supply Chain | Build pipeline compromise |
| T1210 | Exploitation of Remote Services | Protocol-level exploitation |
| T1213 | Data from Information Repositories | Secrets in source/CI/CD |
| T1505 | Server Software Component Injection | Web shell, backdoor |
| T1525 | Implant Internal Image | Malicious Docker image |
| T1550.001 | Application Access Token | JWT/session token theft |
| T1552 | Unsecured Credentials | Exposed secrets |
| T1552.001 | Credentials in Files | Config files with secrets |
| T1552.004 | Private Keys | Exposed SSH/TLS private keys |
| T1552.005 | Cloud Instance Credentials | IMDS metadata exploit |
| T1556 | Modify Auth Process | Authentication backdoor |
| T1557 | Adversary-in-the-Middle | TLS stripping/misconfig |
| T1574.002 | DLL Side-Loading | DLL hijacking |
| T1574.010 | Services File Permissions | Weak service permissions |
| T1609 | Container Administration Command | kubectl abuse |
| T1610 | Deploy Container | Malicious container deployment |
| T1611 | Escape to Host | Container breakout |
| T1613 | Container and Resource Discovery | Enumeration via API |
| T1649 | Steal/Forge Auth Certificates | Certificate theft |
| T1651 | Cloud Infrastructure Discovery | Cloud resource enumeration |
| T1659 | Content Injection | User content injection |

## Mapping Findings to ATT&CK

Use ATT&CK to describe the _adversarial goal_ behind a finding — what an attacker
could accomplish. Example:
- Hardcoded AWS key → T1552.001 (Unsecured Credentials: Credentials in Files)
- SSRF vulnerability → T1190 (Exploit Public-Facing Application)
- Dependency with known CVE → T1195.001 (Compromise Software Dependencies)

ATT&CK is best for risk communication to security operations teams. Pair with
CWE (technical root cause) and CAPEC (attack method) for complete coverage.
