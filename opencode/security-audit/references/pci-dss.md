# PCI DSS v4.0 Reference for Code Audit

## Requirements Overview

| Req | Title | Code Audit Relevance |
|-----|-------|---------------------|
| 1 | Network Security Controls | Firewall rules, network segmentation |
| 2 | Secure Configurations | Default passwords, hardening baselines |
| 3 | Protect Stored Account Data | Encryption, masking, truncation, key mgmt |
| 4 | Encrypt Transmission | TLS 1.2+, no SSL/early TLS |
| 5 | Protect Systems from Malware | AV, integrity monitoring |
| 6 | Develop & Maintain Secure Systems | **Direct code audit scope** |
| 7 | Restrict Access by Need-to-Know | Least privilege, RBAC |
| 8 | Identify & Authenticate Users | MFA (8.3), password policies (8.4) |
| 9 | Restrict Physical Access | Physical security |
| 10 | Log & Monitor | Audit trails, log retention, SIEM |
| 11 | Test Security | Scans (11.1), pentest (11.4), IDS (11.5) |
| 12 | Info Security Policy | Policy, risk assessment |

## Code Audit-Specific Requirements

### Requirement 6 — Secure Development

| Sub-req | Description | Audit Check |
|---------|-------------|-------------|
| 6.2.1 | Verify that software is not affected by published CVEs | Dependency scan |
| 6.2.2 | Newly discovered vulns addressed per risk ranking | Patch timeline |
| 6.3.1 | Secure coding techniques (OWASP Top 10) | SAST scan results |
| 6.3.2 | Code review before production | Peer review evidence |
| 6.4.1 | Public-facing web apps protected | WAF, input validation |
| 6.4.2 | Web app assessed for vulns annually | DAST/SAST reports |
| 6.5.1 | SSDL documented and followed | SDLC methodology |

### Requirement 11 — Testing

| Sub-req | Description |
|---------|-------------|
| 11.1.1 | Internal/external ASV scans quarterly |
| 11.4.1 | Internal penetration testing annually |
| 11.4.2 | External penetration testing annually |
| 11.4.3 | Remediation of findings per risk ranking |
| 11.4.7 | APT/threat-led penetration testing |

## SAQ Types

| SAQ | Scope |
|-----|-------|
| A | Card-not-present, fully outsourced |
| A-EP | E-commerce, outsourced payment |
| B | Terminals, no electronic storage |
| B-IP | Merchants with P2PE terminals |
| C | Payment application connected to internet |
| C-VT | Virtual terminal |
| D | All other merchants/ service providers |

## Mapping Findings

Map each finding to the PCI DSS requirement it violates:
- SQLi → 6.3.1 (secure coding)
- No TLS → 4.1.1 (encrypt transmission)
- Hardcoded PAN → 3.4 (render PAN unreadable)
