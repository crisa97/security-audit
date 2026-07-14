# Risk Rating Rule

## Purpose
Assign consistent, defensible severity ratings to all findings using CVSS v3.1 methodology adapted for static analysis results. Claude must justify every score component transparently.

## CVSS v3.1 Scoring

### Base Score Metrics

#### Exploitability Metrics

**Attack Vector (AV)**
| Value | Description | When to Use |
|-------|-------------|-------------|
| Network (AV:N) | Remotely exploitable from network | API endpoints, exposed services, network-accessible sinks |
| Adjacent (AV:A) | Requires adjacent network access | Internal service with network segmentation |
| Local (AV:L) | Requires local access | CLI tool, local privilege escalation |
| Physical (AV:P) | Requires physical access | USB-based attacks, console access |

**Attack Complexity (AC)**
| Value | Description | When to Use |
|-------|-------------|-------------|
| Low (AC:L) | No special conditions | Direct injection, no WAF, no ASLR |
| High (AC:H) | Special conditions required | WAF present, ASLR/DEP, need to guess values |

**Privileges Required (PR)**
| Value | Description | When to Use |
|-------|-------------|-------------|
| None (PR:N) | No authentication needed | Public endpoints, unauthenticated APIs |
| Low (PR:L) | Basic user privileges | Authenticated user, standard role |
| High (PR:H) | Administrative privileges | Admin endpoints, root access required |

**User Interaction (UI)**
| Value | Description | When to Use |
|-------|-------------|-------------|
| None (UI:N) | No user action needed | SQLi, direct API call |
| Required (UI:R) | User action needed | XSS requires victim to visit page, CSRF requires click |

#### Impact Metrics

**Confidentiality (C)**
| Value | Description |
|-------|-------------|
| High (C:H) | All data compromised, or critical data (PII, credentials, financial) |
| Low (C:L) | Some non-sensitive data disclosed |
| None (C:N) | No data disclosure |

**Integrity (I)**
| Value | Description |
|-------|-------------|
| High (I:H) | Data/system fully compromised, RCE, persistent modifications |
| Low (I:L) | Limited data modification possible |
| None (I:N) | No integrity impact |

**Availability (A)**
| Value | Description |
|-------|-------------|
| High (A:H) | Service fully unavailable, DoS, system crash |
| Low (A:L) | Performance degradation, partial unavailability |
| None (A:N) | No availability impact |

### Scoring Guidance for Common Findings

| Finding | Typical AV | AC | PR | UI | C | I | A | Score |
|---------|-----------|-----|-----|-----|-----|-----|-----|-------|
| SQL Injection (unauthenticated) | N | L | N | N | H | H | N | 9.8 Critical |
| SQL Injection (authenticated) | N | L | L | N | H | H | N | 8.8 High |
| Stored XSS | N | L | L | R | L | L | N | 5.4 Medium |
| Reflected XSS | N | L | N | R | L | L | N | 6.1 Medium |
| Command Injection | N | L | L | N | H | H | H | 9.1 Critical |
| IDOR / BOLA | N | L | L | N | H | N | N | 6.5 Medium |
| SSRF | N | L | L | N | H | L | N | 7.5 High |
| Insecure Deserialization | N | L | L | N | H | H | L | 8.8 High |
| Hardcoded Secret (prod) | N | L | N | N | H | L | N | 7.5 High |
| Missing Authentication | N | L | N | N | H | H | N | 9.8 Critical |
| Weak Crypto (weak algorithm) | N | H | N | N | H | N | N | 7.5 (AV:N/AC:H) |
| No CSP | N | L | N | R | L | L | N | 5.1 Medium (AV:N/AC:L/PR:N/UI:R) |
| Race Condition | N | H | L | N | L | H | L | 6.8 Medium |
| Prototype Pollution | N | L | N | N | L | H | N | 8.2 High |
| Dependency CVE Critical | N | L | N | N | H | H | L | 9.1 Critical |

### Temporal Score Modifiers

| Metric | Value | Adjustment |
|--------|-------|------------|
| Exploit Code Maturity (E) | Not Defined (X) | No adjustment |
| | High (H) / Functional (F) / Proof-of-Concept (P) | +0-1 severity |
| | Unproven (U) | -0.5 severity |
| Remediation Level (RL) | Not Defined (X) | No adjustment |
| | Official Fix (O) | -1 severity |
| | Temporary Fix (T) | -0.5 severity |
| | Workaround (W) | -0.25 severity |
| | Unavailable (U) | No adjustment |
| Report Confidence (RC) | Confirmed (C) | No adjustment |
| | Reasonable (R) | -0.25 severity |
| | Unknown (U) | -0.5 severity |

### Environmental Score Modifiers

| Metric | Adjustment |
|--------|------------|
| Confidentiality Requirement (CR) | If PII/PHI/financial data: +0.5 severity |
| Integrity Requirement (IR) | If financial/billing: +0.5 severity |
| Availability Requirement (SA) | If critical uptime needed: +0.5 severity |

## Severity Buckets

| CVSS Score | Severity | Color | Response Time |
|------------|----------|-------|---------------|
| 9.0 - 10.0 | Critical | Red | ≤ 24 hours |
| 7.0 - 8.9 | High | Orange | ≤ 7 days |
| 4.0 - 6.9 | Medium | Yellow | ≤ 30 days |
| 0.1 - 3.9 | Low | Blue | ≤ 90 days |
| 0.0 | Info | Grey | Informational |

## Business Impact Translation

Translate CVSS to business language:

| CVSS Severity | Business Impact | Example |
|---------------|-----------------|---------|
| Critical | Direct financial loss, major regulatory fine, complete system compromise | SQLi on public endpoint exposing all customer PII |
| High | Significant reputational damage, operational disruption, compliance violation | Stored XSS affecting all admin users |
| Medium | Partial data exposure, limited functionality impact | IDOR allowing viewing other users' non-sensitive data |
| Low | Minor information disclosure, best practice violation | Missing security headers without known exploit path |
| Info | Recommendation, hardening, future-proofing | CSP header nonce not rotated, version header exposed |

## Reasoning Template

```
METRIC: [AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N]
RATIONALE:
  AV:N - Exploitable remotely over network
  AC:L - No special conditions required
  PR:N - No authentication needed
  UI:N - No user interaction required
  S:U - Single component affected
  C:H - Complete data confidentiality loss
  I:H - Complete data integrity loss
  A:N - No availability impact
BASE SCORE: 9.8
TEMPORAL: [E:F/RL:U/RC:C] → 8.8
ENVIRONMENTAL: [CR:H/IR:M/AR:L] → 9.2
FINAL: 9.2 (Critical)
EFFECTIVE SEVERITY: Critical → urgent remediation required within 24 hours
```

## Default Stance

**Rate conservatively.** When uncertain between two values, choose the one that gives a higher severity. This ensures findings are not under-reported. The manual reviewer can downgrade, but cannot upgrade if the initial analysis was too conservative.
