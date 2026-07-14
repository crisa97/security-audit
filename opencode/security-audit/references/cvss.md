# CVSS v3.1 Scoring Reference

## Metrics

| Metric | Abbr. | Values |
|--------|-------|--------|
| Attack Vector | AV | N(network), A(adjacent), L(local), P(physical) |
| Attack Complexity | AC | L(low), H(high) |
| Privileges Required | PR | N(none), L(low), H(high) |
| User Interaction | UI | N(none), R(required) |
| Scope | S | U(unchanged), C(changed) |
| Confidentiality | C | H(high), L(low), N(none) |
| Integrity | I | H(high), L(low), N(none) |
| Availability | A | H(high), L(low), N(none) |

## Severity Bands

| Severity | Score Range |
|----------|-------------|
| None | 0.0 |
| Low | 0.1–3.9 |
| Medium | 4.0–6.9 |
| High | 7.0–8.9 |
| Critical | 9.0–10.0 |

## Base Score Formula

Base Score = min(1.08 × (ISS + E), 10) × ScopeMultiplier

Where:
- ISS = 1 − (1 − C) × (1 − I) × (1 − A)
- E = 0 if S=U else 0.5
- ScopeMultiplier = 1.0 if S=U else 1.12

## Reading a Vector String

`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- AV:N = Network-accessible
- AC:L = No special conditions
- PR:N = No privileges required
- UI:N = No user interaction
- S:U = Scope unchanged
- C:H/I:H/A:H = Full CIA impact

→ Base Score: **9.8 (Critical)**

## Common Finding Score Examples

| Finding | Vector | Score | Severity |
|---------|--------|-------|----------|
| SQLi in public API, no auth, full DB dump | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 9.8 | Critical |
| Stored XSS in admin panel, low priv required | AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N | 5.4 | Medium |
| Hardcoded AWS key in private repo | AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N | 5.9 | Medium |
| TLS cert validation disabled | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | 9.1 | Critical |
| Rate limiting missing on login | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 | Medium |

## Environmental & Temporal

Environmental (modified base): E-CR, E-IP, E-M, E-AC, E-PR, E-UI, E-S, E-C, E-I, E-A
Temporal: E(exploit code maturity), RL(remediation level), RC(report confidence)

Use CVSS for consistent severity communication. Pair with CWE for the finding type.
