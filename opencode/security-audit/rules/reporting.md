# Reporting Rule

## Purpose
Define the standardized format, structure, and quality requirements for all finding and report outputs. Every output must be actionable, defensible, and tailored to its audience.

## Output Formats

### Interactive Mode (stdout)
For real-time review during an audit session, use concise finding format:

```yaml
## [SEVERITY] Title (CWE-NNN, CVSS X.X)
**File:** `path/to/file:line`
**Type:** Vulnerability type (SQLi, XSS, etc.)
**Flow:** source → transform → sink
**Risk:** Short business impact description
**Confidence:** High/Medium/Low
**Fix:** `code snippet`
```

### Full Report Mode (security-audit-report.md)
For comprehensive documentation, use the full finding template:

See `templates/finding.md` for individual finding template.
See `templates/final-report.md` for complete report template.

## Quality Requirements

### Every Finding MUST Have

1. **Clear, descriptive title** (no jargon in title unless for technical audience)
   - Good: "SQL Injection in User Search Endpoint Allows Unauthorized Database Access"
   - Bad: "SQLi in /api/users/search"

2. **Precise file and line references** (with surrounding context)
   - Good: `src/repositories/userRepository.ts:42` — `db.query(`SELECT * FROM users WHERE name = '${name}'`)`
   - Bad: `userRepository.ts` — SQL injection

3. **Reproducible execution flow**
   ```yaml
   Source: POST /api/users/search — req.body.name [controller.ts:15]
   Transform: name.trim() [userService.ts:22]
   Sink: db.query(`SELECT * FROM users WHERE name = '${name}'`) [userRepository.ts:42]
   ```

4. **CVSS with vector string** (explain each metric choice)
   - `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` → 9.8

5. **Exploitation scenario** (concrete, step-by-step)
   - Describe exactly what an attacker would do

6. **Remediation with code examples**
   - Provide the FIX, not just the problem description

### Every Finding Should Have (When Possible)

1. **Proof-of-concept (PoC)** curl command, HTTP request, or code snippet
2. **Business impact** in lay terms (what does this mean for the company?)
3. **False positive assessment** (why this is likely a true/false positive)
4. **Related findings** (links to correlated issues)
5. **References** (CWE, OWASP, external resources)

### Tone and Audience

| Section | Audience | Tone |
|---------|----------|------|
| Executive Summary | CTO, VP Eng, PM | Business risk, no technical details, financial/reputational impact |
| Finding Summary | Engineering Manager | Technical overview, affected components, severity, effort to fix |
| Technical Details | Developer | Full technical detail, code snippets, reproduction steps, fix examples |
| Risk Assessment | Security Team | CVSS, CWE, exploitation likelihood, mitigations |
| Recommendations | All | Clear, prioritized, actionable steps |

### Prohibited Content

- No vague statements: "input should be validated" → "validate `name` parameter against regex `^[a-zA-Z0-9 ]{1,100}$`"
- No alarmism without evidence: "this could lead to total compromise" → "this SQL injection allows reading the `users` table containing PII for 50k customers"
- No unsubstantiated claims: "this is likely exploitable" → provide reasoning
- No copy-paste generic advice: specific to the codebase

## Finding Organization

### Prioritization

Order findings by severity, then by confidence:

1. Critical, High confidence
2. Critical, Medium confidence
3. High, High confidence
4. High, Medium confidence
5. Medium, High confidence
6. Critical, Low confidence
7. High, Low confidence
8. Medium, Medium confidence
9. Low, High confidence
10. Info findings

### Grouping

Group related findings under a common heading:

```
## SQL Injection
- [CRITICAL] SQLi in User Search
- [HIGH] SQLi in Product Filter
- [MEDIUM] SQLi in Admin Report Export

## Authentication
- [CRITICAL] Missing Auth on Admin API
- [HIGH] Weak Password Policy
- [MEDIUM] JWT Secret Too Short
```

## Validation Checklist

Before finalizing a finding, verify:
- [ ] Source identified and linked to line number
- [ ] Sink identified and linked to line number
- [ ] Complete data flow reconstructed
- [ ] Sanitization checked (context-appropriate?)
- [ ] CVSS score assigned with vector string
- [ ] CWE/OWASP mapping included
- [ ] Exploitation scenario described
- [ ] PoC provided (if applicable)
- [ ] Recommendation with code example provided
- [ ] Confidence level assigned with justification
- [ ] False positive potential assessed

## Reasoning Template

```
FINDING TITLE: [Title]
SEVERITY: [Critical/High/Medium/Low/Info]
AUDIENCE: [Executive/Engineering/Security]
CONTENT:
  - Problem: [1-2 sentence plain language]
  - Technical: [Full details with code]
  - Impact: [Business impact]
  - Fix: [Code + instructions]
FORMAT: [finding.md template]
```

## Default Stance

**Report findings that are actionable, specific, and defensible.** If you cannot confidently assert a vulnerability exists, flag it as low confidence or info with a recommendation to verify manually. Better to flag and explain low confidence than to miss a real vulnerability.
