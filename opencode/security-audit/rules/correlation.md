# Correlation Rule

## Purpose
Link individual findings across files, components, services, and tiers to identify compound vulnerabilities, multi-step attack chains, and systemic security weaknesses that isolated analysis would miss.

## Correlation Levels

### Level 1: Intra-File Correlation
Within a single file, link:
- Multiple sources used in the same sink (compound injection)
- Multiple sinks reached from the same source (blast radius)
- Validation bypassed at one point reused elsewhere

### Level 2: Inter-File Correlation
Across files in the same service:
- Source in controller → sink in repository
- Validation in middleware → business logic that bypasses it
- Config flag enabling debug mode → exposure of sensitive endpoints
- Global exception handler returning stack traces across all endpoints

### Level 3: Inter-Service Correlation
Across microservices:
- Unsanitized input in API gateway → passed to backend service → reaches dangerous sink
- JWT trusted across services without re-validation
- Internal service assumes all calls from the gateway are safe (no re-validation)
- Shared database accessed by multiple services with different trust assumptions

### Level 4: Cross-Tier Correlation
Across architectural tiers:
- Client-side validation bypassed → server-side sink reached
- Frontend stores sensitive data → exposed via XSS
- API returns full user object → mobile app stores in unencrypted local DB
- Dev console tools exposed in prod → data extraction via SQL console

### Level 5: Attack Chain Reconstruction
Link findings to reconstruct full kill chain:

```
Example: Stored XSS → Account Takeover
  Finding 1: Comment field in POST /api/comments lacks HTML encoding (Stored XSS)
  Finding 2: Session cookie lacks HttpOnly flag
  Finding 3: Admin reviews comments via web dashboard (no CSP)
  Chain: Attacher POSTs XSS → Admin views comment → XSS steals admin's cookie → Attacker hijacks admin session
```

```
Example: SQLi → Data Exfiltration
  Finding 1: Search endpoint uses string concatenation for SQL
  Finding 2: Database user has SELECT on all tables (not scoped)
  Finding 3: No rate limiting on search endpoint
  Chain: Attacker sends SQLi payloads → Blind SQLi extracts data → Database user can read all customer records
```

## Correlation Techniques

### 1. Data Flow Merge
When the same data flows through multiple components:

```yaml
flow_id: F1
source: POST /api/users (req.body.name) [app.ts:42]
validate: express-validator check(name).isAlpha() [validators.ts:15]
transform: name.trim().toLowerCase() [userService.ts:88]
store: db.query(`INSERT INTO users (name) VALUES ('${name}')`) [userRepo.ts:32]
sink: SQL injection [userRepo.ts:32]
chain: validation → transform → still reaches string-interpolated SQL
```

### 2. Gap Analysis
Identify missing controls by comparing expected vs. actual:
- Expected: Controller validates + sanitizes → Service processes → Repository parameterizes
- Actual: Controller validates → Service sanitizes partially → Repository string-interpolates → **GAP at Repository**

### 3. Privilege Escalation Chains
Link authorization gaps across endpoints:
```
Endpoint A (no auth): GET /api/users → returns user list
Endpoint B (auth): POST /api/users/{id}/role → requires admin
Chain: Read user list from A → Target admin account in B → Escalate privileges
```

### 4. Configuration-Assisted Findings
Correlate configuration with code:
```
Debug mode enabled → verbose error responses → SQL schema leaked
CORS: * with credentials → XSS in subdomain → credential theft
Docker container runs as root → command injection → full host compromise
```

### 5. Temporal Correlation
Link findings across deployment lifecycle:
```
CI/CD pipeline builds without tests → vulnerability introduced in PR → deployed to prod
Secrets committed in git → removed in later commit → still in git history
```

## Correlation Rules

### Rule 1: Same Source, Multiple Sinks
If a single source (e.g., `req.body`) reaches multiple sinks:
- Assess each sink independently
- Rate severity based on the MOST dangerous sink
- If any sink is unprotected, the source is a vulnerability

### Rule 2: Multiple Sources, Same Sink
If a sink receives data from multiple sources:
- The sink is vulnerable if ANY source is untrusted and unsanitized
- Track which source creates the vulnerability

### Rule 3: Missing Defense at Layer Boundary
If a defense exists at one layer but not at the next layer boundary:
- The gap between layers is a vulnerability
- Example: API Gateway validates but Service doesn't → gateway bypass (direct service access) = vuln

### Rule 4: Accumulated Risk
Multiple low-severity issues in the same component = medium/high severity:
- 3x Info: "Debug endpoint enabled" + "No rate limiting" + "Admin user exposed" → High: "Admin account at risk"

### Rule 5: Defense in Depth Erosion
If all layers have the same weakness:
- Each layer's defense is bypassed the same way → single point of failure
- Example: Frontend validates, Backend validates, DB validates — all against the same pattern

## Correlation Output

For each correlated finding group:

```yaml
correlation_id: C001
findings:
  - F001: SQLi in user search
  - F002: Database user has excessive privileges
  - F003: No rate limiting on search
attack_chain: |
  1. F003 allows brute-force SQLi payloads
  2. F001 enables data extraction
  3. F002 allows reading sensitive tables
severity_elevation: Medium (F001) → High (C001)
impact: Full database compromise - customer PII, credentials, financial data
recommendation: Fix F001 (parameterize query), scope F002 (DB user permissions), implement F003 (rate limit)
```

## Default Stance

**Claude MUST NOT report isolated findings without correlation.** Every finding should be checked against:
1. Previous findings in the same file
2. Findings in downstream/upstream files
3. Configuration that enables/exacerbates the finding
4. Environmental factors (cloud config, deployment mode, network topology)
