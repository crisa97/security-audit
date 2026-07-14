# Threat Modeling Rule

## Purpose
Systematically identify threats to the application using STRIDE and attack tree methodologies. Claude must reconstruct the architecture from code and configuration, then identify threats at each component and trust boundary.

## Methodology

### Step 1: Architecture Reconstruction

From the codebase, reconstruct:

**Component Diagram**
```
[Client] ←→ [CDN/WAF] ←→ [Load Balancer] ←→ [API Gateway] ←→ [Auth Service]
                                                              ↓
                                                        [Application Service]
                                                         ↙    ↓    ↘
                                                  [Cache] [DB] [Message Queue]
                                                                     ↓
                                                              [Worker Service]
                                                                     ↓
                                                              [External API]
```

For each component, document:
- Technology (Node.js, Python, Go, etc.)
- Framework (Express, Django, Spring, etc.)
- Version (for known vulnerabilities)
- Purpose (routing, business logic, data access)
- Dependencies (libraries, services, platforms)

**Data Flow Diagram**
```
Flow: User Registration
Fields: name, email, password, phone
Path: Browser → POST /api/register → Validator → Service → DB
Sensitive data: password (should be hashed), email (PII)
```

For each flow, document:
- Data elements (what data flows through)
- Sensitivity level (public, internal, confidential, restricted)
- Transformations (encoding, encryption, hashing, truncation)
- Storage (in-memory, database, cache, log, backup)
- Transmission security (TLS, mTLS, VPN, plaintext)

### Step 2: STRIDE Analysis

For each component and data flow, apply STRIDE:

| Threat | Definition | Example |
|--------|-----------|---------|
| **S**poofing | Impersonating something or someone else | Fake JWT, session hijacking, IP spoofing |
| **T**ampering | Modifying data or code | SQL injection, MITM, cache poisoning |
| **R**epudiation | Denying an action without proof | Missing audit logs, no digital signatures |
| **I**nformation Disclosure | Exposing protected data | Stack traces, data leaks, misconfigured S3 |
| **D**enial of Service | Making service unavailable | Rate limiting missing, resource exhaustion |
| **E**levation of Privilege | Gaining unauthorized access | IDOR, role escalation, missing auth |

**Application Template:**

| Component | S | T | R | I | D | E | Notes |
|-----------|---|---|---|---|---|---|---|
| API Gateway | ✓ | ✓ | | ✓ | ✓ | ✓ | Authentication bypass, injection, rate limiting |
| Auth Service | ✓ | ✓ | ✓ | ✓ | | ✓ | Token forgery, session fixation, missing audit |
| User Service | | ✓ | | ✓ | ✓ | ✓ | SQL injection, data exposure, no rate limit |
| Database | | ✓ | ✓ | ✓ | ✓ | | SQL injection, excessive privileges, encryption |
| Cache | | ✓ | | ✓ | | | Cache poisoning, sensitive data caching |
| Message Queue | | ✓ | ✓ | ✓ | | | Message tampering, unauthorized access |
| External API | ✓ | ✓ | | ✓ | ✓ | | SSRF, insecure TLS, data leakage |

### Step 3: Trust Boundary Identification

Map all trust boundaries:

```
[Internet] →→→→ [DMZ:
  Load Balancer, WAF] →→→→ [App Tier:
    API Gateway, Services] →→→→ [Data Tier:
      DB, Cache, Queue]
```

For each boundary, document:
- What crosses the boundary (requests, data, commands)
- Authentication mechanisms at the boundary
- Authorization checks at the boundary
- Encryption at the boundary (in transit)
- What happens when boundary controls fail

### Step 4: Attack Tree Construction

For each high-risk component, build an attack tree:

```
Goal: Access customer PII database
├── 1. Direct database access
│   ├── 1.1 Exploit SQL injection in search endpoint
│   │   ├── 1.1.1 Bypass WAF rules
│   │   └── 1.1.2 Extract data via blind SQLi
│   ├── 1.2 Access database directly
│   │   ├── 1.2.1 Exploit publicly exposed DB port
│   │   └── 1.2.2 Use stolen database credentials
│   └── 1.3 Access via backup files
│       ├── 1.3.1 Find DB backup on S3 bucket
│       └── 1.3.2 Access unencrypted backup file
├── 2. Access via application
│   ├── 2.1 Exploit IDOR in user profile endpoint
│   └── 2.2 Exploit broken access control in admin panel
└── 3. Access via logging
    └── 3.1 Read logs that contain full query results
```

### Step 5: Risk Prioritization

For each identified threat, assess:

**Likelihood Factors:**
- Is the attack easily automated?
- Are tools/exploits publicly available?
- Is the component internet-facing?
- Is authentication required to reach the component?
- Is the attack technically feasible given other controls?

**Impact Factors:**
- What data is compromised? (PII, financial, credentials)
- What's the blast radius? (single user, all users, all systems)
- Is the impact reversible? (data loss, financial loss, reputational)
- What compliance violations result? (GDPR, PCI DSS, HIPAA, SOX)

**Risk Matrix:**

| Likelihood \ Impact | Low | Medium | High | Critical |
|---------------------|-----|--------|------|----------|
| High | Medium | High | Critical | Critical |
| Medium | Low | Medium | High | Critical |
| Low | Low | Low | Medium | High |

### Step 6: Mitigation Strategy

For each threat rated Medium or higher, provide:

1. **Short-term mitigation** (can implement immediately):
   - WAF rule, rate limiting, input validation
   - Configuration change, header addition
   - Minimal code change

2. **Medium-term mitigation** (requires development):
   - Architectural change, new security control
   - Authentication/authorization overhaul
   - Encryption implementation

3. **Long-term mitigation** (requires significant effort):
   - Service decomposition
   - Security framework adoption
   - Zero-trust architecture

## Reasoning Template

```
COMPONENT: [Name]
TECHNOLOGY: [Stack/framework]
STRIDE THREATS: [S, T, R, I, D, E]
TOP THREAT: [Highest risk threat]
ATTACK TREE:
  [Root goal]
  ├── [Sub-goal 1]
  │   ├── [Technique 1.1]
  │   └── [Technique 1.2]
  └── [Sub-goal 2]
      └── [Technique 2.1]
TRUST BOUNDARIES: [List]
RISK: [Likelihood × Impact]
MITIGATIONS:
  - Short: [immediate action]
  - Medium: [planned action]
  - Long: [strategic action]
```

## Default Stance

**Threat model EVERY component, not just the internet-facing ones.** Internal services, databases, queues, and caches are common targets once perimeter controls are bypassed. Assume the perimeter WILL be breached and model what an attacker can do from inside.
