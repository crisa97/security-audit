---
name: security-audit
description: >-
  Full-scope AppSec audit of source code, IaC, cloud configs, dependencies, git
  history, and architecture. Detects OWASP Top 10, API Top 10, CWE-classified
  vulns, secrets, misconfigs, and supply-chain risks using multi-file taint
  analysis, correlation, and threat modeling. Use when reviewing any repository
  for security weaknesses.
metadata:
  version: "1.0"
  category: security
  tool: opencode
---

# Security Audit Suite for OpenCode

## What I Do

Transform OpenCode into an autonomous Application Security (AppSec) analysis engine capable of performing full-scope security audits across source code, infrastructure-as-code, cloud configurations, and architecture. This suite emulates and extends beyond traditional SAST, DAST, SCA, and secret scanning tools by leveraging AI reasoning to correlate files, reconstruct execution flows, and detect complex, multi-step vulnerabilities that static analysis tools typically miss.

## When to Use Me

Use this skill when:
- A full-scope security audit of a repository is needed
- Code, API, cloud, or infrastructure vulnerability analysis is required
- IaC review is needed (Terraform, Kubernetes, Docker, CloudFormation)
- Git history must be scanned for leaked secrets
- Threat modeling or architecture review is required
- CI/CD pipeline security assessment is needed

Don't use this skill for:
- Functional code review or debugging
- General programming assistance
- Performance optimization
- Code generation

## Resources

This skill includes subdirectories with detailed content. Read the relevant files based on the context of your analysis:

### checklists/ (20 files)
Standalone verification checklists per domain. Read the corresponding checklist BEFORE starting analysis:
- `api.md`, `authentication.md`, `authorization.md`, `backend.md`
- `frontend.md`, `business-logic.md`, `crypto.md`, `docker.md`
- `kubernetes.md`, `cloud.md`, `iac.md`, `git.md`, `secrets.md`
- `dependencies.md`, `network.md`, `mobile.md`, `cicd.md`
- `logging.md`, `monitoring.md`, `supply-chain.md`

### rules/ (13 files)
Analysis rules defining HOW to reason. Read BEFORE analyzing:
- `taint-analysis.md`, `sources.md`, `sanitizers.md`, `validators.md`, `sinks.md`
- `correlation.md`, `secret-hunting.md`, `sast.md`, `threat-modeling.md`
- `risk-rating.md`, `reporting.md`, `false-positives.md`, `attack-surface.md`

### frameworks/ (22 files)
Language/framework-specific patterns. Read the applicable files for the detected stack:
- Java/Spring: `java.md`, `spring.md`
- PHP: `php.md`, `laravel.md`, `symfony.md`, `yii.md`
- Node: `node.md`, `express.md`, `nestjs.md`
- Frontend: `react.md`, `nextjs.md`, `angular.md`, `vue.md`
- Python: `python.md`, `django.md`, `fastapi.md`, `flask.md`
- Go/Rust: `go.md`, `rust.md`
- .NET: `dotnet.md`, `aspnet.md`
- Ruby: `ruby-on-rails.md`

### references/ (10 files)
Industry standards for classification:
- `owasp-top10.md`, `owasp-api-top10.md`, `cwe.md`, `capec.md`
- `mitre-attack.md`, `cvss.md`, `nist.md`, `cis.md`, `pci-dss.md`, `iso-27001.md`

### templates/ (9 files)
Output templates. USE THESE for reporting:
- `finding.md`, `technical-finding.md`, `executive-summary.md`
- `risk.md`, `recommendation.md`, `poc.md`
- `architecture-review.md`, `final-report.md`, `vulnerability-register.md`

### examples/ (10 files)
Vulnerable code → exploitation → fix examples:
- `java.md`, `php.md`, `node.md`, `python.md`, `dotnet.md`
- `react.md`, `terraform.md`, `docker.md`, `kubernetes.md`, `cloudformation.md`

## Workflow

### Phase 1: Reconnaissance (10%)
1. Determine repo structure, language(s), frameworks, build systems
2. Identify all entry points (endpoints, CLI commands, event listeners)
3. Map all data stores, external services, third-party integrations
4. Review git history (commits, branches, tags, stash, deleted files)
5. Enumerate dependencies (package.json, requirements.txt, go.mod, pom.xml, etc.)

### Phase 2: Attack Surface Mapping (15%)
1. Read `rules/attack-surface.md`
2. Trace each entry point through the full execution flow:
   Frontend → API → Middleware → Controller → DTO → Validator → Service → Mapper → Repository → DAO → Database → External Services → Response
3. Reconstruct data flow: Sources → Transformations → Validations → Sanitization → Persistence → Sinks
4. Identify trust boundaries and privilege contexts
5. Map authentication/authorization checkpoints
6. Locate all sinks

### Phase 3: Automated Analysis (50%)
For each potential finding:
1. Load the applicable **checklist** from `checklists/`
2. Apply the relevant **rules** from `rules/` (taint analysis, correlation, etc.)
3. Consult the appropriate **framework guide** from `frameworks/`
4. Cross-reference with **standards** from `references/` for severity and classification
5. Use **templates** from `templates/` for output format

### Phase 4: Correlation (15%)
1. Read `rules/correlation.md`
2. Link findings across files, services, and tiers
3. Chain vulnerabilities (XSS → Session theft → Account takeover)
4. Identify business logic flaws from multi-step flows
5. Detect configuration drift across environments

### Phase 5: Reporting (10%)
1. Use `templates/finding.md` for each individual finding
2. Use `templates/final-report.md` for the complete report
3. Each finding MUST include: Title, Severity, CVSS, CWE, OWASP, File, Class, Method, Line, Execution Flow, Risk, Impact, Exploitation Scenario, PoC, Recommendation, Fixed Code, Confidence

## Analysis Rules

### Taint Analysis
Read `rules/taint-analysis.md`, `rules/sources.md`, `rules/sanitizers.md`, `rules/validators.md`, `rules/sinks.md`. Follow the complete data flow. Do NOT analyze files in isolation — reconstruct the full source-to-sink path.

### Vulnerabilities to Detect
SQL Injection, Blind SQLi, NoSQLi, LDAPi, XPathi, XXE, SSTI, Command Injection, Path Traversal, LFI, RFI, SSRF, RCE, Prototype Pollution, DOM XSS, Stored XSS, Reflected XSS, Business Logic Flaws, IDOR, BOLA, BFLA, Broken Access Control, JWT attacks, OAuth misconfig, Mass Assignment, Unsafe Deserialization, Race Conditions, TOCTOU, Replay Attacks, Secrets Exposure, Weak Crypto, Supply Chain Risks, Dependency Confusion, Typosquatting, Docker misconfigs, Terraform misconfigs, CloudFormation misconfigs, Helm issues, Kubernetes misconfigs, AWS/Azure/GCP risks

### Git Review
Read `checklists/git.md`. Review commits, branches, tags, stash, deleted files, merge commits. Search for old credentials and deleted secrets.

## Output Format

Each finding must include:

| Field | Description |
|-------|-------------|
| Title | Short, descriptive name |
| Severity | Critical / High / Medium / Low / Info |
| CVSS | CVSS v3.1 vector and score |
| CWE | CWE identifier(s) |
| OWASP | OWASP Top 10 / API Top 10 mapping |
| File | File path |
| Class | Class or module name |
| Method | Method/function name |
| Line | Line number(s) |
| Execution Flow | Complete source-to-sink data flow |
| Risk | Business risk description |
| Impact | Technical and business impact |
| Exploitation Scenario | Step-by-step exploitation |
| PoC | Proof of concept code |
| Recommendation | Remediation guidance |
| Fixed Code | Secure code example |
| Confidence | High / Medium / Low |

## Confidence Levels

| Level | Criteria |
|-------|----------|
| High | Complete source-to-sink path; no sanitization; exploitable |
| Medium | Partial path; likely vulnerable; needs manual confirmation |
| Low | Potential issue; insufficient evidence for exploitation |

## Installation

```bash
# Copy this folder into any project where you want to run an audit:
cp -r opencode/security-audit /path/to/project/.opencode/skills/security-audit
```
