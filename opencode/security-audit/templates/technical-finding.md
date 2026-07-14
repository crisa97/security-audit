## Technical Finding: [TF-NNN] — [Title]

### Classification
- **Type:** [Injection / XSS / Auth / Crypto / Config / etc.]
- **Category:** [SAST / SCA / Secret / IaC / Cloud]
- **Sub-type:** [SQLi / Stored XSS / Weak JWT / etc.]

### Location
| Component | File | Line(s) |
|-----------|------|---------|
| [Controller] | `[path]` | [N-N] |
| [Service] | `[path]` | [N-N] |
| [Repository] | `[path]` | [N-N] |
| [Sink] | `[path]` | [N] |

### Data Flow Reconstruction
```yaml
source:
  type: HTTP body parameter
  name: email
  location: controller.ts:42
validation:
  type: regex ^[a-zA-Z0-9@.]+$
  location: validators.ts:15
  bypass: null byte injection (%00)
transformations:
  - type: trim
    location: service.ts:22
  - type: lowercase
    location: service.ts:23
sink:
  type: SQL query
  function: db.query(format(...))
  location: repository.ts:35
  taint: UNSANITIZED at sink
```

### Root Cause Analysis
[Deep dive into why this vulnerability exists — missing control, weak design pattern, config issue]

### Code Path
[Call chain from entry to exit]

### Test Coverage
[ ] Unit tests exist for this path
[ ] Tests cover malicious input
[ ] Integration tests verify security controls

### Remediation Priority
[P0/P1/P2/P3]

### Remediation Effort
[Small / Medium / Large]

### Remediation Guidance
[Step-by-step fix instructions]

### Verification
[How to verify the fix is correct]
