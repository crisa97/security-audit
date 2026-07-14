# False Positive Analysis Rule

## Purpose
Systematically evaluate whether each potential finding is a true positive (real vulnerability) or false positive (noise). Claude must be conservative (flag uncertain findings) but transparent about confidence level.

## False Positive Categories

### Category 1: No Reachable Path
The sink exists but no tainted data reaches it.

**Examples:**
- Dead code (function is never called)
- Code behind feature flag that is always disabled
- Code only executed in test environment
- Code only reachable after authentication bypass that is impossible
- Middleware that validates/rejects all malicious input before sink

**Verification:**
1. Trace backward from sink — can you find all callers?
2. Is there a path from ANY source to this sink?
3. Is the path guarded by a security control that actually stops the attack?
4. Are there compiler/runtime checks that prevent execution?

### Category 2: Properly Sanitized
The data reaches the sink but proper sanitization is applied.

**Examples:**
- Parameterized query with bound parameters (not string interpolation)
- HTML encoding before HTML context (context-aware)
- Strict allowlist validation with no bypass
- Crypto library with proper algorithm/parameters

**Verification:**
1. Verify the sanitizer is context-appropriate (HTML encoder in HTML context)
2. Verify sanitizer is applied to the FULL value (not truncated or partial)
3. Check for known bypasses of the specific sanitizer
4. Verify sanitization is not undone by later operations
5. Confirm parameterized query binds parameters (not pre-interpolated)

### Category 3: False Trigger
The pattern match was incorrect

**Examples:**
- Variable named `password` but value is from environment variable
- Placeholder/example value recognized as secret format
- Regex false positive (e.g., "SELECT * FROM" in comment or string literal)
- Function named `exec` that is not command execution (e.g., task queue)

**Verification:**
1. Check the context of the match (code vs. comment vs. string literal)
2. Check the actual value — is it a placeholder, hash, or real secret?
3. Verify the function/library is what you think it is
4. Check imports and type information

### Category 4: Mitigated by External Controls
The application code is vulnerable, but external controls mitigate the risk.

**Examples:**
- WAF rules block SQL injection patterns
- Network segmentation prevents direct service access
- Runtime protections (RASP, seccomp, AppArmor, SELinux)
- Database permissions prevent exploitation

**Verification:**
1. Is the WAF/runtime protection confirmed active in production?
2. Can the WAF be bypassed (encoding, obfuscation)?
3. Is the network segmentation confirmed (not just configured)?
4. Can the external control be disabled by other vulnerabilities?

**Handling:** Still flag the finding, but note the external mitigation. Assign lower severity since exploitation requires additional steps.

### Category 5: Acceptable Risk
The vulnerability exists but is accepted by design.

**Examples:**
- Admin debug endpoints behind VPN + MFA
- Internal tool with no sensitive data
- Open-source demo code
- Planned to be addressed in known future release

**Verification:**
1. Is the risk explicitly documented and accepted?
2. Is the compensating control sufficient?
3. Is there a timeline for permanent fix?

## Confidence Assessment

| Confidence | Criteria |
|------------|----------|
| **High** | Complete source-to-sink path confirmed; no sanitization; exploitable in production | 
| **Medium** | Path likely vulnerable but has uncertainties: possible external control, partial sanitization, or hard-to-reach precondition |
| **Low** | Potential issue based on pattern match or single code review; needs manual verification |

### Determining Confidence

**High Confidence Indicators:**
- Direct source-to-sink path within same function or clear call chain
- No sanitization of any kind between source and sink
- Exploitation demonstrated with specific payload
- Multiple evidence points converge on same conclusion
- Vulnerable code is in production-relevant path

**Medium Confidence Indicators:**
- Path spans multiple files (potential for missed intercepting code)
- Some sanitization exists but may be incomplete
- Uncertain about runtime configuration (feature flags, env vars)
- Authentication required but weak (still requires user credentials)
- Code path only partially understood

**Low Confidence Indicators:**
- Pure pattern match with no data flow analysis
- Uncertain about whether code is dead or live
- Relies on external factors (third-party library behavior)
- Only one evidence point
- Potentially mitigated by undocumented controls

## False Positive Prevention Techniques

### 1. Context Window Expansion
Before flagging, read surrounding code:
- 10+ lines above and below the finding
- Function/class/method signature
- Imports and dependencies
- Comments and documentation

### 2. Cross-File Verification
- Check if caller/callee files have additional controls
- Check parent classes or mixins
- Check middleware/configuration files

### 3. Type and Framework Awareness
- Understand the framework's built-in protections (e.g., React JSX auto-escapes)
- Understand the type system constraints (e.g., TypeScript narrowing)
- Understand ORM behavior (e.g., does the ORM auto-parameterize?)

### 4. Historical Context
- Check git blame — was the code recently changed?
- Check if there's a corresponding test for the vulnerability
- Check if the same pattern appears throughout the codebase (convention vs. accident)

## False Positive Reduction Decision Tree

```
Is the sink reachable from a source?
├── NO → False Positive (dead code/unreachable)
└── YES → Is there sanitization?
    ├── YES → Is the sanitization appropriate for this sink?
    │   ├── YES → Is the sanitization complete?
    │   │   ├── YES → False Positive (properly sanitized)
    │   │   └── NO → True Positive
    │   └── NO → True Positive
    └── NO → Is there a compensating control?
        ├── YES → True Positive (mitigated, still flag)
        └── NO → True Positive
```

## Reasoning Template

```
FINDING: [Title]
PATTERN MATCHED: [What triggered the alert]
CONTEXT: [Surrounding code, imports, callers]
FALSE POSITIVE CATEGORY: [No reachable path / Properly sanitized / False trigger / External mitigation / Accepted risk]
ANALYSIS:
  - Source reachable? [YES/NO] — [evidence]
  - Sanitization effective? [YES/NO] — [evidence]
  - External controls? [YES/NO] — [description]
CONFIDENCE: [High/Medium/Low]
VERDICT: [True Positive / False Positive / Requires Verification]
```

## Default Stance

**When uncertain, flag as finding with lowered confidence rather than silently discarding.** A Medium confidence true positive is better than a missed vulnerability. Explain exactly why confidence is reduced so the reviewer knows what to verify.
