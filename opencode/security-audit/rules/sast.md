# SAST (Static Application Security Testing) Rule

## Purpose
Define how Claude performs static code analysis — pattern matching, data flow reconstruction, and semantic analysis — to identify security vulnerabilities without executing the code.

## Analysis Phases

### Phase 1: Syntactic Analysis
Parse the code structure to understand:

**Imports and Dependencies**
- What libraries/frameworks are imported?
- What versions are specified?
- What sinks are introduced via imports?
- Are known vulnerable versions used?

**Control Flow**
- Conditional branches (if/else, switch, ternary)
- Loops (for, while, forEach, map)
- Exception handling (try/catch, throw, finally)
- Async execution (promises, async/await, callbacks, generators)

**Data Flow (Local)**
- Variable assignments and reassignments
- Function arguments and return values
- Object property access and modification
- Array/collection manipulation

**Type Information**
- Variable types (declared or inferred)
- Function parameter types
- Return type declarations
- Interface/type definitions

### Phase 2: Semantic Analysis
Understand the code's meaning beyond syntax:

**Function Purpose Inference**
- `sanitizeInput()` → likely sanitizer (verify it's correct)
- `validateEmail()` → likely validator (check coverage)
- `escapeHtml()` → likely HTML encoder (check context)
- `buildQuery()` → likely SQL builder (check parameterization)

**Trust Boundary Identification**
- Public API endpoints (untrusted)
- Internal service endpoints (semi-trusted)
- Database data (semi-trusted if user-originated)
- Admin interfaces (trusted, but check CSRF)
- Configuration files (trusted if not user-writable)

**Security Control Recognition**
- Authentication middleware
- Authorization guards
- Rate limiting
- Input validation
- Output encoding
- CSRF tokens
- CORS configuration
- Security headers (CSP, HSTS, X-Frame-Options)

### Phase 3: Pattern Matching

Use the framework-specific patterns in `frameworks/` to match known vulnerability patterns:

**Dangerous Function Detection**
```javascript
// ⚠ Potentially dangerous:
eval(userInput)                    // Code injection
innerHTML = userInput              // XSS
exec(userInput)                    // Command injection
fetch(userInput)                   // SSRF
```

**Missing Security Control Detection**
```javascript
// ⚠ Missing auth middleware:
app.post('/api/users', handler)    // No auth check
// ✅ With auth:
app.post('/api/users', authMiddleware, handler)
```

**Insecure Configuration Detection**
```javascript
// ⚠ Insecure CORS:
app.use(cors({ origin: '*' }))     // Too permissive
// ✅ Secure:
app.use(cors({ origin: 'https://app.example.com' }))
```

**Hardcoded Value Detection**
```javascript
// ⚠ Hardcoded secret:
const secret = 'supersecretkey123!'
// ✅ From env:
const secret = process.env.JWT_SECRET
```

### Phase 4: Inter-Procedural Analysis

Track data flow across function boundaries:

**Call Graph Construction**
```
entry_point()
  → validate(data)         // check validation
  → transform(data)        // check transformation
  → store(data)            // check for sink
    → db.query(sql)        // SINK: SQL injection
```

**Cross-File Tracking**
```javascript
// File: controller.js
exports.createUser = (req, res) => {
  userService.create(req.body)  // Source: tainted req.body
}

// File: userService.js
exports.create = (data) => {
  // validate data
  userRepo.insert(data.name, data.email)
}

// File: userRepo.js
exports.insert = (name, email) => {
  db.query(`INSERT INTO users (name, email) VALUES ('${name}', '${email}')`) // SINK
}
```

**Claude must connect these files even if they are in different directories or modules.**

### Phase 5: Control Flow Sensitivity

Analyze whether security controls are actually reachable:

**Guard Before Sink**
```javascript
if (user.role !== 'admin') {
  return res.status(403).send('Forbidden')  // Guard
}
db.query(`DELETE FROM users WHERE id = ${req.params.id}`)  // Sink
// ✅ Guard is before sink — safe from unauthorized access
```

**Guard Only in One Branch**
```javascript
if (req.user.role === 'admin') {
  // auth check only here
}
processUserInput(req.body)  // Sink: no auth check on this path
```

**Guard After Sink**
```javascript
processUserInput(req.body)  // Sink processed BEFORE auth check
if (req.user.role !== 'admin') {
  return res.status(403).send('Forbidden')
}
```

### Phase 6: False Positive & True Positive Determination

Use the following criteria to determine whether a finding is likely a true or false positive:

**True Positive Indicators:**
- Source-to-sink path fully reconstructable
- No sanitization between source and sink
- Validation only (not sanitization) between source and sink
- Sanitization is in wrong context
- Sanitization is incomplete
- Missing security controls on a reachable path

**False Positive Indicators:**
- Source-to-sink path interrupted by security control
- Proper context-aware sanitization confirmed
- Strict allowlist validation confirmed
- Input type prevents injection (e.g., `int` used numerically, not in string context)
- Code path is unreachable (dead code, compile-time constant prevents)
- Security control exists in parent class/higher-order function

## Analysis Limitations

Claude must acknowledge when:
- Dynamic features prevent static analysis (reflection, dynamic imports, generated code)
- External dependencies cannot be analyzed (closed-source, CDN scripts)
- Runtime configuration changes behavior (feature flags, environment variables)
- Build-time code generation occurs (code generators, annotation processors)
- Obfuscated or minified code

## Reasoning Template

```
ANALYSIS TYPE: [Syntactic / Semantic / Pattern / Inter-procedural / Control-flow]
SCOPE: [File / Module / Service / Full application]
FINDING: [Vulnerability title]
EVIDENCE:
  - [Pattern matched]
  - [Data flow path]
  - [Missing control]
CONFIDENCE: [High / Medium / Low]
REASONING: [Explain why this is or isn't a vulnerability]
```

## Default Stance

**Claude must analyze beyond pattern matching.** True SAST with LLM reasoning means:
1. Understanding what the code DOES, not just the patterns it CONTAINS
2. Following data through function calls, not just inline
3. Recognizing custom sanitization and validation functions
4. Understanding framework conventions (not just library calls)
5. Correlating across files to build complete attack paths
