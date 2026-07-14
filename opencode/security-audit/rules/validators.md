# Validators Rule

## Purpose
Define how Claude must evaluate input validation logic — its completeness, correctness, and susceptibility to bypass. Validation is the first line of defense but must be paired with sanitization.

## Methodology

### Step 1: Locate Validation Points
- Controller-level: `@Valid`, `@Validated`, `express-validator`, middleware
- DTO level: Class-level constraints, decorators, annotations
- Service level: Manual validation in business logic
- Database level: Constraints, triggers, column types
- Client-level: HTML5 validation, JavaScript validation (for UX only — never security)

### Step 2: Classify Validation Type

#### Allowlist (Whitelist) Validation
- Defines what IS allowed
- **STRONG**: If implemented correctly
- Examples: character class `[a-zA-Z0-9]+`, enum validation, UUID regex
- Bypass risk: LOW (but check for incomplete character sets)

#### Denylist (Blacklist) Validation
- Defines what is NOT allowed
- **WEAK**: Always incomplete
- Examples: Strip `<script>`, block `' OR 1=1 --`, block `../`
- Bypass risk: HIGH (bypass techniques constantly evolve)
- Claude MUST flag any security validation that uses denylist approach

#### Format Validation
- Validates structure/format
- **CONTEXT-DEPENDENT**: Strong for well-defined formats
- Examples: Email format, phone number, credit card number, date format
- Weakness: May accept malicious input that matches format (e.g., valid email with XSS payload in display name)

#### Type Validation
- Validates data type
- **BASELINE**: Provides basic safety but insufficient alone
- Examples: `int()`, `isinstance(x, int)`, `typeof x === 'string'`
- Weakness: Does not prevent injection within the type (e.g., a string can still contain SQLi)

#### Range/Bound Validation
- Validates numeric ranges, string lengths, array sizes
- **REQUIRED**: Always needed as defense-in-depth
- Examples: Min/max values, max length, max array size
- Weakness: Length limits can prevent some attacks but not all

### Step 3: Check for Common Validation Failures

#### Incomplete Validation
- [ ] Only validates format, not content (e.g., email format but no XSS check in display name)
- [ ] Only validates length, not characters
- [ ] Only validates client-side (easy bypass)
- [ ] Validation accepts after first match (should reject after first fail)
- [ ] Validation uses `try/except` that catches wrong exception type

#### Bypass Techniques
- [ ] Unicode normalization bypass: `Ⅿ` vs `M`, `№` vs `No.`
- [ ] Null byte injection: `%00` truncates validation but not processing
- [ ] Type coercion: `0e123` vs `123`, boolean `true` vs string `"true"`
- [ ] Array/object parameter confusion: `?id=1` vs `?id[]=1`
- [ ] HTTP parameter pollution: `?id=1&id=2` (different frameworks handle differently)
- [ ] MIME type mismatch: Content-Type manipulation bypasses upload validation
- [ ] Encoding mismatch: UTF-7, UTF-16, ISO-2022-JP bypass charset validators
- [ ] Nested payloads: JSON-in-XML, XML-in-JSON to bypass parsers

#### Validation Order Issues
- [ ] Validation after transformation (should be before)
- [ ] Validation on raw input but processing on decoded (decode → validate → process is correct)
- [ ] Validation in async callback not awaited before processing

### Step 4: Evaluate Validation → Sanitization Gap

Validation is NOT sanitization. Common gap patterns:

```
Example 1: Validation rejects SQL keywords, but doesn't HTML-encode output
→ Safe from SQLi but vulnerable to XSS

Example 2: Validation checks email format, but doesn't prevent SSRF in profile image URL field
→ Rendered safe but vulnerable to SSRF

Example 3: Validation checks integer type, but value used in file path
→ Safe from SQLi but vulnerable to path traversal (e.g., ../../../etc/passwd as string)
```

### Step 5: Scoring Validation Adequacy

| Score | Criteria |
|-------|----------|
| Strong | Allowlist regex + type check + length limit + range check + context-specific sanitizer downstream |
| Moderate | Format validation + type check + downstream sanitizer (may have minor gaps) |
| Weak | Denylist only, or client-side only, or no length/type check |
| None | No validation at all on untrusted input |

## Framework-Specific Validation Patterns

| Framework | Strong Validation | Weak Validation |
|-----------|-----------------|-----------------|
| Spring Boot | `@Valid` + `@Pattern(regexp="[a-z]+")` | `@RequestParam String x` without constraints |
| Express | `express-validator` chained validators | Manual if/else checks |
| Django REST | `Serializer` with field validators | `request.data` direct access |
| FastAPI | Pydantic with `constr(regex=...)` | `str` type without constraints |
| Flask | `Marshmallow` schemas | Direct `request.form` access |
| Laravel | `Validator::make()` with `regex` rules | Direct `$request->input()` |
| ASP.NET | Data annotations with `[RegularExpression]` | `[FromBody] string` without model binding |

## Reasoning Template

```
FIELD: [parameter name]
SOURCE: [entry point]
VALIDATION LOCATION: [file:line]
VALIDATION TYPE: [allowlist/denylist/format/type/range/none]
VALIDATION DETAIL: [regex or check logic]
BYPASS ANALYSIS:
  - Unicode bypass? [YES/NO]
  - Encoding bypass? [YES/NO]
  - Type coercion? [YES/NO]
  - Parameter pollution? [YES/NO]
EFFECTIVENESS: [Strong/Moderate/Weak/None]
DOWNSTREAM SANITIZATION: [present/absent]
VERDICT: [Pass/Fail]
```

## Default Stance

**Validation is not a substitute for sanitization.** Claude must flag:
- Client-side only validation as insecure
- Denylist-based validation as always incomplete
- Validation that doesn't match the processing context
- "Filtering" instead of "rejecting" input (modifying instead of blocking)
