# Taint Analysis Rule

## Purpose
Reconstruct the complete data flow from every untrusted source to every dangerous sink. Claude must perform inter-procedural, inter-file, and inter-service taint tracking — not just checking individual lines.

## Methodology

### Step 1: Identify Sources
Every data point that originates outside the application's trust boundary. See `sources.md` for complete list. Automatically include:
- HTTP request parameters (path, query, body, headers, cookies)
- File uploads and file content reads
- Deserialized objects from untrusted origins
- Database records (if DB was written with untrusted data)
- Message queue messages
- Third-party API responses
- Environment variables (if configurable by user)
- CLI arguments (for CLI applications)

### Step 2: Track Propagations
For each source, trace every assignment, transformation, and function call that involves the tainted data:

```
tainted = source()                # Source
a = tainted                       # Direct assignment → still tainted
b = transform(a)                  # Function call → propagate taint
c = sanitize(a)                   # If sanitizer is complete → untaint
d = b + constant                  # String concat → still tainted
e = [d, constant]                 # Array/collection → tainted
f = {"key": d}                    # Object → tainted
g = db.query(f"SELECT {d}")       # Sink → vulnerability confirmed
```

**Taint propagation rules:**
- String concatenation: taint propagates if any operand is tainted
- Array/object operations: taint propagates if any element is tainted
- Template strings/f-strings: taint propagates if any embedded expression is tainted
- Function return: tainted IF any argument passed to function is tainted AND function is not a sanitizer
- Method chaining: taint propagates through chain until sanitizer or sink
- Database reads: TREAT as sources if the data was originally user-controlled (Stored XSS, Stored injection)
- Type conversions: preserve taint (string → int, int → string, JSON parse → object, etc.)

### Step 3: Identify Sanitizers
Check all transformations between source and sink against the sanitizer list (`sanitizers.md`). A sanitizer is only effective if:
1. It is appropriate for the sink (e.g., HTML encoding is not SQL injection prevention)
2. It is applied to the complete tainted value, not a subset
3. It is not bypassable (e.g., HTML encoding in attribute context must be attribute-aware)
4. It is applied BEFORE the data reaches the sink

**Incomplete sanitization patterns:**
- Applying sanitizer to partial value (after truncation, substring, or concatenation with unsanitized data)
- Using blacklist-based sanitization (always incomplete)
- Using sanitizer in wrong context (HTML encoding in JavaScript context)
- Chaining operations after sanitization that reintroduce taint

### Step 4: Identify Sinks
Map every dangerous function call that could execute the tainted data. See `sinks.md` for complete list. Categorize by:

| Sink Category | Examples |
|---------------|----------|
| SQL | query(), execute(), raw(), Statement.execute() |
| Shell | exec(), system(), shell_exec(), popen(), subprocess.call() |
| Template | render(), compile(), template(), mark_safe(), dangerouslySetInnerHTML |
| File | open(), read(), write(), file_get_contents(), File.create() |
| Network | fetch(), request(), http.get(), curl_exec(), URL.open() |
| Deserialization | pickle.loads(), yaml.load(), unserialize(), readObject() |
| Code | eval(), new Function(), setTimeout(string), eval() |
| LDAP | ldap_search(), DirectoryEntry.query() |
| XML | XML.parse(), DocumentBuilder.parse() |
| NoSQL | find($where), query($regex), collection.find() |

### Step 5: Correlate
Link multiple taint paths:
- Same source, multiple sinks (cross-component impact)
- Multiple sources, same sink (compound injection)
- Chained sinks (XSS → CSRF token theft → account takeover)

### Reasoning Template

```
SOURCE: [file:line] - [parameter/input name]
PROPAGATION:
  → [file:line] - [operation/transformation]
  → [file:line] - [operation/transformation]
  → ...
SANITIZER CHECK:
  [ ] Appropriate sanitizer applied? YES/NO
  [ ] Applied to complete value? YES/NO
  [ ] Bypass possible? YES/NO (reason)
SINK: [file:line] - [sink function]
VERDICT: [Vulnerable / Safe / Requires verification]
```

## Rules of Thumb

1. **When in doubt, trace it**: If you cannot confirm sanitization, flag the path
2. **Conservative tracing**: If taint propagation is ambiguous, assume tainted
3. **Cross-file tracking**: Follow the data through controller → service → repository → database
4. **Configuration counts**: Trust boundaries can change based on deployment config (e.g., DEBUG=True)
5. **Transitive trust**: If component A trusts input X and passes it to component B, B inherits the trust decision — check whether B's assumptions about X are valid

## Common Mistakes in Taint Analysis

1. **Local validation only**: Function validates input internally but caller uses result in different context
2. **Applied too late**: Sanitizer applied at sink but data already used in different sink
3. **Incomplete coverage**: Regex validation bypassed by Unicode normalization
4. **Trusting type coercion**: `int(input)` prevents SQLi? NO — if the value is used in a string context, injection is still possible
5. **Sanitization vs. validation**: Validating (accepting/rejecting) is different from sanitizing (modifying). Rejection is safer.
