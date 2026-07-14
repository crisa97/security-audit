# Java — Security Audit Reference

## Secure Patterns
- Use `PreparedStatement` with parameterized queries (`?` placeholders) to prevent SQL injection
- Use try-with-resources to auto-close streams, connections, and channels
- Use a logging facade (SLF4J/Logback) with parameterized messages — `log.info("user {}", id)`
- Validate and encode data before passing to `ProcessBuilder` over `Runtime.exec()`
- Use `Files.newInputStream()` with proper path validation to avoid path traversal
- Deserialize only trusted data; use a deserialization allowlist filter via `ObjectInputFilter`

## Insecure Patterns
- `Statement` created with string concatenation interpolating user input
- `Runtime.exec()` invoked with unsanitized user-controlled strings (no array-form exec)
- Unsafe deserialization via `ObjectInputStream.readObject()` without filters
- `Method.invoke()` with dynamically resolved method names from user input
- Using `DocumentBuilder` without disabling external entity processing (XXE)

## Sinks (Dangerous APIs)
- `Statement.executeQuery()`, `executeUpdate()`, `execute()` — SQL injection if concatenated
- `PreparedStatement` — still a sink if parameters are spliced into the SQL string manually
- `FileInputStream` / `FileOutputStream` — path traversal risk
- `ObjectInputStream.readObject()` — deserialization RCE / gadget chains
- `Runtime.exec()` / `ProcessBuilder` — command injection
- `Method.invoke()` / `Class.forName()` — dynamic code execution
- `URL.openConnection()` — SSRF
- `TransformerFactory.newInstance()` — XXE if not secure-processing

## Sanitizers & Encoders
- OWASP Java Encoder (`Encode.forHtml()`, `Encode.forJavaScript()`, `Encode.forSql()`)
- ESAPI (`ESAPI.encoder().encodeForHTML()`)
- Apache commons-text `StringEscapeUtils.escapeHtml4()` / `escapeEcmaScript()`
- `HtmlUtils.htmlEscape()` (Spring)
- `FilenameUtils.getName()` (commons-io) for path normalization

## Validations
- Bean Validation 2.0 / JSR-380 — `@NotNull`, `@Size`, `@Pattern`, `@Email`, `@Min`/`@Max`
- Hibernate Validator with custom `ConstraintValidator` implementations
- Apache Commons Validator (`EmailValidator`, `UrlValidator`)
- Custom regex allowlist checks with `Pattern.matches()` before passing data to sinks
- Numeric range checks on parsed integers to prevent integer overflow attacks

## Common Errors
- SQL injection via string concatenation in `Statement`, JPA `@Query` with `#{}` instead of `:param`
- Unsafe deserialization — calling `readObject()` on untrusted streams without `ObjectInputFilter`
- XXE in `DocumentBuilderFactory` — not setting `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
- SSRF — passing user-supplied URLs to `URL.openConnection()` or `RestTemplate` without allowlist
- Path traversal — using user input directly in `new File(base, input)` without canonical-path validation
- LDAP injection — unsanitized input in `javax.naming` search filters
- Regex injection in `Pattern.compile(userInput)` leading to ReDoS

## Specific Vulnerabilities
| CVE | Description |
|-----|-------------|
| CVE-2017-5645 | Apache JMX — unsafe deserialization in JMX over RMI |
| CVE-2021-44228 | Log4Shell — JNDI lookup injection via log4j `%{jndi:ldap://...}` |
| CVE-2022-22965 | Spring4Shell — class injection via Spring Framework data binding |
| CVE-2020-1945 | Apache Ant — insecure `${...}` expansion in `replace` task |
| CVE-2021-44256 | Apache OFBiz — XML-RPC deserialization RCE |
