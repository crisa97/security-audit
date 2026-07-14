# Spring / Spring Boot — Security Audit Reference

## Secure Patterns
- Apply `@Valid` / `@Validated` on `@RequestBody` parameters to enforce Bean Validation
- Execute SpEL with a custom `SecurityEvaluationContext` restricting methods and types
- Use method security (`@PreAuthorize`, `@PostAuthorize`, `@Secured` with SpEL expressions on roles/permissions)
- Enable CSRF protection (default since Spring Security 4.0) — never disable without strong justification
- Use `@ResponseStatus` with proper exception handling via `@ControllerAdvice` + `@ExceptionHandler`
- Validate file uploads with `MultipartFile` size and content-type restrictions
- Sanitize user input before passing to `SpelExpressionParser`

## Insecure Patterns
- SpEL injection — evaluating user-controlled strings with `ExpressionParser.parseExpression()`
- Exposing Spring Boot Actuator endpoints (`/actuator/*`) without authentication or in production
- `@RequestMapping` / `@GetMapping` handlers without security annotations — open endpoints
- `@Autowired` on fields of classes that perform privileged operations (field injection bypasses immutability)
- `RestTemplate` / `WebClient` with user-supplied URLs — SSRF
- Disabling CSRF for all endpoints (`http.csrf().disable()`) instead of per-route exemption

## Sinks (Dangerous APIs)
- `@RequestMapping`, `@PostMapping`, `@GetMapping`, `@DeleteMapping` — entry points into controller logic
- `SpelExpressionParser.parseExpression()` then `expression.getValue()` — SpEL injection
- `RestTemplate.getForObject(url, …)`, `WebClient.post().uri(userUrl)` — SSRF
- `@Value("${…}")` with user-controlled property sources — property injection
- `MessageConverter` / `HttpMessageConverter` — deserialization of untrusted payloads (XML/JSON)
- `ResourceLoader.getResource(userPath)` — path traversal
- `RequestMappingHandlerMapping` — dynamic handler registration

## Sanitizers
- `HtmlUtils.htmlEscape()` — HTML output encoding
- Spring Security CSRF token — embedded in forms / headers
- `StringTrimmerEditor` — whitespace trimming (not a security sanitizer but prevents accidental bypass)
- `FilenameUtils.getName()` (commons-io) — path traversal prevention for uploads
- `ContentCachingRequestStream` used with input stream filters

## Validations
- `@NotNull`, `@NotEmpty`, `@NotBlank`, `@Size`, `@Min`, `@Max`, `@Pattern`, `@Email`
- `@Valid` / `@Validated` on request bodies and `@RequestParam` when grouped in a bean
- Custom `ConstraintValidator<Annotation, Object>` implementations
- Spring `Validator` interface with `supports()` and `validate()` methods per controller
- `WebDataBinder.setDisallowedFields()` to prevent mass-assignment binding

## Common Errors
- **Exposed actuator** — `/actuator/env`, `/actuator/dump`, `/actuator/heapdump` leak secrets
- **CORS misconfiguration** — `@CrossOrigin(origins = "*")` with credentials allowed
- **CSRF disabled** — `http.csrf().disable()` or missing `_csrf` token on state-changing requests
- **SpEL injection** — user input passed into `@Value("#{…}")`, `@PreAuthorize("…")`, or `ExpressionParser`
- **Resource traversal** — `ResourceHttpRequestHandler` serving files outside allowed directory
- **Multipart filename** — using `multipartFile.getOriginalFilename()` directly without sanitization
- **HTTP trace / sensitive endpoints** — `/trace`, `/heapdump` activated in production
- **Spring Expression Language** injection via `StandardEvaluationContext` instead of `SimpleEvaluationContext`

## Specific Vulnerabilities
| CVE | Description |
|-----|-------------|
| CVE-2022-22965 | Spring4Shell — class injection through data binding on JDK 9+ |
| CVE-2022-22963 | Spring Cloud Function — SpEL injection in routing expressions |
| CVE-2022-22950 | Spring Framework — ReDoS via `nilled` attribute in XML input |
| CVE-2016-9878 | Spring Security — path matching bypass with `;` delimiter |
| CVE-2020-5421 | Spring Security — RFD / reflected file download via `Content-Disposition` |
