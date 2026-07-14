# Symfony — Security Audit Reference

## Secure Patterns
- Use the `ExpressionLanguage` component with a restricted `EvaluationContext` to sandbox expressions
- Enable CSRF token via `csrf_token()` / `csrf_protection` on every form with state changes
- Use the Validator component with declarative constraints on DTOs (`@NotBlank`, `@Email`, `@Length`)
- Configure firewall rules in `security.yaml` with proper `access_control` entries — order matters
- Use `PasswordHasher` (Symfony 5.3+) / `EncoderFactory` for credential storage with bcrypt/argon2
- Escape output in Twig templates by relying on auto-escaping (default `'html'` strategy)
- Use `$this->denyAccessUnlessGranted()` in controllers for fine-grained authorization

## Insecure Patterns
- `ExpressionLanguage->evaluate($userExpression, $contextValues)` — expression injection
- `Yaml::parse($userInput)` — YAML injection if custom tags are enabled or parsing untrusted data
- `Process::fromShellCommandline($userCmd)` — command injection via shell metacharacters
- `Serializer::deserialize($userData, $type, 'xml'/'json')` — deserialization attacks
- Missing `access_control` entries — anonymous users reaching admin routes
- Exposing `_profiler` / `_wdt` (web debug toolbar) in production — leaks request data and tokens

## Sinks (Dangerous APIs)
- `ExpressionLanguage->evaluate()` / `->compile()` — code / expression injection
- `Yaml::parse($userInput)` — YAML injection when using `PARSE_CUSTOM_TAGS` or `PARSE_KEYS_AS_STRINGS`
- `Process($cmd)`, `Process::fromShellCommandline($userInput)` — OS command injection
- `Serializer->deserialize($userData, …)` — property tampering / gadget chain deserialization
- Twig `raw` filter / `{% autoescape false %}…{% endautoescape %}` — XSS
- Template file name from user input in `$twig->render($userTemplate)` — template injection
- `$request->getContent()` passed directly to Doctrine query builders — NoSQL / SQL injection

## Sanitizers
- Twig's auto-escaping strategy — supports `html`, `js`, `css`, `url` contexts
- HTML Sanitizer component (Symfony 6.1+) — `HtmlSanitizerInterface->sanitize($dirtyHtml)`
- `slugify()` via String component — URL-safe slug generation
- `strip_tags()` / `htmlspecialchars()` — PHP native as fallback
- `$this->container->get('security.csrf.token_manager')->getToken('…')` for CSRF validation

## Validations
- Symfony Validator constraints: `@NotBlank`, `@Email`, `@Length(min=3, max=255)`, `@Regex("/^[a-z]+$/")`
- `@Choice(choices={"admin","user"})`, `@Type("array")`, `@Range(min=0, max=100)`
- `@UniqueEntity(fields={"email"})` on Doctrine entities
- Custom `Constraint` + `ConstraintValidator` classes
- Validation groups — `@Groups({"create","update"})` for context-specific rules
- `$form->isValid()` and `$validator->validate($dto)` for explicit validation

## Common Errors
- **Exposed `_profiler` in production** — `profiler: { only_exceptions: false }` leaks tokens, DB queries, env
- **ExpressionLanguage injection** — passing user input to `->evaluate()` with an unrestricted context
- **YAML injection** — using `Yaml::parse()` on user-controlled content with custom tags enabled
- **Insecure Serializer** — `Serializer::deserialize()` without limiting allowed types / max depth
- **Missing firewall** — route that should be behind `ROLE_ADMIN` has no matching `access_control`
- **Twig raw filter** — applying `|raw` to user-provided strings that contain unescaped HTML
- **Session fixation** — not calling `$session->migrate()` after login
- **Voter bypass** — returning `ACCESS_ABSTAIN` when no voter handles the attribute, cascading to deny or grant depending on configuration

## Specific Vulnerabilities
| CVE | Description |
|-----|-------------|
| CVE-2020-15094 | ExpressionLanguage — sandbox bypass via `__call` magic method |
| CVE-2021-41268 | Symfony authentication — session fixation not properly invalidated on login |
| CVE-2021-21424 | Symfony — directory traversal in `VarDumper` server dump component |
| CVE-2019-10910 | Symfony — XSS in form error messages rendered without escaping |
