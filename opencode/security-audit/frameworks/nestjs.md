# NestJS Security Audit Reference

## Secure Patterns
- Apply `@UseGuards(AuthGuard)` to enforce authentication/authorization on controllers and routes
- Configure `ValidationPipe` globally via `app.useGlobalPipes(new ValidationPipe({whitelist: true, transform: true}))`
- Use `class-validator` decorators (`@IsString()`, `@IsEmail()`, `@Min()`, `@Max()`, `@Matches()`) on DTOs
- Enable `class-transformer` with `excludeExtraneousValues: true` to strip unknown properties
- Implement built-in exception filters for consistent, secure error responses
- Apply `@UseInterceptors()` for logging, sanitization, and transformation layers
- Use `@Req()` / `@Query()` / `@Param()` with typed DTOs — never raw object destructuring
- Enable CSRF protection via `csurf` middleware or Helmet CSP

## Insecure Patterns
- Missing `@UseGuards()` on controller endpoints — public access to protected resources
- `@Body()` DTO used without `ValidationPipe` — raw user input accepted
- `@Query()` or `@Param()` values passed directly to repository `.find()` / `.findOne()` without validation
- `class-transformer` default configuration enabling unsafe deserialization
- `@Res()` injected to directly manage response — bypasses NestJS interceptors and filters

## Sinks (Dangerous APIs)
| API | Risk |
|-----|------|
| `@Body() raw` → service → `repository.find(query)` | NoSQL/SQL injection |
| `@Query()` → `this.prisma.user.findUnique({where: {id: input}})` | Unvalidated queries |
| `@Res()` + `.send(userInput)` | Bypasses interceptors, XSS |
| Fastify/Express underlying `req` object | Bypass NestJS guards |
| `class-transformer` with `enableCircularCheck` | Memory DoS |
| `@UploadedFile()` → `fs.writeFile(userFilename)` | Path traversal |
| `this.userService.create(dto)` without whitelist | Mass assignment |
| `@Headers('authorization')` unsafely parsed | JWT confusion |

## Sanitizers
- `ValidationPipe({whitelist: true})` — strips unknown properties from DTOs
- `ValidationPipe({transform: true})` — coerces types safely
- `class-transformer` `@Exclude()` / `@Expose()` decorators — control serialization
- `class-transformer` `{ excludeExtraneousValues: true }` — drops undeclared fields
- Custom pipes for sanitization (trim, escape, strip HTML)
- `helmet` middleware registered via `app.use(helmet())`

## Validations
- `ValidationPipe` — global or local, enforces DTO decorators
- `class-validator` decorators: `@IsString()`, `@IsEmail()`, `@IsInt()`, `@Min(0)`, `@Max(100)`, `@Matches(regex)`, `@IsEnum()`, `@ArrayNotEmpty()`, `@ValidateNested()`
- Custom Pipes — implement `PipeTransform<T, R>` for bespoke validation logic
- `ZodValidationPipe` — Zod schema integration via custom pipe
- Schema-first GraphQL with `@ArgsType()` / `@InputType()` validators

## Common Errors
- Global `ValidationPipe` not registered — DTOs silently accept all input
- `whitelist: false` (default) — extra fields pass through to services
- `class-transformer` enabling unsafe deserialization of nested objects
- Global guards not covering all routes (missing `@UseGuards()` on some controllers)
- `@Query()` / `@Param()` values reflected directly into Prisma/Mongoose queries
- Mass assignment via DTO with no whitelist — user sets `role: 'admin'` on signup
- `@Res()` injection bypasses NestJS response handling pipeline
- `enableImplicitConversion` in `ValidationPipe` allows unwanted type coercion

## Specific Vulnerabilities
- **Mass Assignment**: Using `class-transformer` without `excludeExtraneousValues` allows attackers to inject extra fields (`isAdmin`, `role`) into DTOs during deserialization.
- **Prototype Pollution**: Body parsing middleware (Express/Fastify) combined with deep object merging can pollute `Object.prototype`.
- **JWT Validation Bypass**: Improper Passport strategy configuration — accepting `none` algorithm or missing secret/public key validation.
- **CVE-2023-26148**: `@nestjs/core` — path traversal in static file serving on Windows via backslash encoding.
