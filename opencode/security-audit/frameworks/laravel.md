# Laravel — Security Audit Reference

## Secure Patterns
- Use Eloquent ORM for database queries — parameterized binding is automatic
- Use Blade's `{{ $var }}` syntax which auto-escapes output via `htmlspecialchars`
- Validate input with `FormRequest` classes that centralize authorization and validation rules
- Enable and enforce CSRF protection — Blade `@csrf` directive in all POST/PUT/DELETE forms
- Use `$fillable` or `$guarded` on Eloquent models to prevent mass-assignment
- Hash passwords with `Hash::make()` / `bcrypt()` helper and verify with `Hash::check()`
- Scope queries with model `scopeXxx` methods and pass parameters through `where()` closures

## Insecure Patterns
- `DB::raw("SELECT * FROM users WHERE id = $input")` — raw SQL string interpolation
- `User::whereRaw("name = '$input'")` — raw WHERE with concatenation
- Blade `{!! $var !!}` — unescaped output, direct XSS vector
- Eloquent models without `$fillable` or `$guarded` — mass assignment on all attributes
- Using `request()->all()` or `$request->all()` directly in `Model::create()`
- Accepting serialized data from cookies or session without HMAC verification

## Sinks (Dangerous APIs)
- `DB::statement($rawSql)`, `DB::select($rawSql)`, `DB::insert($rawSql)`, `DB::update($rawSql)` — SQLi
- `DB::raw(...)` — raw SQL fragments used inside `select()`, `where()`, `orderBy()`
- `whereRaw($sql, $bindings)`, `orderByRaw($sql)`, `havingRaw($sql)` — SQLi if $sql contains user input
- `DB::unprepared($sql)` — runs raw SQL without protection (used for DDL, high risk)
- `eval()` in Blade templates — via `Blade::compileString()` with user code
- `unserialize()` in session handler if driver is `file` or `cookie` with user-controlled session data
- `File::get()` / `Storage::get()` with user-controlled paths — path traversal

## Sanitizers
- `{{ }}` Blade auto-escaping — HTML-encodes all output
- `e($string, $doubleEncode = true)` — `htmlspecialchars` wrapper
- `strip_tags($text, $allowableTags)` — strip HTML except allowlist
- `htmlspecialchars($text, ENT_QUOTES, 'UTF-8')` — native PHP HTML encoding
- `purify()` with HTMLPurifier — configurable rich-text sanitization

## Validations
- `$request->validate(['email' => 'required|email', 'age' => 'integer|min:0|max:150'])`
- FormRequest classes — `authorize()` and `rules()` methods, injected into controllers
- `Validator::make($data, $rules, $messages)` facade for manual validation
- `unique:table,column` rule — checks uniqueness in DB (mitigates race conditions with extra query)
- Custom validation rules via `Rule::unique()->ignore($id)` or `Validator::extend()`
- Numeric, string, boolean, array, date, image, mimes rules available

## Common Errors
- **Mass assignment** — `Model::create($request->all())` without `$fillable`; attacker adds `is_admin=1`
- **SQL injection via raw methods** — passing `orderByRaw(request('sort'))` directly to query builder
- **Blade XSS** — using `{!! $body !!}` for user-generated HTML without purifying
- **Debug mode in production** — `APP_DEBUG=true` leaks stack traces, env vars, query bindings
- **Insecure deserialization** — serialized session data or cookie values replayed / tampered
- **Env file exposure** — `.env` accessible via misconfigured public directory
- **Route model binding misuse** — implicit binding fetches models without authorization check

## Specific Vulnerabilities
| CVE | Description |
|-----|-------------|
| CVE-2021-3129 | Ignition debug toolbar — variable binding bypass leading to arbitrary code execution |
| CVE-2018-15133 | Laravel cookie serialization — `APP_KEY` leak allows forged encrypted cookies |
| CVE-2021-3128 | Laravel Jetstream — XSS in team invitation component |
| — | Mass-assignment guard bypass in Eloquent < 5.1 — `$guarded = []` default |
