# FastAPI Security Audit Reference

## Secure Patterns
- **Pydantic models for input validation**: Define `BaseModel` with type hints.
- **Dependency injection for auth**: `Depends(get_current_user)`.
- **`OAuth2PasswordBearer`**: Standard token-based auth.
- **CORS middleware with explicit origins**: `allow_origins=["https://trusted.com"]`.
- **BackgroundTasks**: Fire-and-forget with error handling.
- **`response_model` with explicit fields**: Hides sensitive data.
- **`SecretStr` / `SecretBytes`**: Mask sensitive fields on repr.

## Insecure Patterns
- **Direct `request.body()` / `request.json()`** without Pydantic: No validation.
- **`Depends()` missing on auth dependency**: Unauthenticated access.
- **`response_model` exposing internal fields**: Password hash leak.
- **`eval()` in path operation decorators**: Code injection.
- **Arbitrary file operations via `Path()`**: Path traversal.
- **`allow_origins=["*"]` with credentials `=True`**: Browsers block, but misconfig.

## Sinks
| Sink | Risk |
|------|------|
| `Path(user_input)` to `open()`/`read()` | Path traversal |
| `Query(user_input)` to subprocess | Command injection |
| `BackgroundTasks.add_task(..., user_data)` | Tainted background processing |
| `subprocess.run(shell=True, ...)` | Command injection |
| `Response(content=..., headers=user_dict)` | CRLF injection in headers |
| `FileResponse(user_path)` | Path traversal |
| `RedirectResponse(user_url)` | Open redirect |
| `HTMLResponse(user_content)` | XSS |
| `JSONResponse(user_data)` with callback | JSONP XSS |

## Sanitizers
- **Pydantic `Field(regex=...)` / `max_length=...`**: Input constraint.
- **`html.escape()`**: HTML-encode response content.
- **`starlette.datastructures.Secret`**: Mask secrets in logs.
- **`bleach.clean()`**: Sanitize rich text content.
- **`itsdangerous.URLSafeSerializer`**: Safe cookie signing.

## Validations
- **Pydantic models**: `BaseModel` with `Field(ge=0, le=100, regex="^[a-z]+$")`.
- **`@validator` decorators**: Custom field-level validation.
- **`@root_validator`**: Cross-field validation.
- **JSON Schema generation**: Automatic from Pydantic models.
- **`OAuth2PasswordBearer`**: Token extraction and validation.
- **Dependency injection**: `Depends()` for auth and validation.

## Common Errors
1. **Missing `Field` constraints on string fields**: No length/regex limits.
2. **`response_model` exposing `password_hash`**: Sensitive field leak.
3. **Mass assignment via `exclude_unset=False`**: Accepts unexpected fields.
4. **CORS `allow_origins=["*"]`**: Overly permissive (blocks credentialed requests).
5. **Direct `request.json()` without Pydantic**: Manual parsing error-prone.
6. **`FileResponse` with user path**: Path traversal if not validated.

## Specific CVEs
| CVE | Description |
|-----|-------------|
| **CVE-2023-27578** | Starlette path traversal via `base_path` parameter |
| **CVE-2024-30262** | Starlette multipart form parsing DoS |
| **CVE-2024-28177** | PyTorch model serving path traversal in Starlette files |
| **starlette#2106** | `request.client.host` spoofable without `ProxyHeadersMiddleware` |
| **starlette#1293** | `StreamingResponse` / `FileResponse` directory traversal |
