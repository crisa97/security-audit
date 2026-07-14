# .NET — Security Audit Reference

## Secure Patterns
- **SqlCommand** with parameterized queries (`Parameters.AddWithValue` or typed `SqlDbType`)
- **BCrypt.Net** / **SCrypt** for password hashing (not `HMACSHA256` on plaintext)
- **Windows.Data.Protection** (`ProtectedData.Protect` / `Unprotect`) for DPAPI encryption
- **Claims-based authorization** via `[Authorize]` with policies / claims
- **AntiXssEncoder** (NuGet: AntiXSS) for output encoding
- **KeyedHashAlgorithm** with securely derived keys (e.g. `Rfc2898DeriveBytes` / PBKDF2)

## Insecure Patterns
- String concatenation / interpolation in SQL `CommandText` → SQL injection
- `BinaryFormatter.Deserialize()` on untrusted data → RCE
- `Process.Start()` with user-supplied filename or arguments
- `MachineKey` hardcoded in `web.config` (session/CSPRNG compromise)
- Custom cryptographic implementations (homebrew AES, rolling-your-own HMAC)

## Sinks (dangerous functions receiving user data)
| Sink | Risk |
|------|------|
| `SqlCommand { CommandText = "SELECT ... WHERE Id = " + userId }` | SQLi |
| `SqlDataAdapter(string query, connection)` with formatted query string | SQLi |
| `Process.Start(filename, userArgs)` | Cmd injection |
| `Marshal.Copy` / `Runtime.InteropServices` with user buffers | Memory corruption |
| `Assembly.Load(byte[])` from user-uploaded/supplied bytes | RCE |
| `BinaryFormatter.Deserialize(stream)` | RCE |
| `SoapFormatter.Deserialize(stream)` | RCE |
| `NetDataContractSerializer.Deserialize(stream)` | RCE |
| `DataContractJsonSerializer.ReadObject(stream)` with loose types | RCE / injection |
| `XDocument.Load(userInput)` / `XmlDocument.LoadXml(userInput)` | XXE |
| `XmlReaderSettings` with `DtdProcessing = DtdProcessing.Parse` | XXE |

## Sanitizers
- **System.Net.WebUtility.HtmlEncode()** / **UrlEncode()** — built-in encoding
- **AntiXssEncoder.HtmlEncode()** / **UrlEncode()** — more restrictive allow-list encoding
- **System.Security.SecurityElement.Escape()** — XML content encoding
- **Sanitizer.GetSafeHtmlFragment()** — from HtmlSanitizationLibrary (NuGet)
- **System.Text.Encodings.Web.HtmlEncoder.Default.Encode()**
- **Encoding.Default.GetString()** — ⚠ misleading; relies on system codepage, can corrupt data

## Validations
- **Data Annotations**: `[Required]`, `[StringLength]`, `[RegularExpression]`, `[Range]`, `[EmailAddress]`, `[Compare]`
- **FluentValidation**: `RuleFor(x => x.Email).EmailAddress().Length(1, 256)` — more composable
- **Custom ValidationAttribute**: subclass `ValidationAttribute` and override `IsValid`
- **IValidatableObject**: implement on DTO/view-model for cross-field validation
- **System.ComponentModel.DataAnnotations**: base namespace for all annotation-based validation

## Common Errors
- `BinaryFormatter` for deserializing session/state/tempdata → **RCE** (binary deserialization)
- C# 6+ string interpolation in SQL: `$"SELECT * FROM Users WHERE Id = {id}"` → SQLi
- `XmlDocument` defaulting to `DtdProcessing = DtdProcessing.Parse` in .NET Framework → XXE
- `File.ReadAllText(userPath)` / `File.WriteAllText(userPath, data)` → path traversal
- `Process.Start` with user-supplied arguments → command injection
- `MachineKey` hardcoded in `web.config` → session forgery / viewstate tampering
- `KeyedHashAlgorithm` / `HMACSHA256` with weak/static keys → integrity bypass
- Misuse of `Encoding.Default.GetString()` → data loss / double-encoding

## Specific CVEs
| CVE | Component | Impact |
|-----|-----------|--------|
| CVE-2023-29331 | .NET Core / ASP.NET Core | DoS via malformed HTTP request |
| CVE-2022-34716 | .NET (Spoofing) | Spoofing via improperly validated certificate chain |
| CVE-2021-26701 | System.Text.Encodings.Web | RCE via integer overflow in encoder |
| CVE-2024-21409 | .NET | IP address spoofing via crafted IPv4 mapped address |
| Y2K-ish bug | .NET 6 | `DateTime` parsing of 2-digit years in specific locales |
