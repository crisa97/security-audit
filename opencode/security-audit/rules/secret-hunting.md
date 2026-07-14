# Secret Hunting Rule

## Purpose
Systematically scan the entire repository — including git history — for hardcoded secrets, credentials, tokens, keys, and sensitive configuration values. Claude must not only find secrets but validate them, assess exposure, and recommend remediation.

## Methodology

### Phase 1: Static Pattern Scan

Scan every file in the working tree for:

#### Known Secret Patterns

| Secret Type | Pattern | Example |
|-------------|---------|---------|
| AWS Access Key | `AKIA[0-9A-Z]{16}` | `AKIAIOSFODNN7EXAMPLE` |
| AWS Secret Key | `(?i)aws.{0,20}(secret|access).{0,20}key.{0,20}[=:].{0,20}[A-Za-z0-9/+=]{40}` | |
| GitHub Token | `gh[pousr]_[A-Za-z0-9_]{36,255}` | `ghp_xxxxxxxxxxxxxxxxxxxx` |
| GitLab Token | `glpat-[0-9A-Za-z\-_]{20,40}` | `glpat-xxxxxxxxxxxxxxxx` |
| Slack Token | `xox[baprs]-[0-9A-Za-z-]{10,48}` | `xoxb-xxxxxxxx-xxxx` |
| Stripe Live Key | `(sk|pk|rk)_live_[0-9A-Za-z]{20,30}` | `sk_live_xxxxxxxxxxxxx` |
| Stripe Test Key | `(sk|pk|rk)_test_[0-9A-Za-z]{20,30}` | `sk_test_xxxxxxxxxxxxx` |
| Twilio | `SK[0-9a-fA-F]{32}` or `AC[0-9a-fA-F]{32}` | |
| SendGrid | `SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}` | |
| Google API | `AIza[0-9A-Za-z\-_]{35}` | |
| Google OAuth | `[0-9]+-[0-9A-Za-z_]{32}.apps.googleusercontent.com` | |
| Firebase URL | `https://[a-z0-9-]+.firebaseio.com` | |
| JWT | `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}` | |
| Azure Connection String | `DefaultEndpointsProtocol=[a-z]+;AccountName=[a-z0-9]+;AccountKey=[a-z0-9+/=]+` | |
| Private Key | `-----BEGIN (RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----` | |
| P12/PFX | `.*\.(p12|pfx|jks|keystore)$` | |
| Heroku API | `[hH][eE][rR][oO][kK][uU].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}` | |
| Docker Config | `"auths":\s*\{.*"auth":\s*"[A-Za-z0-9+/=]+` | |
| .npmrc | `//registry.npmjs.org/:_authToken=` | |
| SSH Private Key | `-----BEGIN OPENSSH PRIVATE KEY-----` | |

#### Generic High-Entropy Detection

For strings that don't match known patterns but appear to be secrets:

1. Calculate Shannon entropy for each string value in configs
2. Flag strings with entropy > 4.5 and length > 20 (base64-like)
3. Flag strings with entropy > 3.0 and length > 16 (hex-like)
4. Context filter: Only flag if in config files, variable assignments, or obvious sensitive locations

#### Contextual Detection

Flag suspicious assignments regardless of key name:
```javascript
// Flag any assignment like:
const key = "abcdef123456..."
const token = "xxxx..."
const secret = "yyyy..."
const password = "zzzz..."
```

### Phase 2: Git History Scan

```bash
git log --all --full-history --diff-filter=A --pretty=format:"%h %ai %an %s"
```

For each commit:
1. Check diff content for all patterns in Phase 1
2. Check added files by filename pattern for secret files
3. Check commit messages for secrets (accidentally pasted)
4. Check merge commits for secrets introduced from merged branches
5. Check reflog for orphaned commits with secrets

#### Deleted Files Scan
Identify files that existed in history but were deleted:
```bash
git log --all --diff-filter=D --summary | grep "delete mode"
```
For each deleted file: check if its content (retrievable via `git show <commit>:<file>`) contains secrets.

### Phase 3: Validation

For each candidate secret:

1. **Entropy validation**: Confirm the string is high-entropy (not a placeholder like `your-api-key-here`)
2. **Context validation**: Is it in a test file? Example file? Documentation? (lower severity, still flag)
3. **Format validation**: Does it match the expected format for the claimed secret type?
4. **Reachability validation**: Is the secret in active use? (check references, imports)
5. **Environment validation**: Is the file in a production context? (vs. development-only config)

### Phase 4: Risk Assessment

| Factor | Weight |
|--------|--------|
| Secret type (cloud credential > config key) | High |
| Environment (production > development > test) | High |
| Exposure (git history > current file > committed but .gitignored) | High |
| Validity (confirmed via API check > pattern match only) | Medium |
| Rotation difficulty (easy rotation > hard rotation) | Medium |
| Accompanying data (secret with context > secret alone) | Low |

### Phase 5: Remediation Guidance

For each valid secret finding:

1. **Immediate**: Determine if secret is still valid and needs rotation
2. **Rotation**: Generate commands/tools for secret rotation
3. **Removal**: Provide instructions for BFG/git-filter-repo removal
4. **Prevention**: Recommend pre-commit hooks (talisman, gitleaks), secret scanning in CI
5. **Vault migration**: Recommend HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager

## False Positive Reduction

The following patterns are LIKELY false positives (but still verify):
- Placeholder values: `your-api-key`, `CHANGE_ME`, `TODO`, `xxxxx`
- Test values: `test`, `password123`, `secret123`
- Code references: Variable names containing "password" but assigned from env vars
- Documentation examples: Code examples with fake credentials (flag if they match valid format)
- Short strings: < 8 characters unlikely to be real secrets

## Reasoning Template

```
SECRET CANDIDATE: [value or pattern match]
FILE: [path:line]
TYPE: [API key / password / token / certificate / private key / high-entropy string]
CONTEXT: [variable name, surrounding code]
VALIDATION:
  - Entropy: [X.XX bits]
  - Format match: [YES/NO]
  - Git history: [present in N commits, deleted in M commits]
  - Active usage: [referenced in N files]
EXPOSURE:
  - Current file: [YES/NO]
  - Git history: [YES/NO - branches, tags, stash]
  - Public context: [YES/NO - example, test, public repo]
RISK: [Critical/High/Medium/Low]
ROTATION REQUIRED: [YES/NO]
RECOMMENDATION: [steps]
```

## Default Stance

**Assume every detected pattern is a valid secret until proven otherwise.** Even if a secret appears to be expired or for a test environment, document it and let the manual reviewer determine actual validity and risk.
