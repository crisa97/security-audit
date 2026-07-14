# Secrets Security Checklist

## Objective
Identify hardcoded credentials, API keys, tokens, certificates, and other sensitive data in source code, configuration files, environment files, and documentation.

## Scope
All files in the repository including source code, configuration files, test files, documentation, scripts, CI/CD configs, container files, IaC files, and example/sample files.

## Methodology

1. Regex pattern matching for known secret formats
2. High-entropy string detection (Base64, hex strings with high Shannon entropy)
3. File extension and filename heuristics for likely secret locations
4. Context-aware validation (avoid flagging obvious non-secrets)
5. Cross-reference with git history for removed secrets
6. Check for encrypted secrets with weak passwords

## Checks

### API Keys & Tokens
- [ ] AWS: `AKIA[0-9A-Z]{16}` (+ secret key pattern)
- [ ] Azure: subscription keys, tenant IDs, client secrets
- [ ] GCP: service account JSON keys, API keys
- [ ] GitHub: `ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`
- [ ] GitLab: `glpat-*`, `glptt-*`
- [ ] Slack: `xox[baprs]-` tokens
- [ ] Discord: `[MN]T[0-9A-Za-z_-]{23}\.[0-9A-Za-z_-]{6}\.[0-9A-Za-z_-]{27}`
- [ ] Stripe: `sk_live_*`, `pk_live_*`, `rk_live_*`
- [ ] Twilio: `SK[0-9a-fA-F]{32}`
- [ ] SendGrid: `SG.[0-9A-Za-z_-]{22}.[0-9A-Za-z_-]{43}`
- [ ] npm: `_authToken`, `//registry.npmjs.org/:_authToken`
- [ ] JWT tokens: `eyJ[0-9A-Za-z_-]+.[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+`
- [ ] Google OAuth: `[0-9]+-[0-9A-Za-z_]{32}.apps.googleusercontent.com`
- [ ] Heroku API keys
- [ ] SSH private keys

### Passwords & Credentials
- [ ] `password = ` or `passwd=` in config files
- [ ] `connectionString` with embedded credentials
- [ ] JDBC URLs with `user=` and `password=`
- [ ] MongoDB connection strings with credentials
- [ ] Redis URLs with password
- [ ] Database credentials in `config/database.yml`
- [ ] `.env` files with credentials
- [ ] Docker Compose environment variables with secrets
- [ ] Default passwords in config that ship with code

### Certificates & Keys
- [ ] Private key files (`.key`, `.pem`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.pub` (private keys mistaken for public))
- [ ] Certificate files containing private keys
- [ ] PKCS#12 keystores with default passwords
- [ ] GPG private keys
- [ ] SSH key pairs in repository
- [ ] Any file with `BEGIN` and `PRIVATE KEY` in content

### Configuration Files
- [ ] `.npmrc` with auth tokens
- [ ] `.yarnrc.yml` with npmAuthToken
- [ ] `.pypirc` with repository credentials
- [ ] `netrc` / `_netrc` with login credentials
- [ ] `s3cfg` with AWS keys
- [ ] `.boto` / `boto.cfg` with AWS credentials
- [ ] `credentials` file (AWS CLI)
- [ ] `config.json` with Firebase/other service credentials
- [ ] `GoogleService-Info.plist` (Firebase iOS)
- [ ] `google-services.json` (Firebase Android)
- [ ] `Podfile` secrets

### High-Entropy Detection
- [ ] Strings with Shannon entropy > 4.5 (alphanumeric, length > 20)
- [ ] Base64 strings with length > 24 and entropy > 4.5
- [ ] Hex strings with length > 16 and entropy > 3.0
- [ ] UUIDs seemingly used as secrets (not just identifiers)

### Test File Secrets
- [ ] Test fixtures with production-like secrets
- [ ] Test configuration files with real credentials
- [ ] Unit tests that hardcode tokens
- [ ] Integration tests that use real service credentials
- [ ] Sample/example files in documentation with real credentials

### CI/CD Secrets
- [ ] GitHub Actions: secrets passed as env vars in workflow files (visible in logs)
- [ ] GitLab CI: variables in `.gitlab-ci.yml`
- [ ] Jenkins: credentials in `Jenkinsfile` or pipeline config
- [ ] CircleCI: environment variables in config
- [ ] Travis CI: env vars in `.travis.yml`
- [ ] Docker: build args with secrets (visible in image history)

### Secrets Management
- [ ] Secrets loaded from environment variables (runtime, not build)
- [ ] Vault/Secret Manager used in production
- [ ] Secrets referenced by ARN/path, not value in code
- [ ] Secrets rotated regularly
- [ ] No `.env` committed (in `.gitignore`)
- [ ] Docker secrets not exposed via `--build-arg` that persists

## Evidence Required
- Files containing identified secrets
- Context around the secret (comments, usage, environment)
- Secret rotation status (is it still valid?)
- `git log` output for secrets removed from history
- Secret scanning tool output (if available)

## Expected Outcome
- Comprehensive inventory of exposed secrets
- Severity rating (valid vs expired, production vs development)
- Remediation steps (immediate rotation, history cleanup)
- Prevention recommendations (pre-commit hooks, vault migration)
