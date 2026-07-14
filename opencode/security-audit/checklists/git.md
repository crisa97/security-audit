# Git Security Checklist

## Objective
Scan git repository history for leaked secrets, sensitive data, and configuration that should never have been committed. Review branches, tags, stashes, reflog, and deleted files.

## Scope
Full git history across all branches, tags, stashes, reflog, deleted files, merge commits, submodules, and git hooks.

## Methodology

1. Clone/fetch full repository history (not shallow clone)
2. Scan commit diffs for secrets and sensitive patterns
3. Search all branches, tags, and reflog entries
4. Check for deleted files that may still contain secrets
5. Review `.gitignore` for coverage gaps
6. Validate pre-commit hooks and secrets scanning

## Checks

### Secrets in History
- [ ] Scan all commits for: API keys, tokens, passwords, private keys, certificates
- [ ] Check for: `-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----`
- [ ] Check for: `password`, `passwd`, `pwd`, `secret`, `token`, `apikey`, `api_key`, `access_key`
- [ ] Check for: `-----BEGIN CERTIFICATE-----` (private certs)
- [ ] Check for: AWS access key format (`AKIA[0-9A-Z]{16}`)
- [ ] Check for: GitHub tokens (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`)
- [ ] Check for: Slack tokens (`xox[baprs]-`), Stripe keys (`sk_live_`, `pk_live_`)
- [ ] Check for: JWT tokens in test files or commits
- [ ] Check for: Generic Base64 high-entropy strings
- [ ] Check for: `npm` / `.npmrc` auth tokens

### History Traversal
- [ ] Check all branches (not just default branch)
- [ ] Check all tags (lightweight and annotated)
- [ ] Check stash entries
- [ ] Check reflog for orphaned commits with secrets
- [ ] Check for secrets in merge commits
- [ ] Check git submodules for same issues

### Deleted Files
- [ ] `.env` files committed and then removed
- [ ] `config.yml`, `config.json`, `appsettings.json` with secrets
- [ ] `*.p12`, `*.pfx`, `*.jks`, `*.keystore` files
- [ ] SSH key files (`id_rsa`, `id_dsa`, `id_ecdsa`)
- [ ] Certificate files (`.crt`, `.pem`, `.cert`, `.key`)
- [ ] Service account JSON key files (GCP)
- [ ] `credentials`, `secrets.yml`, `database.yml` with credentials
- [ ] `.dockerconfigjson` files
- [ ] `terraform.tfvars` with secrets

### .gitignore Gaps
- [ ] `.env` or `.env.*` listed
- [ ] `*.pem`, `*.key` listed
- [ ] `*.p12`, `*.pfx`, `*.jks` listed
- [ ] `secrets.yml`, `credentials.yml` listed
- [ ] `.terraform/` listed
- [ ] `*.tfvars` listed
- [ ] Service account JSON files listed
- [ ] `.npmrc`, `.yarnrc` with auth tokens listed
- [ ] `Dockerfile` secret build args pattern listed

### Commit Metadata
- [ ] Emails contain personal or non-corporate addresses
- [ ] Author names are actual users (not bots with shared credentials)
- [ ] Commit messages don't contain credentials
- [ ] Commit messages don't contain internal hostnames/IPs

### Historical Remediation
- [ ] BFG Repo-Cleaner or `git filter-branch` / `git filter-repo` run if secrets found
- [ ] Force push completed for all branches and tags
- [ ] OIDC provider tokens and other services revoked
- [ ] Cached/archived clones considered exposed
- [ ] Secret rotated even if removed from git

### Hooks
- [ ] Pre-commit hooks for secret scanning (e.g., `talisman`, `gitleaks`, `husky`)
- [ ] Pre-receive hooks on remote to reject secrets
- [ ] commit-msg hooks for policy compliance

## Evidence Required
- Full git log (`git log --all --full-history`)
- Diff output for suspicious commits
- List of deleted files that contained secrets
- Current `.gitignore` content
- Pre-commit hook configuration

## Expected Outcome
- Complete inventory of secrets found in git history
- Identification of all affected commits and branches
- Risk assessment for exposed credentials
- Mitigation steps (rotation, history rewriting)
- `.gitignore` improvement recommendations
- Hook/pipeline recommendations for future prevention
