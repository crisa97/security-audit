# Dependency Security Checklist

## Objective
Assess third-party dependencies for known vulnerabilities, license compliance, supply chain risks, and maintenance status across application and infrastructure dependencies.

## Scope
`package.json`/`yarn.lock`/`pnpm-lock.yaml`, `requirements.txt`/`Pipfile.lock`/`poetry.lock`, `go.mod`/`go.sum`, `pom.xml`/`gradle.lockfile`, `Gemfile`/`Gemfile.lock`, `Cargo.toml`/`Cargo.lock`, `composer.json`/`composer.lock`, `.csproj`/`packages.lock.json`, Docker images, Terraform providers, GitHub Actions/Composite Actions.

## Methodology

1. Inventory all direct and transitive dependencies by parsing lock files
2. Check each dependency against known CVE databases
3. Evaluate dependency maintenance status (last release, commit activity)
4. Assess supply chain risks (typosquatting, dependency confusion, compromised packages)
5. Review license compatibility
6. Check for outdated or deprecated dependencies

## Checks

### Known Vulnerabilities (CVEs)
- [ ] Inventory all direct and transitive dependencies with versions
- [ ] Check against CVE database (OSV, NVD, GitHub Advisory Database)
- [ ] Prioritize: Critical/High severity with known exploits
- [ ] Prioritize: Dependencies with reachable vulnerable code (not just in tree)
- [ ] Check for backdoor/compromised package versions
- [ ] Verify SCA/audit tools have been run recently

### Version Currency
- [ ] No dependencies pinned to exact patch without reason
- [ ] Major version not EOL (e.g., AngularJS, jQuery 1.x, Python 2, Node 12)
- [ ] Deprecated packages identified and replacement recommended
- [ ] Pre-release versions not used in production
- [ ] GitHub Dependabot/Renovate configured

### Typosquatting / Malicious Packages
- [ ] Package names verified against popular packages (e.g., `event-stream` vs `event-streams`)
- [ ] Recently published packages with suspicious names
- [ ] Packages with typos in names (e.g., `requet` vs `request`, `crossenv` vs `cross-env`)
- [ ] Unmaintained packages (no commits in > 2 years) still listed as dependency
- [ ] Check for known malicious packages (npm malware database, PyPI malware)
- [ ] Dependency confusion: internal package names that exist on public registries

### Supply Chain
- [ ] Lock files present and committed (deterministic builds)
- [ ] Package manager integrity checks (e.g., npm audit signatures, `go.sum` verification)
- [ ] Packages installed from official registries only (no direct git/http installs)
- [ ] Git dependencies pinned to commit hash (not branch or tag)
- [ ] Package signing verified (npm, PyPI, RubyGems)
- [ ] SBOM generated (CycloneDX or SPDX format)
- [ ] Registry authenticity (private npm registry auth, not using public for internal packages)

### Transitive Dependencies
- [ ] Transitive dependencies reviewed for critical vulnerabilities
- [ ] `npm ls --depth=10000` type analysis for deduplication
- [ ] Sub-dependency upgrades that break compatibility tracked
- [ ] No dependency with known critical CVE in transitive tree

### License Compliance
- [ ] Licenses inventory created
- [ ] Copyleft licenses (GPL, AGPL) compatible with project license
- [ ] No proprietary licenses in OSS project
- [ ] License restrictions for distribution (e.g., LGPL linking)
- [ ] Patent grant clauses reviewed

### Docker / Container Dependencies
- [ ] Base image has no critical CVEs
- [ ] `apk`/`apt` packages version pinned
- [ ] No `:latest` tag in production images
- [ ] Distroless or minimal base image used
- [ ] Multi-stage builds reducing attack surface
- [ ] Image digests pinned (not floating tags)

### CI/CD Dependencies
- [ ] GitHub Actions pinned to full commit SHA (not `@v1` tags that can be mutated)
- [ ] Third-party actions reviewed for malicious code
- [ ] No actions that run curl|bash patterns
- [ ] Self-hosted runners have isolated environments

### Database
- [ ] Dependency vulnerability database updated (freshness)
- [ ] Vulnerability scanning integrated into CI/CD pipeline
- [ ] Scheduled recurring scans for new vulnerabilities in existing dependencies
- [ ] Alerting on critical dependency CVEs

## Evidence Required
- Lock files (`yarn.lock`, `package-lock.json`, `go.sum`, etc.)
- Package manifests (`package.json`, `requirements.txt`, `pom.xml`, etc.)
- Dockerfile with base image and installed packages
- CI/CD dependency scan output
- SBOM if available

## Expected Outcome
- Complete Software Bill of Materials (SBOM)
- CVE inventory with severity ratings
- Typosquatting/malicious package identification
- Supply chain risk assessment
- Dependency currency and maintenance status
- License compliance report
