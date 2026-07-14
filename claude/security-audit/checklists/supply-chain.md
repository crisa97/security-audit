# Supply Chain Security Checklist

## Objective
Assess software supply chain security including build integrity, dependency management, artifact provenance, and deployment pipeline security against tampering, injection, and substitution attacks.

## Scope
Build pipelines, dependency registries, artifact repositories, package signing, CI/CD systems, deployment tools, and third-party integrations throughout the software development lifecycle.

## Methodology

1. Map the complete software supply chain (code → build → package → deploy → runtime)
2. Identify trust boundaries between each supply chain step
3. Review controls at each boundary (authentication, integrity, provenance)
4. Assess toolchain and dependency risks
5. Evaluate the maturity of supply chain security controls (SLSA, in-toto, Sigstore)

## Checks

### SLSA (Supply Chain Levels for Software Artifacts)
- [ ] Build as code (SLSA 2): Build scripts defined in version control
- [ ] Build service (SLSA 2): Builds executed on dedicated CI/CD, not developer machines
- [ ] Ephemeral environment (SLSA 3): Build jobs run in fresh environments
- [ ] Isolated build (SLSA 3): No access to other build jobs or secrets
- [ ] Provenance (SLSA 3): Build metadata generated with source, dependencies, build steps
- [ ] Provenance non-forgeable (SLSA 4): Build provenance signed with CI/CD identity key
- [ ] Two-person review (SLSA 4): All changes reviewed by second person
- [ ] Hermetic build (SLSA 4): No network access during build (dependencies pre-fetched)

### Dependency Substitution
- [ ] Dependency confusion: internal package names checked against public registries
- [ ] Private registries configured as primary (not fallback after public)
- [ ] `npm --registry` or equivalent configured per project
- [ ] Scoped packages used for internal packages (`@company/package`)
- [ ] Registry authentication required for install
- [ ] Package resolution order verified (no public repo searched before private)

### Typosquatting
- [ ] Dependency names verified against known typosquatting campaigns
- [ ] Recent (< 30 day) dependencies with suspicious names reviewed
- [ ] Padded/mangled package names detected (`package-package`, `package_`, `package-safe`)
- [ ] Check for known typosquatted packages in dependency tree
- [ ] Automatic version bumping reviewed for package switching

### Package Integrity
- [ ] Lock files committed (npm, yarn, pip, Poetry, Go, Bundler, Cargo)
- [ ] Package checksums verified during install
- [ ] Package signing verified where available (npm provenance, PyPI, RubyGems)
- [ ] `npm audit signatures` or equivalent run in CI
- [ ] No inline package installations in pipeline scripts

### Build Provenance
- [ ] Build attestation generated (in-toto layout)
- [ ] Attestation includes: builder identity, source repo, commit SHA, recipe
- [ ] Attestation signed with CI/CD key (Sigstore/Cosign)
- [ ] Attestation stored in immutable log (Rekor)
- [ ] Verification of attestation before deployment

### Artifact Registry
- [ ] Artifact registry access controlled (not public)
- [ ] Image signing (Cosign) enforced for container images
- [ ] Image scanning for vulnerabilities before promotion
- [ ] Image promotion promoted through environments (dev → staging → prod)
- [ ] Old images cleaned up (retention policy)
- [ ] Immutable tags for production artifacts

### Code Integrity
- [ ] Signed commits with GPG/SSH keys
- [ ] Branch protection: signed commits required for production branches
- [ ] No direct pushes to main (PRs required)
- [ ] Required reviewers for code changes
- [ ] Code review checklist includes supply chain considerations
- [ ] Third-party contributions require extra review

### CI/CD Pipeline Integrity
- [ ] CI/CD configuration changes require review
- [ ] No external PRs auto-run sensitive workflows without approval
- [ ] CI/CD tokens scoped to minimum required repos
- [ ] Self-hosted runners in isolated network
- [ ] No `pull_request_target` with write token and PR checkout

### Third-Party Services
- [ ] Third-party integrations inventoried and risk-assessed
- [ ] Third-party API keys scoped and rotated
- [ ] Third-party service configuration reviewed
- [ ] OAuth apps in GitHub/GitLab inventoried
- [ ] Webhook security (secrets, IP whitelisting, HTTPS)

### Incident Response
- [ ] Dependency compromise response plan documented
- [ ] Ability to force-rebuild all artifacts
- [ ] Rollback capability for package publication
- [ ] Security contact for each third-party dependency
- [ ] Monitoring for compromised packages (GitHub Advisory, OSV.dev)

## Evidence Required
- Package manager configuration (registries, scopes, auth)
- Build pipeline definitions
- Artifact signing and verification setup
- SBOM (CycloneDX/SPDX)
- Branch protection rules
- CI/CD access controls and secrets
- Third-party service inventory

## Expected Outcome
- Supply chain maturity assessment (SLSA level)
- Dependency confusion risk analysis
- Typosquatting detection findings
- Build integrity and provenance evaluation
- Artifact trust and signing assessment
- CI/CD pipeline security posture
- Incident response capability for supply chain incidents
