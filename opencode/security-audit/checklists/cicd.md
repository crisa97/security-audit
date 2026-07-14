# CI/CD Security Checklist

## Objective
Assess CI/CD pipeline configurations for vulnerabilities that could lead to supply chain attacks, credential theft, artifact tampering, or unauthorized deployment.

## Scope
CI/CD configuration files (`.github/workflows/`, `.gitlab-ci.yml`, `Jenkinsfile`, `.circleci/config.yml`, `.travis.yml`, `bitbucket-pipelines.yml`, `azure-pipelines.yml`), deployment scripts, artifact management, and environment variable definitions.

## Methodology

1. Enumerate all CI/CD pipelines and their triggers
2. Review pipeline permissions and token usage
3. Check artifact signing and integrity verification
4. Analyze deployment job separation and approval gates
5. Verify secret management in CI/CD context

## Checks

### Pipeline Security
- [ ] Pipeline triggers limited (not `push: *` for sensitive branches)
- [ ] No `pull_request_target` with explicit checkout of PR code (GitHub Actions)
- [ ] Workflow approval required for production deployments
- [ ] Pipeline steps run with least privilege
- [ ] No inline scripts with sensitive data (use actions/custom steps)
- [ ] Third-party actions/pipelines pinned to commit SHA (not mutable tags)
- [ ] Self-hosted runners have network isolation
- [ ] Matrix builds don't expose secrets across configurations

### Secrets in CI/CD
- [ ] No secrets hardcoded in pipeline YAML
- [ ] Secrets stored in CI/CD variables (not repository files)
- [ ] Secret masking enabled in logs
- [ ] No secrets passed as command-line arguments
- [ ] No secrets printed to stdout/stderr
- [ ] Environment-specific variable separation (non-prod can't access prod secrets)
- [ ] Audit log enabled for secret usage
- [ ] Secrets never persisted across build steps

### Artifact Management
- [ ] Build artifacts signed (GPG, Sigstore/Cosign)
- [ ] Artifact integrity verified before deployment
- [ ] Artifact registry access controlled (not public)
- [ ] Artifact retention policy limits exposure
- [ ] SBOM attached to artifacts
- [ ] Artifact provenance attested (in-toto attestations, SLSA)

### Deployment Security
- [ ] Deployment jobs require approval for production
- [ ] Deployment windows or rate limits enforced
- [ ] Rollback capability exists and tested
- [ ] Canary/blue-green deployment supported
- [ ] Immutable infrastructure (no config drift post-deploy)
- [ ] Infrastructure changes go through separate pipeline
- [ ] Promotion gates between environments (dev → staging → prod)

### Source Integrity
- [ ] Branch protection rules enforced (require PR, require reviews)
- [ ] Signed commits required for production branches
- [ ] No force push to protected branches
- [ ] Code owners required for sensitive paths
- [ ] Required status checks before merge
- [ ] Dependabot/Renovate configured for automated updates

### Build Environment
- [ ] Build containers ephemeral (no persistent state)
- [ ] Container sandboxing for build steps
- [ ] Dependency caching doesn't persist vulnerabilities
- [ ] Isolated build environments per branch
- [ ] Build context not shared between PRs

### Supply Chain Security
- [ ] SLSA level defined and achieved
- [ ] Sigstore/Cosign for artifact signing
- [ ] In-toto attestations for build provenance
- [ ] Package signing verified in build pipeline
- [ ] Third-party action/code review before adoption

### Logging & Monitoring
- [ ] CI/CD audit logs retained and monitored
- [ ] Failed pipeline attempts alerted
- [ ] Anomalous pipeline activity detected (unusual times, sources, actions)
- [ ] Deployment events logged to SIEM
- [ ] Configuration change tracking for CI/CD systems

## Evidence Required
- CI/CD workflow/pipeline configuration files
- Secret variable definitions (masked, but configuration structure)
- Deployment scripts and approval configurations
- Artifact signing configuration
- Branch protection rules

## Expected Outcome
- Pipeline security posture assessment
- Identified secret exposure risks
- Artifact integrity assessment
- Deployment process security evaluation
- Supply chain security maturity (SLSA level)
- CI/CD hardening recommendations
