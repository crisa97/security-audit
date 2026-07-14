# Docker Security Checklist

## Objective
Assess Dockerfile and docker-compose configurations for container security best practices including minimal base images, least privilege, layer hygiene, and secure networking.

## Scope
Dockerfiles, docker-compose.yml files, .dockerignore, container entry points, and Docker daemon configuration.

## Methodology

1. Review each Dockerfile layer for unnecessary dependencies and secrets
2. Check container runtime configuration (capabilities, user, read-only root)
3. Analyze docker-compose networking and volume mounts
4. Review image provenance and base image selection

## Checks

### Base Image
- [ ] Minimal base image used (Alpine, Distroless, or slim variant)
- [ ] No `latest` tag (pin specific version/digest)
- [ ] Base image scanned for vulnerabilities
- [ ] Image provenance verified (official registry, signed images)
- [ ] Multi-stage builds used to reduce final image size

### Secrets in Build
- [ ] No secrets in ENV or ARG in final image
- [ ] No secrets copied during build
- [ ] BuildKit `--secret` flag used for build secrets
- [ ] `.dockerignore` excludes .git, .env, credentials, IDE configs

### User & Privileges
- [ ] `USER` directive used (not running as root)
- [ ] User created with `--no-log-init` and specific UID
- [ ] `--cap-drop=ALL` with only required capabilities added back
- [ ] `--security-opt=no-new-privileges:true`
- [ ] Read-only root filesystem (`--read-only`)
- [ ] Containerized process runs as non-root

### Layer Hygiene
- [ ] Temporary files cleaned in same layer as created
- [ ] Package manager cache cleaned (`apt-get clean`, `rm -rf /var/cache/apk/*`)
- [ ] No unnecessary packages installed
- [ ] `ADD` used only when necessary (prefer `COPY` for local files)
- [ ] Layers kept logically separated for cache efficiency

### Network
- [ ] No `network_mode: host` (unless required)
- [ ] No exposed ports beyond application requirement
- [ ] Internal networks for inter-service communication
- [ ] No privileged containers
- [ ] `--pids-limit` to prevent fork bombs

### Volumes & Files
- [ ] Host-mounted volumes minimized and read-only when possible
- [ ] Sensitive directories mounted as tmpfs
- [ ] Volume permissions match container user
- [ ] No mounting of Docker socket (unless required)

### Health & Safety
- [ ] `HEALTHCHECK` instruction present
- [ ] `STOPSIGNAL` configured for graceful shutdown
- [ ] Resource limits (CPU, memory) set in compose or run commands

### Scanning & Signing
- [ ] Image scanned for CVEs (Trivy, Docker Scout, Snyk)
- [ ] Images signed (Docker Content Trust / Notary / Cosign)
- [ ] Non-root images verified via cosign
- [ ] SBOM generated for each image

### docker-compose Specific
- [ ] No `privileged: true`
- [ ] `restart` policy limited (not `always` for all services)
- [ ] Secrets managed via Docker secrets, not env vars
- [ ] Network aliases for service discovery

## Evidence Required
- Dockerfile content
- docker-compose.yml configuration
- .dockerignore file
- Image scan results (if available)
- Docker daemon configuration

## Expected Outcome
- Dockerfile security posture assessment
- Identified misconfigurations (privilege escalation paths, secret exposure)
- Container runtime hardening recommendations
