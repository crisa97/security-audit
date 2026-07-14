# Docker Security Examples

## Case 1: Running as Root

### Vulnerable
```dockerfile
FROM node:18
COPY . /app
WORKDIR /app
RUN npm install --production
EXPOSE 3000
CMD ["node", "server.js"]
```

### Explanation
By default, containers run as **root (UID 0)**. If an attacker exploits a vulnerability in the application and gains a shell inside the container, they have root privileges within the container. Combined with a misconfigured seccomp or missing user namespace remapping, this can lead to **container escape** and host compromise.

### Exploitation
```bash
# Attacker who gains access to the container:
whoami   # root
cat /etc/shadow
mount -o remount,rw /
apt-get install curl
curl -s http://169.254.169.254/latest/meta-data/  # Cloud metadata
```

### Fixed
```dockerfile
FROM node:18-alpine

RUN addgroup -S appgroup && adduser -S appuser -G appgroup

COPY --chown=appuser:appgroup . /app
WORKDIR /app
RUN npm install --production

USER appuser

EXPOSE 3000
CMD ["node", "server.js"]
```

```dockerfile
# Hardened variant with additional protections:
FROM node:18-alpine

RUN addgroup -S appgroup && adduser -S appuser -G appgroup && \
    chmod 755 /app && \
    chown -R appuser:appgroup /app

COPY --chown=appuser:appgroup . /app
WORKDIR /app
RUN npm install --production

# Drop all capabilities
RUN chmod 440 /app/server.js

USER appuser:appgroup

# Read-only root filesystem
# (configure --read-only in docker-compose or run command)

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:3000/health || exit 1

EXPOSE 3000
CMD ["node", "server.js"]
```

---

## Case 2: Secrets in Build

### Vulnerable
```dockerfile
FROM node:18

ARG DB_PASSWORD
ARG API_KEY

# ❌ These values persist in the image history
RUN echo "{\"dbPassword\":\"$DB_PASSWORD\",\"apiKey\":\"$API_KEY\"}" > /app/config.json

COPY . /app
RUN npm install
CMD ["node", "app.js"]
```

### Explanation
Arguments passed via `--build-arg` are stored in the image history layers. Anyone with access to the image (including pulling from a public registry) can inspect the layers with `docker history` and extract the secrets. This has led to numerous credential leaks on Docker Hub.

### Exploitation
```bash
docker history vulnerable-image
docker inspect vulnerable-image
# Secrets visible in layer commands:
# ENV DB_PASSWORD=SuperSecret123!
# RUN echo "{\"dbPassword\":\"SuperSecret123!\"...
```

### Fixed
```dockerfile
# buildkit-dockerfile
# Build with: docker build --secret id=db_password,env=DB_PASSWORD --secret id=api_key,env=API_KEY -t app .

FROM node:18-alpine AS build

RUN --mount=type=secret,id=db_password \
    --mount=type=secret,id=api_key \
    DB_PASSWORD=$(cat /run/secrets/db_password) \
    API_KEY=$(cat /run/secrets/api_key) \
    node build-config.js

# Secrets are NOT in the final image
FROM node:18-alpine
COPY --from=build /app/dist /app
CMD ["node", "app.js"]
```

Alternatively, mount secrets at runtime:
```yaml
# docker-compose.yml
services:
  app:
    build:
      context: .
      secrets:
        - db_password
    secrets:
      - db_password

secrets:
  db_password:
    file: ./secrets/db_password.txt
```

---

## Case 3: Using Latest Tag

### Vulnerable
```dockerfile
FROM node:latest
FROM python:latest
FROM ubuntu:latest
```

### Explanation
The `latest` tag is **mutable** and frequently updated. `node:latest` today is different from `node:latest` next week. This introduces **non-deterministic builds**: the same Dockerfile produces different images over time. A base image update can introduce breaking changes or **known CVEs** that break CI/CD pipelines or compromise production.

### Fixed
```dockerfile
# ✅ Pin to major.minor.patch and verify with digest
FROM node:18.17.1-slim@sha256:e4e5e6e7e8e9e0e1e2e3e4e5e6e7e8e9e0e1e2e3e4e5e6e7e8e9e0e1e2e3

# Use Docker Content Trust (DCT) for signature verification:
# export DOCKER_CONTENT_TRUST=1
# docker build --disable-content-trust=false
```

Regular updates with digest pinning:
```dockerfile
# Renovate / Dependabot will update this digest automatically
FROM node:18.17.1-slim@sha256:abc123def456...
```

---

## Case 4: Unnecessary Packages

### Vulnerable
```dockerfile
FROM ubuntu:22.04

RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    vim \
    build-essential \
    netcat-openbsd \
    iproute2 \
    dnsutils \
    strace \
    && rm -rf /var/lib/apt/lists/*

COPY app /app
CMD ["/app/server"]
```

### Explanation
Every installed package increases the **attack surface** of the container. Tools like `curl`, `wget`, `git`, `netcat`, and `strace` have known CVEs and can be used by an attacker for **lateral movement**, data exfiltration, or privilege escalation. The container should contain only what is necessary to run the application.

### Fixed
```dockerfile
# Multi-stage build: build environment separate from runtime
FROM golang:1.21 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /app/server .

FROM scratch
COPY --from=build /app/server /app/server
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Only the compiled binary and CA certs
CMD ["/app/server"]
```

```dockerfile
# For interpreted languages, use distroless base images:
FROM node:18-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production

FROM gcr.io/distroless/nodejs18-debian11
COPY --from=build /app /app
COPY --from=build /usr/local/bin/node /usr/local/bin/node
CMD ["/app/server.js"]
```

---

## Case 5: Exposed Docker Socket

### Vulnerable
```yaml
# docker-compose.yml
version: '3.8'
services:
  jenkins:
    image: jenkins/jenkins:lts
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock  # ❌
    ports:
      - "8080:8080"

  portainer:
    image: portainer/portainer
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock  # ❌
      - portainer_data:/data
```

### Explanation
Mounting the Docker socket (`/var/run/docker.sock`) inside a container gives that container **root-level access to the Docker daemon on the host**. Any process inside the container can run `docker ps`, `docker exec`, `docker run -v /:/host` — effectively full root access to the host machine. This is the most common container escape vector.

### Exploitation
```bash
# From inside the container:
docker run -v /:/host -it alpine chroot /host
# Now you have root on the host filesystem
```

### Fixed
```yaml
# docker-compose.yml
version: '3.8'
services:
  jenkins:
    image: jenkins/jenkins:lts
    ports:
      - "8080:8080"
    # ❌ Never mount the Docker socket

  # Use Docker-in-Docker (DinD) with restrictions:
  jenkins-agent:
    image: jenkins/agent
    # Or use Kubernetes plugin for Jenkins instead

# If Docker socket access is ABSOLUTELY required:
services:
  cicd-agent:
    image: alpine
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro  # Read-only
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    # Still dangerous — minimize usage
```

---

## Case 6: Missing HEALTHCHECK and Resource Limits

### Vulnerable
```yaml
# docker-compose.yml
version: '3.8'
services:
  app:
    image: myapp:latest
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
    # ❌ No healthcheck, no resource limits, no restart policy
```

### Explanation
Without a `HEALTHCHECK`, Docker cannot detect when the application is in a broken state. Without resource limits, a single container can **consume all host CPU/memory**, causing a denial of service for all other containers. Missing `restart: unless-stopped` means a crash causes permanent downtime.

### Fixed
```yaml
version: '3.8'

services:
  app:
    image: myapp:1.2.3
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:3000/health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 40s
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 512M
        reservations:
          cpus: '0.1'
          memory: 128M
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid,size=100M
    logging:
      driver: "json-file"
      options:
        max-size: "10m"
        max-file: "3"
```
