# CIS Benchmarks Reference for Application Security

## Key CIS Benchmarks

| Benchmark | Scope | Relevance |
|-----------|-------|-----------|
| CIS Docker | Host, daemon, images, runtime, Dockerfile | Container security review |
| CIS Kubernetes | Control plane, etcd, nodes, RBAC, pods, network | K8s config review |
| CIS AWS Foundations | IAM, S3, logging, monitoring, networking | Cloud IaC review |
| CIS Azure Foundations | Azure AD, storage, networking, VMs, logging | Cloud IaC review |
| CIS GCP Foundations | IAM, GCS, SQL, VPC, logging | Cloud IaC review |

## CIS Critical Security Controls (v8) for Code Review

| Control | Title | Code Audit Relevance |
|---------|-------|---------------------|
| 4 | Secure Config of Enterprise Assets | Hardening configs, IaC scanning |
| 5 | Account Management | IAM roles, service accounts |
| 6 | Access Control Management | Least privilege, RBAC |
| 16 | Application Software Security | SDLC, SAST, dependency scanning |

## CIS Docker Benchmark — Key Checks

- 4.1: USER directive specified in Dockerfile (avoid root)
- 4.2: Use trusted base images (not latest tag)
- 4.3: No sensitive data in Dockerfile (secrets, keys)
- 4.6: COPY instead of ADD (avoid URL/sudo)
- 4.7: HEALTHCHECK instruction present
- 4.10: No setuid/setgid binaries unnecessarily

## CIS Kubernetes — Key Checks

- 1.1.1: etcd peer/client cert auth
- 5.1.1: Pod Security Standards enforced
- 5.1.6: Seccomp profile
- 5.2.5: Run as non-root
- 5.2.8: Read-only root filesystem
- 5.3.2: Network policies default deny

## CIS Cloud — Key IaC Checks

| Provider | Check | CIS ID |
|----------|-------|--------|
| AWS | S3 block public access | 2.1.1 |
| AWS | IAM no root access keys | 1.4 |
| Azure | NSG flow logs enabled | 5.1.6 |
| Azure | RBAC instead of subscription owner | 1.24 |
| GCP | IAM primitives not used | 1.4 |

Map IaC misconfigurations to specific CIS checks for compliance reports.
