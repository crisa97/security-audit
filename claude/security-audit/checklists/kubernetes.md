# Kubernetes Security Checklist

## Objective
Assess Kubernetes manifests, Helm charts, Kustomize overlays, and cluster configuration against security best practices for pod security, network policies, RBAC, and secrets management.

## Scope
Deployment manifests, StatefulSets, DaemonSets, Services, Ingresses, NetworkPolicies, RBAC resources (Roles, ClusterRoles, RoleBindings, ServiceAccounts), PodSecurityPolicies/PodSecurityAdmission, Helm charts, Kustomize configurations.

## Methodology

1. Review pod security contexts and container configurations
2. Analyze RBAC bindings for over-privileged principals
3. Evaluate network segmentation via NetworkPolicies
4. Check secrets management (native secrets vs. external vault)
5. Review admission controller configuration

## Checks

### Pod Security
- [ ] Pod Security Standards (Baseline / Restricted) enforced via admission
- [ ] `securityContext` at pod and container level defined
- [ ] `runAsNonRoot: true`
- [ ] `runAsUser` set to non-zero value
- [ ] `readOnlyRootFilesystem: true`
- [ ] `privileged: false`
- [ ] Capabilities dropped: `ALL` with only needed adds
- [ ] `allowPrivilegeEscalation: false`
- [ ] `seccompProfile: RuntimeDefault` or `Localhost`

### RBAC
- [ ] No cluster-admin bindings for regular service accounts
- [ ] Least privilege: specific verbs on specific resources
- [ ] No wildcard (`*`) verbs or resources in Roles
- [ ] `automountServiceAccountToken: false` on pods not needing API access
- [ ] ServiceAccount per application (not default)
- [ ] TokenRequest API used with bound tokens
- [ ] SubjectAccessReview used for fine-grained authorization

### Network Policies
- [ ] Default deny-all NetworkPolicy exists
- [ ] Explicit allow rules for required traffic
- [ ] Ingress and Egress policies defined
- [ ] Policies not using `ipBlock: 0.0.0.0/0` (except for external access)
- [ ] Namespace isolation enforced

### Secrets Management
- [ ] Secrets not stored in plaintext in manifests
- [ ] External secrets operator / vault / sealed secrets used
- [ ] etcd encryption at rest enabled
- [ ] RBAC limiting secret access
- [ ] No secrets in environment variables (use volume mounts)

### Ingress / Egress
- [ ] Ingress with TLS configured (no plain HTTP)
- [ ] TLS certificates valid and automated (cert-manager)
- [ ] Ingress annotations for size limits, rate limiting, CORS
- [ ] Egress traffic restricted (no unfettered internet access)

### Resource Policies
- [ ] Resource requests and limits set on all containers
- [ ] LimitRange and ResourceQuota defined
- [ ] PriorityClass for critical workloads
- [ ] PodDisruptionBudget configured

### Admission Control
- [ ] Pod Security Admission (PSA) or OPA/Gatekeeper policies active
- [ ] Kyverno or OPA policies for security constraints
- [ ] Validating/Mutating webhooks for custom policy
- [ ] Image policy webhook for registry allowlisting

### Storage
- [ ] PV and PVC with access modes restricted
- [ ] StorageClass with encryption enabled
- [ ] VolumeSnapshots for backup
- [ ] CSI drivers with encryption support

### Helm / Kustomize
- [ ] Values files not containing secrets
- [ ] Template injection risks in Helm templates
- [ ] Chart dependencies from trusted sources
- [ ] Signed charts verified
- [ ] Kustomize secret generator uses proper encryption

### Audit & Monitoring
- [ ] Kubernetes audit logging enabled
- [ ] Audit logs monitored for suspicious activity
- [ ] Falco or similar runtime security deployed
- [ ] Kubernetes events monitored

## Evidence Required
- Deployment/StatefulSet/DaemonSet YAML definitions
- RBAC role and binding definitions
- NetworkPolicy definitions
- Helm chart values and templates
- PodSecurityPolicy / PSA configuration
- ServiceAccount definitions

## Expected Outcome
- Pod security posture assessment
- RBAC least-privilege violations
- Network segmentation gaps
- Secrets management risk rating
- Admission control coverage assessment
