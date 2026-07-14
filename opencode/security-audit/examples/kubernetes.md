# Kubernetes Security Examples

## Case 1: Privileged Container

### Vulnerable
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: vulnerable-app
spec:
  containers:
  - name: app
    image: myapp:latest
    securityContext:
      privileged: true
      runAsUser: 0
      capabilities:
        add: ["SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"]
```

### Explanation
A **privileged container** has all capabilities of the host kernel, can access all host devices, and can essentially do anything the host can do. This bypasses all container isolation mechanisms including namespaces, cgroups, seccomp, and AppArmor. An attacker who compromises the application gains **full root access to the host node**.

### Exploitation
```bash
# Inside a privileged container:
cat /proc/1/cgroup          # Check if in host cgroup
nsenter --target 1 --mount --uts --ipc --pid /bin/bash  # Escape to host
mount /dev/sda1 /mnt/host   # Mount host filesystem
chroot /mnt/host            # Full host access
kubectl get secrets -n kube-system  # Access cluster secrets
```

### Fixed
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hardened-app
  annotations:
    seccomp.security.alpha.kubernetes.io/pod: "runtime/default"
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 3000
    fsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: myapp:1.2.3
    securityContext:
      privileged: false
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
        add: ["NET_BIND_SERVICE"]
      seccompProfile:
        type: RuntimeDefault
      procMount: Default
    resources:
      requests:
        memory: "256Mi"
        cpu: "250m"
      limits:
        memory: "512Mi"
        cpu: "500m"
```

---

## Case 2: Overly Permissive RBAC

### Vulnerable
```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: app-cluster-admin
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: app-cluster-admin-binding
subjects:
- kind: ServiceAccount
  name: app-service-account
  namespace: default
roleRef:
  kind: ClusterRole
  name: app-cluster-admin
  apiGroup: rbac.authorization.k8s.io
```

### Explanation
A service account with wildcard permissions (`*` on `*` on `*`) has **cluster-admin** access. If the application is compromised, the attacker can:
- Read all secrets in every namespace
- Create new pods (including privileged ones)
- Delete cluster resources
- Create backdoor service accounts
- Exfiltrate the entire cluster state

### Fixed
```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role  # ✅ Namespace-scoped, not ClusterRole
metadata:
  name: app-role
  namespace: default
rules:
- apiGroups: [""]
  resources: ["pods", "services"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["get", "list", "watch"]
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get"]  # Only if absolutely necessary
  resourceNames:
  - "app-api-key"  # Restrict to specific secrets
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-role-binding
  namespace: default
subjects:
- kind: ServiceAccount
  name: app-service-account
  namespace: default
roleRef:
  kind: Role
  name: app-role
  apiGroup: rbac.authorization.k8s.io
```

---

## Case 3: No Network Policy

### Vulnerable
```yaml
# ❌ No NetworkPolicy defined — default behavior: ALL traffic allowed
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-service
spec:
  replicas: 3
  selector:
    matchLabels:
      app: payment
  template:
    metadata:
      labels:
        app: payment
    spec:
      containers:
      - name: payment
        image: payment:latest
        ports:
        - containerPort: 8080
```

### Explanation
By default, Kubernetes allows **all ingress and egress traffic** between pods. If an attacker compromises the `payment-service` pod, they can:
- Scan the entire cluster network (10.0.0.0/8)
- Connect to databases that should only accept traffic from specific pods
- Exfiltrate data to external IPs
- Communicate with the Kubernetes API server

### Fixed
```yaml
---
# Default-deny ingress and egress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
---
# Allow frontend → payment
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-payment
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: payment
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - port: 8080
      protocol: TCP
---
# Allow payment → database
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-payment-to-db
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: payment
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: postgres
    ports:
    - port: 5432
      protocol: TCP
  - to:
    - ipBlock:
        cidr: 10.0.0.0/8  # Cluster-internal only
        except:
        - 10.0.0.0/16
---
# Allow DNS
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
    ports:
    - port: 53
      protocol: UDP
    - port: 53
      protocol: TCP
```

---

## Case 4: Secrets in Environment Variables

### Vulnerable
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
      - name: app
        image: myapp:latest
        env:
        - name: DB_PASSWORD
          value: "SuperSecret123!"
        - name: API_KEY
          value: "sk-live-abcdef123456"
        - name: DB_CONNECTION_STRING
          value: "postgres://admin:SuperSecret123!@db-host:5432/prod"
```

### Explanation
Secrets in environment variables are visible in **plaintext** in:
1. The pod YAML manifest (committed to git)
2. `kubectl describe pod`
3. `/proc/<pid>/environ` inside the container
4. Cluster audit logs
5. Any monitoring or logging system that captures env vars

### Fixed
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: app-secrets
type: Opaque
stringData:
  # In production, use SealedSecrets, External Secrets Operator, or Vault
  db-password: "SuperSecret123!"  # ❌ Still in manifest; use encryption at rest
  api-key: "sk-live-..."
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
      - name: app
        image: myapp:1.2.3
        env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef:
              name: app-secrets
              key: db-password
        - name: API_KEY
          valueFrom:
            secretKeyRef:
              name: app-secrets
              key: api-key
        # ✅ Mount sensitive config as a volume instead
        volumeMounts:
        - name: secrets
          mountPath: "/etc/secrets"
          readOnly: true
      volumes:
      - name: secrets
        secret:
          secretName: app-secrets
          defaultMode: 0400
      # ✅ Enable encryption at rest
      # kubectl create encryptionconfig.yaml
```

For production, use external secret management:
```yaml
# Using External Secrets Operator
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app-secrets
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: aws-secretsmanager
    kind: ClusterSecretStore
  target:
    name: app-secrets
    creationPolicy: Owner
  data:
  - secretKey: db-password
    remoteRef:
      key: /prod/db/password
```

---

## Case 5: No Resource Limits

### Vulnerable
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vulnerable-app
spec:
  replicas: 3
  template:
    spec:
      containers:
      - name: app
        image: myapp:latest
        # ❌ No resources.requests or resources.limits
        env:
        - name: NODE_ENV
          value: "production"
```

### Explanation
Without resource limits, a single pod (or a compromised container running a cryptominer) can **consume all CPU and memory** on the node, causing:
- Denial of service for all other pods on the node
- Node instability and potential kubelet OOM kills
- Unpredictable quality of service (QoS class is `BestEffort`)
- No ability for the scheduler to make informed placement decisions

### Fixed
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-app
spec:
  replicas: 3
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 1
      maxSurge: 1
  template:
    metadata:
      labels:
        app: hardened-app
    spec:
      containers:
      - name: app
        image: myapp:1.2.3
        resources:
          requests:
            memory: "256Mi"
            cpu: "250m"
          limits:
            memory: "512Mi"
            cpu: "500m"
        env:
        - name: NODE_ENV
          value: "production"
        - name: NODE_OPTIONS
          value: "--max-old-space-size=384"
---
# ✅ LimitRange enforces defaults for the namespace
apiVersion: v1
kind: LimitRange
metadata:
  name: namespace-limits
  namespace: default
spec:
  limits:
  - default:
      cpu: "500m"
      memory: "512Mi"
    defaultRequest:
      cpu: "250m"
      memory: "256Mi"
    max:
      cpu: "2"
      memory: "2Gi"
    min:
      cpu: "50m"
      memory: "64Mi"
    type: Container
---
# ✅ ResourceQuota prevents namespace-wide exhaustion
apiVersion: v1
kind: ResourceQuota
metadata:
  name: namespace-quota
  namespace: default
spec:
  hard:
    requests.cpu: "10"
    requests.memory: "20Gi"
    limits.cpu: "20"
    limits.memory: "40Gi"
    persistentvolumeclaims: "10"
    pods: "50"
    count/secrets: "20"
```
