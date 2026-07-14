# Attack Surface Rule

## Purpose
Systematically enumerate every entry point, interface, and resource that an attacker could interact with. Understanding the attack surface is prerequisite to all other analysis — you cannot protect what you cannot see.

## Attack Surface Dimensions

### Dimension 1: Network Attack Surface

#### HTTP Endpoints
Map all routes from:
- Route/controller definitions (`routes/`, `controllers/`, router files)
- Framework decorators (`@Get`, `@Post`, `@RequestMapping`, `@route`)
- OpenAPI/Swagger specifications
- GraphQL schema definitions
- gRPC service definitions

For each endpoint, document:
- HTTP method (GET, POST, PUT, DELETE, PATCH, OPTIONS)
- Path template (including path parameters)
- Query parameters (names, types, required/optional)
- Request body schema (if applicable)
- Authentication required? (and which auth type)
- Authorization required? (and which role/permission)
- Rate limited? (and limit value)

#### Non-HTTP Services
- WebSocket endpoints
- gRPC services and methods
- Message queue consumers (topics/queues/subscriptions)
- UDP/TCP listeners
- SSH/management interfaces
- Database ports (if exposed)
- Cache ports (if exposed)

#### Third-Party Integrations
- Outbound webhooks (receiving data)
- Inbound webhooks (receiving data from external services)
- OAuth redirect URIs
- SSO/SAML endpoints
- API client integrations
- Payment gateway integrations
- Email/SMS inbound handlers

### Dimension 2: Application Attack Surface

#### Authentication Interfaces
- Login forms (username + password)
- Social login (OAuth, OIDC)
- SSO/SAML
- MFA enrollment and verification
- Password reset
- Account registration
- API key authentication
- Token refresh endpoints

#### File Processing
- File upload endpoints
- File download endpoints
- File parsing (CSV, Excel, XML, JSON, PDF)
- Image processing (resize, thumbnail, filter)
- Archive processing (ZIP, tar, gzip, 7z)
- Document conversion

#### Data Input Surfaces
- Search functionality
- Comment/feedback forms
- Profile/account update forms
- Configuration/settings forms
- Import/export functionality
- Batch operations
- WYSIWYG editors
- Rich text fields

#### State-Modifying Operations
- Create/Update/Delete operations
- State transitions (approve, reject, cancel, refund)
- Workflow actions
- Admin operations
- Debug/test endpoints
- Cache invalidation

### Dimension 3: Infrastructure Attack Surface

#### CI/CD Pipeline
- Build triggers (push, PR, tag, schedule)
- Artifact repositories
- Deployment environments
- Infrastructure provisioning pipelines
- Test environments
- Secrets management in CI/CD

#### Cloud Resources
- S3 buckets / Blob storage / Cloud Storage
- Lambda functions / Cloud Functions / Azure Functions
- API Gateways
- Load balancers
- CDN configurations
- DNS records
- Managed databases
- Container registries

#### Operational Interfaces
- Cloud provider consoles
- Kubernetes API server
- Container runtime
- Monitoring dashboards (Grafana, Kibana)
- Log management consoles
- Database admin panels
- SSH bastion hosts
- VPN endpoints

### Dimension 4: Human Attack Surface

#### Code Collaboration
- Repository access (read/write/admin)
- Branch protection rules
- Code review process
- Contributor vetting
- Third-party PRs

#### Operational Access
- Deployment approvals
- Infrastructure access (who can SSH? who can kubectl?)
- Database access
- Secret/certificate management access
- Admin console access

#### Vendor/Third-Party
- SaaS integrations (Slack, Jira, GitHub, Datadog, PagerDuty)
- OAuth app permissions
- Service account permissions
- Vendor access to systems

## Attack Surface Enumeration Process

### Step 1: Automatic Discovery
Scan the codebase for:

```yaml
route_patterns:
  - "@(Get|Post|Put|Delete|Patch)('path')"  # Java/JAX-RS
  - "@(GetMapping|PostMapping|RequestMapping)"  # Spring
  - "router.(get|post|put|delete)('path')"  # Express/Koa/Fastify
  - "app.(get|post|put|delete)('path')"  # Flask/FastAPI
  - "Route::(get|post|put|delete)"  # Laravel
  - "def (get|post|put|delete)('/path')"  # Sinatra/Rails routes
  - "urlpatterns"  # Django
  - "endpoints.Map("  # ASP.NET

message_queue_patterns:
  - "channel.consume"  # RabbitMQ
  - "consumer.subscribe"  # Kafka
  - "message.receive"  # Azure Service Bus
  - "pubsub.subscribe"  # GCP Pub/Sub

websocket_patterns:
  - "io.on('connection')"  # Socket.IO
  - "WebSocketHandler"  # Python websockets
  - "@OnWebSocketMessage"  # Java/Spring
  - "WebSocketHandler"  # Go/gorilla
```

### Step 2: Manual Verification
For each discovered surface point:
1. Is it intended to be exposed? (check docs, comments)
2. Is it properly secured? (auth, authorization, rate limiting)
3. Is there any additional surface not covered by patterns?
4. Are there debug/staging endpoints accidentally exposed?

### Step 3: Risk Classification

| Category | Description | Security Priority |
|----------|-------------|-------------------|
| Public API | Accessible from internet without auth | HIGHEST |
| Authenticated API | Requires authentication | HIGH |
| Admin API | Requires admin privileges | MEDIUM |
| Internal Service | Service mesh internal | MEDIUM |
| Private API | Not exposed (internal use only) | LOW |
| Debug/Dev | Development only | HIGH (if exposed in prod) |

## Attack Surface Management

### Reduction Strategies
For each surface point, consider:
1. Can it be removed? (is the functionality needed?)
2. Can it be hidden? (firewall, VPN, private network)
3. Can it be hardened? (auth, rate limiting, monitoring)
4. Can it be delegated? (API gateway, WAF, CDN)

### Monitoring Requirements
For each surface point, determine monitoring:
- Log all access attempts (success and failure)
- Alert on unusual patterns (high error rate, new user agents)
- Audit trail for state-changing operations

## Reasoning Template

```
SURFACE TYPE: [Network / Application / Infrastructure / Human]
ENTRY POINT: [URL, path, endpoint, interface]
AUTHENTICATION: [Required/Optional/None]
AUTHORIZATION: [Role/Permission check]
RATE LIMITED: [Yes/No — limit value]
DATA RECEIVED: [List of parameters]
DATA EXPOSED: [Sensitive data in response]
RISK LEVEL: [Critical/High/Medium/Low]
MITIGATION: [Recommendation]
```

## Default Stance

**Every discovered surface point is a potential vulnerability until proven otherwise.** Claude must enumerate ALL surfaces, not just the obvious HTTP endpoints. The attack surface is:
- Every function that receives external data
- Every endpoint that returns data
- Every integration point with external systems
- Every configuration that changes behavior based on external input
- Every dependency that could introduce new surfaces
