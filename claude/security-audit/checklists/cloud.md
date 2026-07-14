# Cloud Security Checklist

## Objective
Assess cloud infrastructure configuration across AWS, Azure, and GCP for misconfigurations in IAM, storage, networking, compute, and monitoring services.

## Scope
Cloud provider configurations (Terraform, CloudFormation, Pulumi, Azure ARM, Google Deployment Manager), cloud console settings, IAM policies, storage buckets, network ACLs/security groups, compute instances, managed services.

## Methodology

1. Enumerate all cloud resources and services in use
2. Review IAM policies for over-privileged roles and missing conditions
3. Check public accessibility of storage, databases, and compute
4. Verify encryption at rest and in transit
5. Review logging and monitoring configuration

## Checks

### IAM (Cross-Cloud)
- [ ] No IAM users with full admin access (`AdministratorAccess`, `*:*`, `Owner`)
- [ ] IAM policies use conditions (SourceIp, MFA, VPC endpoint)
- [ ] No `Action: "*"` on sensitive services (S3, KMS, IAM, Secrets Manager)
- [ ] No `Principal: "*"` in resource-based policies
- [ ] Cross-account access minimized and reviewed
- [ ] Service roles scoped to minimum permissions
- [ ] Temporary credentials used (STS, not long-lived access keys)
- [ ] Access keys rotated every 90 days
- [ ] Root account MFA enabled (cloud provider root user)

### AWS Specific
- [ ] S3 buckets blocked public access (unless explicitly required)
- [ ] S3 bucket policies require SSL
- [ ] Security groups: no 0.0.0.0/0 on SSH/RDP/MySQL/PostgreSQL/Redis
- [ ] EBS volumes encrypted with KMS
- [ ] RDS instances not publicly accessible
- [ ] CloudTrail enabled in all regions
- [ ] GuardDuty enabled
- [ ] VPC flow logs enabled
- [ ] Lambda functions in VPC (not internet-routed unless needed)
- [ ] Lambda function URLs require IAM auth

### Azure Specific
- [ ] Azure RBAC roles scoped at resource group or resource level
- [ ] Managed identities used instead of service principals with secrets
- [ ] Key Vault firewalls and soft-delete enabled
- [ ] Storage accounts: secure transfer required, public access blocked
- [ ] NSGs: no any-to-any on management ports
- [ ] Azure Defender enabled for subscription
- [ ] Diagnostic settings export logs to Log Analytics
- [ ] SQL Server Auditing and Advanced Data Security enabled

### GCP Specific
- [ ] IAM primitive roles (owner/editor/viewer) not used (prefer curated roles)
- [ ] Cloud Storage: uniform bucket-level access; no public buckets
- [ ] Cloud SQL: no public IP; SSL connections enforced
- [ ] VPC firewall rules: no 0.0.0.0/0 ingress
- [ ] Cloud Audit Logs enabled for admin/data access
- [ ] Service account keys not created (use workload identity federation)
- [ ] Org policies enforced (domain restricted sharing, location restrictions)

### Compute / Container
- [ ] Compute instances not publicly accessible (use load balancers)
- [ ] OS login or SSH key rotation configured
- [ ] Container registry scans for vulnerabilities
- [ ] Image signing in artifact registry
- [ ] Secret Manager used instead of environment variables

### Networking
- [ ] VPC/subnet segmentation for tiers (web, app, db)
- [ ] Private subnets for application and database tiers
- [ ] NAT gateway for outbound from private subnets
- [ ] WAF configured (CloudFront, Cloudflare, AWS WAF, Azure WAF)
- [ ] DDoS protection enabled

### Data Protection
- [ ] Encryption at rest: KMS/CMK for all storage services
- [ ] Encryption in transit: TLS everywhere, no HTTP
- [ ] Database backup encryption
- [ ] Snapshot encryption
- [ ] Data classification labels applied

### Monitoring & Incident Response
- [ ] CloudTrail/Audit Logs forwarding to SIEM
- [ ] Anomaly detection (GuardDuty, Azure Defender, Security Command Center)
- [ ] Alert rules for suspicious activities
- [ ] Incident response automation (playbooks, step functions)
- [ ] Backup validation tested

## Evidence Required
- IAM policy documents
- Bucket/container ACLs and policies
- Security group / NSG / firewall rules
- Encryption at rest configuration
- Logging and monitoring setup
- Network architecture diagrams (or inferred from configs)

## Expected Outcome
- IAM privilege assessment and least-privilege violations
- Public resource exposure identification
- Encryption coverage assessment
- Network segmentation analysis
- Monitoring gap identification
