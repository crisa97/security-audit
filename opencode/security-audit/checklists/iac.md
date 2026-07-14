# Infrastructure as Code (IaC) Security Checklist

## Objective
Assess IaC configurations (Terraform, CloudFormation, Pulumi, Ansible) for security misconfigurations, hardcoded secrets, overly permissive access, and compliance violations.

## Scope
`.tf`, `.tfvars`, `*.yaml`/`*.yml` (CloudFormation, Ansible), `Pulumi.*.yaml`, Ansible playbooks/roles, Terraform modules, and Terragrunt configurations.

## Methodology

1. Parse IaC resource blocks to identify all provisioned services
2. For each resource, check security-sensitive attributes
3. Verify state file storage and access controls
4. Review variable passing for secret exposure
5. Check module sources for supply chain risks

## Checks

### General
- [ ] State files stored remotely (S3, Azure Storage, GCS) with encryption
- [ ] State file access restricted via IAM/ACL
- [ ] No hardcoded secrets in `.tfvars` or variable definitions
- [ ] Secrets referenced via variables and sourced from vault/secret manager
- [ ] Terraform version pinned
- [ ] Provider version pinned
- [ ] Module version pinned (not `latest` or branch name)

### Terraform Specific
- [ ] `terraform plan` output not committed to version control
- [ ] `.terraform/` directory in `.gitignore`
- [ ] Backend configured with encryption
- [ ] No use of `template_file` data source (use `templatefile()` function)
- [ ] `for_each` / `count` used over `resource` duplication
- [ ] Sensitive output values marked as `sensitive = true`
- [ ] Terraform Cloud/Enterprise workspace isolation

### CloudFormation Specific
- [ ] No hardcoded credentials in `AWS::IAM::AccessKey`
- [ ] CloudFormation stack policies prevent destructive updates
- [ ] `AWS::CloudFormation::Interface` for parameter grouping
- [ ] No secrets in `AWS::SecretsManager::Secret` or `AWS::SSM::Parameter` plaintext
- [ ] DeletionPolicy set to Retain/Delete appropriately

### Ansible Specific
- [ ] No `ansible_become_password` or SSH keys in playbooks
- [ ] `no_log: true` on tasks with sensitive data
- [ ] Vault-encrypted variables not decrypted in logs
- [ ] Role-based execution (not `remote_user: root`)

### Resource Security Attributes
- [ ] Storage buckets/blobs not publicly accessible
- [ ] Security groups / firewall rules restrictive (no 0.0.0.0/0 on admin ports)
- [ ] Database instances not publicly accessible
- [ ] Encryption at rest enabled on all storage/databases
- [ ] Encryption in transit enforced
- [ ] Backup and disaster recovery configured
- [ ] Resource tagging for compliance tracking

### IAM in IaC
- [ ] IAM policies scoped to specific resources and actions
- [ ] No `Effect: "Allow"` with `Action: "*"` and `Resource: "*"`
- [ ] Service-linked roles used where possible
- [ ] Conditions on IAM policies (IP, MFA, VPC endpoint)
- [ ] Managed policies preferred over inline

### Networking in IaC
- [ ] VPC/subnet isolation for tiers
- [ ] No `0.0.0.0/0` egress (unless explicitly needed)
- [ ] Route tables not pointing to internet gateways unnecessarily
- [ ] Network ACLs complement security groups
- [ ] VPC endpoints for AWS services instead of NAT

### Pipeline / Automation
- [ ] IaC validation in CI/CD (terraform validate, checkov, cfn-nag)
- [ ] Policy as Code (Sentinel, OPA) enforced before apply
- [ ] Approval gates for production infrastructure changes
- [ ] Drift detection configured

## Evidence Required
- Terraform/CloudFormation/Ansible source files
- State file configuration
- Provider and module definitions
- CI/CD pipeline IaC validation steps
- Backend configuration

## Expected Outcome
- Resource-level misconfiguration identification
- IAM privilege violations in IaC
- Data protection gaps
- Supply chain risks in module sources
- Compliance violations (CIS, PCI-DSS, SOC2)
