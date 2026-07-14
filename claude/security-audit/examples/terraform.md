# Terraform / IaC Security Examples

## Case 1: Publicly Accessible S3 Bucket

### Vulnerable
```hcl
resource "aws_s3_bucket" "data" {
  bucket = "company-sensitive-data"
  acl    = "public-read"
}

resource "aws_s3_bucket_object" "file" {
  bucket = aws_s3_bucket.data.id
  key    = "customers.csv"
  source = "customers.csv"
}
```

### Explanation
An S3 bucket with `public-read` ACL allows **any unauthenticated user** to list and download objects. This is the most common cause of cloud data breaches. Even if the objects are not publicly listed, their URLs are predictable (`https://<bucket>.s3.amazonaws.com/<key>`) once the key name is known.

### Exploitation
```bash
# Anyone can enumerate and download:
curl https://company-sensitive-data.s3.amazonaws.com/customers.csv
curl https://company-sensitive-data.s3.amazonaws.com/     # returns XML listing if enabled
```

### Fixed
```hcl
resource "aws_s3_bucket" "data" {
  bucket = "company-sensitive-data"
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "block" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "encrypt" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "versioning" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}
```

---

## Case 2: Overly Permissive IAM Policy

### Vulnerable
```hcl
resource "aws_iam_policy" "app_policy" {
  name = "app-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "attach" {
  role       = aws_iam_role.app_role.name
  policy_arn = aws_iam_policy.app_policy.arn
}
```

### Explanation
A policy with `Action: "*"` and `Resource: "*"` grants **full administrative access** to the AWS account. If the role is compromised (e.g., through an application vulnerability or leaked credentials), an attacker can delete all resources, launch cryptominers, exfiltrate data from any service, or create new admin users.

### Fixed
```hcl
resource "aws_iam_policy" "app_policy" {
  name = "app-restricted-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:ListBucket"
        ]
        Resource = [
          "arn:aws:s3:::company-data",
          "arn:aws:s3:::company-data/*"
        ]
      },
      {
        Effect   = "Allow"
        Action   = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:Query"
        ]
        Resource = "arn:aws:dynamodb:us-east-1:123456789012:table/app-table"
      },
      {
        Effect   = "Deny"
        Action   = [
          "iam:*",
          "organizations:*",
          "kms:Delete*",
          "kms:ScheduleKeyDeletion"
        ]
        Resource = "*"
      }
    ]
  })
}
```

---

## Case 3: Security Group Open to World

### Vulnerable
```hcl
resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "Security group for web servers"
  vpc_id      = aws_vpc.main.id
}

resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}

resource "aws_security_group_rule" "http" {
  type              = "ingress"
  from_port         = 3000
  to_port           = 3000
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}
```

### Explanation
Opening SSH (port 22) to `0.0.0.0/0` exposes the instance to **continuous brute-force attacks** from botnets worldwide. Within hours of deployment, the instance will be targeted by automated scanners. Internal services (port 3000) should never be exposed to the internet.

### Fixed
```hcl
resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["203.0.113.0/24"]  # Corporate VPN CIDR
  security_group_id = aws_security_group.web.id
}

resource "aws_security_group_rule" "http" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}

resource "aws_security_group_rule" "app_internal" {
  type                     = "ingress"
  from_port                = 3000
  to_port                  = 3000
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.load_balancer.id
  security_group_id        = aws_security_group.web.id
}
```

---

## Case 4: Unencrypted RDS Instance

### Vulnerable
```hcl
resource "aws_db_instance" "prod" {
  identifier        = "prod-db"
  engine            = "postgres"
  engine_version    = "14"
  instance_class    = "db.r5.large"
  allocated_storage = 100
  storage_encrypted = false
  skip_final_snapshot = true
}
```

### Explanation
When `storage_encrypted = false`, all data at rest — including customer PII, financial records, and credentials — is stored in **plaintext** on the underlying disk volumes. If an attacker gains access to the physical hardware, AWS snapshot exports, or a backup, they can read all data without needing decryption keys.

### Fixed
```hcl
resource "aws_kms_key" "rds" {
  description             = "KMS key for RDS encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_db_instance" "prod" {
  identifier             = "prod-db"
  engine                 = "postgres"
  engine_version         = "14"
  instance_class         = "db.r5.large"
  allocated_storage      = 100
  storage_encrypted      = true
  kms_key_id             = aws_kms_key.rds.arn
  backup_retention_period = 30
  deletion_protection    = true
  skip_final_snapshot    = false
  
  enabled_cloudwatch_logs_exports = ["postgresql"]
  
  vpc_security_group_ids = [aws_security_group.rds.id]
  db_subnet_group_name   = aws_db_subnet_group.private.name
}
```

---

## Case 5: Hardcoded Secrets in Variables

### Vulnerable
```hcl
# terraform.tfvars
db_password = "SuperSecret123!"
api_key     = "sk-live-abcdef123456"
```

```hcl
# main.tf
variable "db_password" {
  type = string
}

variable "api_key" {
  type = string
}

resource "aws_db_instance" "app" {
  username = "admin"
  password = var.db_password  # ❌ Written to state file in plaintext
}
```

### Explanation
Hardcoded secrets end up in **three places**: the `.tfvars` file (likely committed to git), the Terraform state file (stored in S3/backend), and the resource configuration. Once a secret is in git history, it exists forever. The Terraform state file stores all values in **plaintext**, including variables marked as `sensitive`.

### Fixed
```hcl
# main.tf
variable "db_password" {
  type      = string
  sensitive = true
  # ❌ No default — must be provided at runtime
}

# Use AWS Secrets Manager:
data "aws_secretsmanager_secret_version" "db_password" {
  secret_id = "prod/db/password"
}

resource "aws_db_instance" "app" {
  username = "admin"
  password = data.aws_secretsmanager_secret_version.db_password.secret_string
}
```

```hcl
# terraform.tfvars (NOT committed — added to .gitignore)
# db_password is not here; it's in Secrets Manager

# For local development, use environment variable:
# export TF_VAR_db_password=$(aws secretsmanager get-secret-value --secret-id prod/db/password --query SecretString --output text)
```

```hcl
# locals.tf — safer pattern with AWS SSM Parameter Store
data "aws_ssm_parameter" "db_password" {
  name = "/prod/db/password"
}

locals {
  db_config = {
    host     = aws_db_instance.app.address
    port     = aws_db_instance.app.port
    database = aws_db_instance.app.name
    username = aws_db_instance.app.username
    password = data.aws_ssm_parameter.db_password.value
  }
}
```
