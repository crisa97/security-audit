# AWS CloudFormation Security Examples

## Case 1: S3 Bucket Public Access

### Vulnerable
```yaml
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "${AWS::StackName}-data"
      AccessControl: PublicRead
      VersioningConfiguration:
        Status: Suspended
```

### Explanation
`AccessControl: PublicRead` grants **READ access to everyone on the internet**. The bucket and all objects can be enumerated and downloaded by anyone. This is a direct violation of the AWS Foundational Security Best Practices and is flagged by AWS Security Hub and GuardDuty. It's one of the most common findings in cloud breaches.

### Exploitation
```bash
# Anyone can list and download objects:
aws s3 ls s3://stackname-data --no-sign-request
aws s3 cp s3://stackname-data/backup.zip . --no-sign-request
```

### Fixed
```yaml
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  KMSKey:
    Type: AWS::KMS::Key
    Properties:
      Description: "Key for S3 bucket encryption"
      Enabled: true
      EnableKeyRotation: true
      KeyPolicy:
        Version: "2012-10-17"
        Statement:
          - Sid: "Enable IAM User Permissions"
            Effect: Allow
            Principal:
              AWS: !Sub "arn:aws:iam::${AWS::AccountId}:root"
            Action: "kms:*"
            Resource: "*"

  DataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "${AWS::StackName}-data"
      AccessControl: Private
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: aws:kms
              KMSMasterKeyID: !Ref KMSKey
      VersioningConfiguration:
        Status: Enabled
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true

  DataBucketPublicAccessBlock:
    Type: AWS::S3::BucketPublicAccessBlock
    Properties:
      Bucket: !Ref DataBucket
      BlockPublicAcls: true
      BlockPublicPolicy: true
      IgnorePublicAcls: true
      RestrictPublicBuckets: true

  BucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref DataBucket
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Sid: "EnforceTLS"
            Effect: Deny
            Principal: "*"
            Action: "s3:*"
            Resource:
              - !Sub "${DataBucket.Arn}"
              - !Sub "${DataBucket.Arn}/*"
            Condition:
              Bool:
                aws:SecureTransport: "false"
```

---

## Case 2: EC2 Security Group Open to All

### Vulnerable
```yaml
Resources:
  WebSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: "Security group for web servers"
      VpcId: !Ref VPC
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
        - IpProtocol: tcp
          FromPort: 3389
          ToPort: 3389
          CidrIp: 0.0.0.0/0
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
```

### Explanation
Opening SSH (22), RDP (3389), or any management port to `0.0.0.0/0` exposes servers to **unrestricted brute-force attacks** from the entire internet. Within minutes of deployment, automated scanners will attempt credential stuffing, vulnerability exploitation, and SSH key brute-forcing.

### Fixed
```yaml
Resources:
  AdminSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: "Administrative access SG"
      VpcId: !Ref VPC

  AdminSSH:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      GroupId: !Ref AdminSecurityGroup
      IpProtocol: tcp
      FromPort: 22
      ToPort: 22
      CidrIp: !Ref AdminCIDR  # Parameter with corporate VPN CIDR

  VPNOnly:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      GroupId: !Ref AdminSecurityGroup
      IpProtocol: tcp
      FromPort: 443
      ToPort: 443
      CidrIp: !Ref VPCCIDR  # Internal VPC CIDR only

  WebSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: "Web server SG"
      VpcId: !Ref VPC
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp: 0.0.0.0/0

  # ALB-only access pattern:
  AppToDB:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      GroupId: !Ref DBSecurityGroup
      IpProtocol: tcp
      FromPort: 5432
      ToPort: 5432
      SourceSecurityGroupId: !Ref AppSecurityGroup  # ✅ SG reference, not CIDR

Parameters:
  AdminCIDR:
    Type: String
    Description: "Corporate VPN CIDR (e.g., 203.0.113.0/24)"
    AllowedPattern: "^([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}$"
    ConstraintDescription: "Must be a valid CIDR notation"
```

---

## Case 3: IAM Policy With Wildcard

### Vulnerable
```yaml
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              Service: ec2.amazonaws.com
            Action: sts:AssumeRole

  AppPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: "app-full-access"
      Roles:
        - !Ref AppRole
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
```

### Explanation
This IAM policy grants **full administrative access** to the AWS account to any EC2 instance that assumes this role. If the instance is compromised (e.g., SSRF, RCE, stolen instance metadata credentials), the attacker can:
- Delete CloudTrail logs (cover tracks)
- Create new admin users
- Launch cryptomining instances in all regions
- Read and exfiltrate data from S3, RDS, DynamoDB
- Delete the entire account's resources

### Fixed
```yaml
Resources:
  AppInstanceProfile:
    Type: AWS::IAM::InstanceProfile
    Properties:
      Roles:
        - !Ref AppRole

  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              Service: ec2.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AmazonEC2RoleforSSM  # Session Manager

  AppPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: "app-restricted-policy"
      Roles:
        - !Ref AppRole
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action:
              - "s3:GetObject"
              - "s3:PutObject"
            Resource:
              - !Sub "${AppBucket.Arn}/*"
          - Effect: Allow
            Action:
              - "dynamodb:GetItem"
              - "dynamodb:PutItem"
              - "dynamodb:UpdateItem"
              - "dynamodb:Query"
            Resource: !Sub "${Table.Arn}"
          - Effect: Deny
            Action:
              - "iam:*"
              - "organizations:*"
              - "cloudtrail:DeleteTrail"
              - "cloudtrail:StopLogging"
              - "s3:DeleteBucket"
              - "ec2:RunInstances"
            Resource: "*"
```

---

## Case 4: Unencrypted RDS

### Vulnerable
```yaml
Resources:
  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      EngineVersion: "14.3"
      DBInstanceClass: db.r5.large
      AllocatedStorage: 100
      StorageEncrypted: false
      MultiAZ: false
      BackupRetentionPeriod: 0
      DeletionProtection: false
      MasterUsername: admin
      MasterUserPassword: !Ref DBPassword
      VPCSecurityGroups:
        - !Ref DBSecurityGroup
      DBSubnetGroupName: !Ref DBSubnetGroup
```

### Explanation
Unencrypted RDS means all data at rest — including PII, financial data, credentials — is stored in plaintext. If an attacker gains access to:
- Automated snapshots
- Manual snapshots
- Read replicas
- Physical disk access (AWS facility breach)

They can read all data without needing any encryption keys. `StorageEncrypted: false` is a **critical** finding in PCI-DSS, HIPAA, SOC2, and GDPR audits.

### Fixed
```yaml
Resources:
  RDSKMSKey:
    Type: AWS::KMS::Key
    Properties:
      Description: "KMS key for RDS encryption"
      Enabled: true
      EnableKeyRotation: true
      KeyPolicy:
        Version: "2012-10-17"
        Statement:
          - Sid: "Enable IAM User Permissions"
            Effect: Allow
            Principal:
              AWS: !Sub "arn:aws:iam::${AWS::AccountId}:root"
            Action: "kms:*"
            Resource: "*"

  DBSubnetGroup:
    Type: AWS::RDS::DBSubnetGroup
    Properties:
      DBSubnetGroupDescription: "Private DB subnet group"
      SubnetIds:
        - !Ref PrivateSubnetA
        - !Ref PrivateSubnetB

  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      EngineVersion: "14.3"
      DBInstanceClass: db.r5.large
      AllocatedStorage: 100
      StorageType: gp3
      StorageEncrypted: true
      KmsKeyId: !Ref RDSKMSKey
      MultiAZ: true
      BackupRetentionPeriod: 30
      BackupWindow: "03:00-04:00"
      PreferredMaintenanceWindow: "sun:04:00-sun:05:00"
      DeletionProtection: true
      DeleteAutomatedBackups: false
      CopyTagsToSnapshot: true
      EnablePerformanceInsights: true
      PerformanceInsightsKMSKeyId: !Ref RDSKMSKey
      EnableCloudwatchLogsExports:
        - postgresql
        - upgrade
      MasterUsername: !Sub "{{resolve:ssm:/prod/db/username:1}}"
      MasterUserPassword: !Sub "{{resolve:ssm:/prod/db/password:1}}"
      VPCSecurityGroups:
        - !Ref DBSecurityGroup
      DBSubnetGroupName: !Ref DBSubnetGroup
      Tags:
        - Key: Environment
          Value: production
        - Key: Compliance
          Value: SOC2
```

---

## Case 5: Password in CloudFormation Parameter

### Vulnerable
```yaml
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DBPassword:
    Type: String
    Default: "SuperSecret123!"
    Description: "Database admin password"

  APIKey:
    Type: String
    Default: "sk-live-abcdef123456"
    Description: "API key for external service"

Resources:
  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      MasterUsername: admin
      MasterUserPassword: !Ref DBPassword
```

### Explanation
Parameters with `Default` values are visible in **plaintext** in:
1. The CloudFormation template (likely in version control)
2. The CloudFormation console
3. AWS CloudTrail logs
4. Any CI/CD logs that reference the template
5. AWS Systems Manager Parameter Store history (if ever stored there)

Anyone with `DescribeStack` permission can view the parameter values.

### Fixed
```yaml
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DBPassword:
    Type: AWS::SSM::Parameter::Value<AWS::SSM::Parameter::SecureString>
    Description: "Database admin password from SSM Parameter Store"
    NoEcho: true

  APIKey:
    Type: AWS::SSM::Parameter::Value<AWS::SSM::Parameter::SecureString>
    Description: "API key from SSM Parameter Store"
    NoEcho: true

  Environment:
    Type: String
    AllowedValues:
      - dev
      - staging
      - production
    Default: production

Resources:
  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      EngineVersion: "14.3"
      DBInstanceClass: !If
        - IsProduction
        - db.r5.large
        - db.t3.medium
      MasterUsername: !Sub "{{resolve:ssm:/${Environment}/db/username:1}}"
      MasterUserPassword: !Ref DBPassword  # ✅ From SSM, not hardcoded
      StorageEncrypted: true
      DeletionProtection: !If [IsProduction, true, false]

Conditions:
  IsProduction: !Equals [!Ref Environment, "production"]

# Use AWS Secrets Manager for secrets:
# 1. Create secret: aws secretsmanager create-secret --name /prod/db/password --secret-string "..."
# 2. Reference in template:
#    MasterUserPassword: !Sub "{{resolve:secretsmanager:/prod/db/password:SecretString:password}}"
```

For additional protection, use dynamic references:
```yaml
# Dynamic Reference Patterns:
# SSM: {{resolve:ssm:/path/to/parameter:version}}
# SSM Secure: {{resolve:ssm-secure:/path/to/parameter:version}}
# Secrets Manager: {{resolve:secretsmanager:secret-id:json-key:version-stage:version-id}}

Parameters:
  DBConnectionString:
    Type: AWS::SSM::Parameter::Value<AWS::SSM::Parameter::SecureString>
    NoEcho: true
    Description: "Full DB connection string from Secrets Manager"

Conditions:
  UseSecureParameters:
    !Not [!Equals [!Ref Environment, "dev"]]

Resources:
  ServerlessFunction:
    Type: AWS::Lambda::Function
    Properties:
      Environment:
        Variables:
          DB_CONNECTION: !If
            - UseSecureParameters
            - !Ref DBConnectionString
            - "postgres://dev:devpassword@localhost:5432/devdb"
```
