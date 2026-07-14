# NIST SP 800-Series Reference for Application Security

## Key Publications

| Publication | Title | Relevance |
|-------------|-------|-----------|
| SP 800-53 Rev. 5 | Security and Privacy Controls | Control catalog for FedRAMP, FISMA |
| SP 800-63B | Digital Identity Guidelines — Auth | Password policies, MFA requirements |
| SP 800-115 | Technical Guide to Security Testing | Assessment methodology, pentesting |
| SP 800-190 | Application Container Security Guide | Container image, runtime, orchestration |
| SP 800-204 | Secure SW Development Framework | SSDF practices mapped to code review |
| SP 800-213 | IoT Device Security Guidance | IoT device security requirements |
| SP 800-218 | SSDF v1.1 | Secure Software Development Framework |

## NIST SP 800-53 Control Families for Code Audit

| Family | ID | Example Controls |
|--------|----|------------------|
| Access Control | AC | AC-2 (account mgmt), AC-3 (enforcement), AC-6 (least privilege) |
| Audit & Accountability | AU | AU-2 (events), AU-3 (content), AU-12 (generation) |
| Identification & Auth | IA | IA-2 (MFA), IA-5 (authenticator mgmt), IA-8 (non-person) |
| System & Comm Protection | SC | SC-8 (transmission confidentiality), SC-13 (crypto) |
| System & Info Integrity | SI | SI-7 (software integrity), SI-10 (input validation) |

## NIST SP 800-218 (SSDF) Practices

| Practice | Description |
|----------|-------------|
| PS | Prepare the organization (training, tooling) |
| PW | Protect the software (supply chain, integrity) |
| RV | Review and verify (code review, testing) |
| SR | Respond to incidents (patch, update) |

## Mapping Findings to NIST Controls

1. Identify the control family based on finding type (e.g., SQLi → SI-10)
2. Find the specific control that addresses the gap
3. Reference the control ID in the finding report
4. Example: No input validation → SI-10 (Information Input Validation)
5. Example: Hardcoded secrets → IA-5 (Authenticator Management)
6. Example: Missing TLS → SC-8 (Transmission Confidentiality)

NIST mapping is essential for FedRAMP, FISMA, and US government compliance.
