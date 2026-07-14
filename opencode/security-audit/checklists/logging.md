# Logging Security Checklist

## Objective
Assess logging implementation for completeness, security (no sensitive data in logs), and auditability. Verify that logging supports incident response and forensic analysis.

## Scope
Logging framework configuration, log statements, error handlers, log aggregation, and log retention policies.

## Methodology

1. Identify log destinations, formats, and retention policies
2. Review log statements for sensitive data exposure
3. Verify audit logging coverage for security-relevant events
4. Check log injection vulnerabilities
5. Assess log monitoring and alerting capabilities

## Checks

### Log Coverage
- [ ] Authentication events logged (login success, login failure, logout, password change)
- [ ] Authorization failures logged (403 responses, permission denied errors)
- [ ] Privileged operations logged (admin actions, role changes, permission changes)
- [ ] Data access events logged for sensitive data
- [ ] Configuration changes logged
- [ ] Error events logged with stack traces (server-side)
- [ ] System events logged (startup, shutdown, health check failures)
- [ ] API calls with security relevance logged (not all API calls)

### Sensitive Data in Logs
- [ ] Passwords not logged (in any form)
- [ ] Tokens and session IDs not logged
- [ ] API keys and secrets not logged
- [ ] PII/PHI not logged (names, emails, SSNs, credit card numbers, addresses)
- [ ] Payment card data not logged (PAN, CVV, track data)
- [ ] Authentication headers not logged (Authorization, X-API-Key)
- [ ] Query parameters with sensitive data not logged
- [ ] Request/response bodies sanitized before logging
- [ ] Log masking/filtering verified for all log outputs
- [ ] Exception messages don't contain sensitive data

### Log Injection
- [ ] Log input sanitized (newlines, carriage returns stripped or escaped)
- [ ] No CRLF injection in logs (HTTP response splitting for log viewers)
- [ ] No forged log entries by injecting line breaks
- [ ] Structured logging (JSON) escaping handled properly
- [ ] Log viewer/analyzer protections (avoid XSS in log dashboards)

### Audit Trail Requirements
- [ ] Logs include: timestamp (UTC), user ID, source IP, action, resource, outcome
- [ ] Logs are tamper-proof (write-once, append-only storage)
- [ ] Logs timestamped with NTP-synchronized clocks
- [ ] Log sequence integrity (cannot delete or reorder entries)
- [ ] Logs cannot be modified by application users
- [ ] Audit logs separated from application logs
- [ ] Audit logs have their own retention policy

### Log Storage & Transmission
- [ ] Logs encrypted at rest
- [ ] Logs encrypted in transit (TLS to log aggregator)
- [ ] Log storage access controlled (not world-readable)
- [ ] Log retention policy defined and enforced
- [ ] Logs backed up for disaster recovery
- [ ] Log rotation configured (size and time-based)
- [ ] Centralized log aggregation (not just local files)

### Monitoring & Alerting
- [ ] Real-time log monitoring for security events
- [ ] Alerts on known attack patterns (SQLi attempts, brute force, path traversal)
- [ ] Alert thresholds configurable and tuned
- [ ] No-alert periods investigated (log gaps)
- [ ] Escalation procedures defined for alerts

### Compliance
- [ ] Log retention meets regulatory requirements (PCI DSS: 1 year, SOC2: variable)
- [ ] Logs accessible for e-discovery
- [ ] Time synchronization (NTP) verified for log timestamps
- [ ] User access to logs audited
- [ ] Log destruction procedures comply with data retention policies

## Evidence Required
- Logging framework configuration
- Log statements across the codebase
- Log aggregation and storage configuration
- Log retention policies
- Audit log access controls
- Alerting rules for security events

## Expected Outcome
- Log coverage assessment (what's missing)
- Sensitive data exposure in logs
- Log injection vulnerability identification
- Audit trail completeness
- Log storage and retention compliance
- SIEM and alerting effectiveness
