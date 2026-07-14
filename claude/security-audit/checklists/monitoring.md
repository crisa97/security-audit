# Monitoring & Observability Security Checklist

## Objective
Assess monitoring and observability infrastructure for security gaps, alert coverage, incident detection capability, and potential misuse of monitoring data.

## Scope
Monitoring configurations (Prometheus, Datadog, New Relic, Grafana), alert rules, metrics exporters, health check endpoints, distributed tracing, dashboard definitions, and APM agents.

## Methodology

1. Map monitoring coverage across application and infrastructure
2. Review alert rules for security-relevant events
3. Check authentication and authorization on monitoring dashboards
4. Verify metric endpoints don't leak sensitive information
5. Assess incident response automation capabilities

## Checks

### Security Monitoring Coverage
- [ ] Authentication failures monitored (brute force, credential stuffing)
- [ ] Authorization failures monitored (403 storms, privilege escalation attempts)
- [ ] Injection attempts monitored (SQLi, NoSQLi, command injection patterns in logs)
- [ ] Anomalous traffic patterns monitored (unusual endpoints, methods, payload sizes)
- [ ] Secret scanning alerts monitored
- [ ] Integrity verification (file changes, config changes)
- [ ] Anomalous user behavior (unusual login times, locations, devices)
- [ ] API abuse detection (rate limit violations, unusual call patterns)

### Infrastructure Monitoring
- [ ] CPU/memory/disk anomaly detection (potential cryptomining, DoS)
- [ ] Unexpected network connections (outbound to unusual destinations)
- [ ] Certificate expiry monitoring
- [ ] Service health monitoring (unexpected downtimes)
- [ ] Container runtime anomalies (new processes, privilege escalations)
- [ ] Failed SSH/RDP attempts
- [ ] Cloud API call anomalies (unusual API calls, disabled logging)

### Metrics Exposure
- [ ] Metrics endpoints authenticated (Prometheus `/metrics`, `/health`, `/info`)
- [ ] No sensitive data in metric labels or names
- [ ] No business secrets exposed in custom metrics
- [ ] Health check endpoints return minimal information (not stack traces or software versions)
- [ ] Metrics scraper access restricted (internal network, mTLS)

### Dashboard Security
- [ ] Grafana/Kibana/Datadog dashboards authenticated
- [ ] Dashboard access controlled by role (viewer vs. editor vs. admin)
- [ ] No sensitive data displayed in dashboard panels
- [ ] Dashboard sharing restricted (no public links to sensitive data)
- [ ] API keys for dashboard data source access secured

### Alerting
- [ ] Alert fatigue managed (tuned thresholds, deduplication, grouping)
- [ ] Critical alerts have multiple notification channels (email, SMS, PagerDuty, Slack)
- [ ] No critical alerts suppressed or silenced without review
- [ ] Alert response SLAs defined and tracked
- [ ] Business hours vs. 24/7 alert routing configured
- [ ] Escalation paths defined for unacknowledged alerts

### Incident Response Integration
- [ ] Alerts trigger automated response playbooks where appropriate
- [ ] Alert enrichment (context from logs, threat intel)
- [ ] Post-incident analysis and alert refinement process
- [ ] Incident timeline reconstruction possible from monitoring data
- [ ] Runbooks linked from alerts

### Distributed Tracing
- [ ] Trace propagation headers not exposing internal architecture details
- [ ] Trace sampling doesn't miss security-relevant traces
- [ ] Trace sensitive data sanitized (no PII in span tags)
- [ ] Trace context not leaking to untrusted services
- [ ] Jaeger/Zipkin/other tracing tools authenticated

### Log Monitoring (SIEM)
- [ ] SIEM receives logs from all critical sources
- [ ] Correlation rules identify multi-step attack patterns
- [ ] Threat intelligence feeds integrated
- [ ] Baseline behavior established for anomaly detection
- [ ] SIEM scalability validated (no log loss during peak)

### Anomaly Detection
- [ ] ML-based anomaly detection if appropriate scale
- [ ] Baseline metrics established per service
- [ ] Deviation thresholds tuned per metric
- [ ] False positive rate managed
- [ ] New service/endpoint baselines auto-established

## Evidence Required
- Monitoring configuration files
- Alert rule definitions
- Prometheus/Grafana/Datadog configurations
- Health check endpoint code
- Dashboard definitions
- Incident response playbooks
- APM/tracing configuration

## Expected Outcome
- Security monitoring coverage assessment
- Alert effectiveness and fatigue evaluation
- Metrics exposure risk identification
- Incident response integration evaluation
- Anomaly detection maturity assessment
- Monitoring infrastructure security posture
