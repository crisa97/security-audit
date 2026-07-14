# Network Security Checklist

## Objective
Assess network configuration for firewall rules, network segmentation, TLS/SSL, DNS security, and exposure of management interfaces.

## Scope
Firewall rules (cloud security groups, on-prem firewall configs), network ACLs, VPC/subnet configurations, TLS certificates, load balancer settings, DNS configuration, CDN settings, service mesh configs.

## Methodology

1. Map network architecture from IaC and configuration files
2. Review ingress/egress rules for over-permissive access
3. Check TLS configuration for protocol and cipher strength
4. Verify network segmentation and trust boundaries
5. Assess DNS and CDN security configurations

## Checks

### Firewall / Security Groups
- [ ] No `0.0.0.0/0` ingress to management ports (22, 3389, 443 management UI)
- [ ] No `0.0.0.0/0` ingress to database ports (3306, 5432, 6379, 27017, 9042)
- [ ] No `0.0.0.0/0` ingress to internal services (Redis, Memcached, Elasticsearch)
- [ ] Ingress rules scoped to specific CIDR ranges or security group references
- [ ] Egress rules restricted (not 0.0.0.0/0 to all ports)
- [ ] Default deny on inbound (no implicit allow)
- [ ] Security groups attached to correct resources (not orphaned)
- [ ] Change management for firewall rules (IaC, not manual)

### Network Segmentation
- [ ] Public-facing resources in public subnets (load balancers, edge proxies)
- [ ] Application servers in private subnets with NAT for egress
- [ ] Database servers in isolated subnets with no direct internet access
- [ ] Subnet-level ACLs for additional filtering
- [ ] VPC peering connections require explicit route tables
- [ ] Network separation between environments (dev, staging, prod) via VPC/subnet isolation
- [ ] Service mesh (Istio, Linkerd) with mTLS for inter-service communication
- [ ] API gateway / WAF in front of all HTTP services

### TLS / SSL
- [ ] TLS 1.2 minimum, TLS 1.3 preferred
- [ ] SSL 2.0, 3.0, TLS 1.0, 1.1 disabled
- [ ] Strong cipher suites (no RC4, 3DES, MD5, export-grade)
- [ ] Perfect Forward Secrecy (PFS) enabled with ECDHE/DHE
- [ ] Valid certificate from trusted CA (no self-signed in production)
- [ ] Certificate chain complete (no missing intermediates)
- [ ] HSTS with `includeSubDomains` and `preload`
- [ ] OCSP stapling configured
- [ ] Certificate transparency (CT) logging
- [ ] Wildcard certificates minimized (specific FQDNs preferred)

### Load Balancer / Reverse Proxy
- [ ] TLS termination at LB/proxy level only (not application-level re-encryption unless mTLS)
- [ ] Security headers added at proxy level (X-Content-Type-Options, X-Frame-Options, X-XSS-Protection)
- [ ] Request size limits configured
- [ ] Rate limiting configured
- [ ] Web application firewall (WAF) in front
- [ ] Health check endpoints don't expose sensitive info
- [ ] HTTP/2 enabled for performance (not downgraded to HTTP/1.1)

### DNS
- [ ] DNS records don't leak internal hostnames
- [ ] SPF, DKIM, DMARC configured for email domain
- [ ] DNSSEC enabled
- [ ] CAA records restricting certificate issuance
- [ ] Private DNS zones for internal services
- [ ] Dynamic DNS disabled for management interfaces
- [ ] Subdomain takeover prevented (validate DNS records for dangling resources)

### CDN
- [ ] CDN doesn't cache authenticated responses
- [ ] CDN respects Cache-Control headers
- [ ] CDN supports HTTPS in all edges
- [ ] Origin server restricted to CDN IP ranges only
- [ ] WAF/DDoS protection at CDN level (CloudFront, Cloudflare, Akamai)

### Network Monitoring
- [ ] VPC Flow Logs / NSG Flow Logs enabled
- [ ] Network anomaly detection tools deployed
- [ ] Port scanning detection
- [ ] Traffic baseline defined and deviations alerted
- [ ] Netflow/IPFIX for on-prem networks

### DDoS Protection
- [ ] DDoS mitigation at network edge (cloud provider or CDN)
- [ ] Auto-scaling groups for compute capacity
- [ ] Rate limiting at LB/proxy level
- [ ] Connection limiting per-source IP
- [ ] SYN flood protection enabled

## Evidence Required
- Security group / firewall rule definitions
- TLS certificate configuration
- Load balancer settings
- DNS zone files and records
- CDN configuration
- Network topology (IaC or diagrams)

## Expected Outcome
- Firewall rule risk assessment (overly permissive rules)
- TLS/SSL configuration grade (e.g., SSL Labs grade A+ target)
- Network segmentation adequacy
- DDoS preparedness assessment
- DNS security posture (SPF/DKIM/DMARC, DNSSEC, CAA)
