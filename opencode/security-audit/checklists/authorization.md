# Authorization Security Checklist

## Objective
Verify that access control mechanisms properly enforce the principle of least privilege and prevent vertical/horizontal privilege escalation, IDOR, and BOLA/BFLA attacks.

## Scope
All authorization middleware, guards, policies, role/permission checks, route protections, and data access filters.

## Methodology

1. Map the authorization model (RBAC, ABAC, ACL, hierarchical roles)
2. For each API endpoint/method, identify required permissions
3. Test for missing checks by removing authorization headers/tokens
4. Test for horizontal escalation (User A accessing User B's data)
5. Test for vertical escalation (user accessing admin endpoints)
6. Verify authorization is enforced server-side, not just client-side

## Checks

### Access Control Model
- [ ] Authorization model clearly defined (RBAC/ABAC/ReBAC)
- [ ] Default-deny approach: unlisted roles have no access
- [ ] Permission hierarchy documented and enforced
- [ ] No overlapping or contradictory permission rules

### Enforcement (Middleware/Guards)
- [ ] All endpoints have explicit authorization (not just a sample)
- [ ] Authorization fails closed (error → deny, not allow)
- [ ] Authorization checks performed server-side
- [ ] No bypass via HTTP method override
- [ ] No bypass via content-type manipulation
- [ ] Authorization before data validation (avoid oracle)

### Horizontal Privilege Escalation (IDOR / BOLA)
- [ ] Object ownership verified before access
- [ ] No predictable numeric IDs without authorization check
- [ ] UUIDs used for object references (not sequential IDs)
- [ ] Multi-tenant data isolation enforced
- [ ] Batch operations verify authorization per item

### Vertical Privilege Escalation
- [ ] Admin/management endpoints have separate authorization
- [ ] Role elevation protected (no self-assignment)
- [ ] Parameter manipulation cannot escalate privileges
- [ ] Impersonation features properly restricted

### Direct Object Access
- [ ] File paths validated against user scope
- [ ] Document/storage access scoped to user
- [ ] Database queries scoped by user context

### ABAC / Attribute-Based
- [ ] Attribute values validated and bounded
- [ ] Policy evaluation order deterministic
- [ ] Policy caching invalidates on role/permission changes

### Delegation / Service Accounts
- [ ] Service-to-service calls authenticated and authorized
- [ ] Token exchange limited to required scopes
- [ ] Service accounts have minimum required permissions

### Cache / CDN Bypass
- [ ] Authenticated responses not cached publicly
- [ ] CDN rules do not expose authenticated resources
- [ ] Authorization headers not cached or logged

## Evidence Required
- Role/permission definitions
- Authorization middleware code
- Route-to-permission mapping
- Data access layer scoping (user-scoped queries)
- API test cases for unauthorized access

## Expected Outcome
- Complete access control matrix for the application
- Identified privilege escalation paths
- Enumerated unprotected endpoints
- Removed implicit trust assumptions
