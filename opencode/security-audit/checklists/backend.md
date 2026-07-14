# Backend Security Checklist

## Objective
Assess server-side application security including business logic execution, data handling, error management, file operations, and inter-service communication.

## Scope
Service classes, business logic components, repository/data access layers, file handlers, scheduled tasks, background jobs, and inter-service communication.

## Methodology

1. Trace data flow from controllers through services, mappers, and repositories
2. Identify all sinks (database, file system, network, command execution, template engine)
3. Review transaction handling for atomicity and rollback
4. Check error handling for information leakage
5. Verify background job security

## Checks

### Input Validation & Sanitization
- [ ] Validation occurs server-side (not only client-side)
- [ ] Input length, type, format, and range validated
- [ ] All 7-bit ASCII control characters rejected
- [ ] Unicode normalization considered (possible bypass)
- [ ] File uploads: MIME type verified (not just extension)
- [ ] File uploads: size limits enforced
- [ ] File uploads: stored outside webroot with random names
- [ ] Deserialization: safe libraries only, no native deserialization of untrusted data

### Data Access
- [ ] Queries use parameterized statements or ORM safety
- [ ] Stored procedures used with execute permissions only
- [ ] Connection strings not in source code
- [ ] Database user has least privilege
- [ ] Row-level security / VPD enforced for multi-tenant
- [ ] No N+1 queries exposing excessive data

### File Operations
- [ ] Path traversal prevented (canonical path check)
- [ ] Symlink attacks prevented
- [ ] Temporary files cleaned up
- [ ] File permissions minimized (0600 for sensitive files)
- [ ] ZIP/tar extraction guarded against zip-slip

### Command Execution
- [ ] No system/shell/exec calls with user input
- [ ] Process forking/spawning limited
- [ ] Command arguments validated and escaped

### Error Handling & Logging
- [ ] Generic error messages to client; detailed errors logged
- [ ] No stack traces in responses
- [ ] No sensitive data in error messages
- [ ] Log injection prevented (strip newlines from log input)
- [ ] Audit log for privileged operations

### Transactions & Concurrency
- [ ] Race condition protections (optimistic/pessimistic locking)
- [ ] TOCTOU vulnerabilities prevented
- [ ] Distributed transaction boundaries defined
- [ ] Deadlock handling with retry logic

### Serialization
- [ ] Safe deserialization (Jackson: enableDefaultTyping disabled)
- [ ] Binary deserialization only with allowlist
- [ ] YAML parsing with safe loader
- [ ] XML parsing with XXE protection

### Background Jobs
- [ ] Job input validated and sanitized
- [ ] Failed jobs not stored with sensitive input data
- [ ] Job queue access controlled
- [ ] Retry logic doesn't cause duplicate side effects

## Evidence Required
- Service layer code calling repositories
- Query construction patterns
- File upload handler code
- Deserialization configuration
- Job/task definitions
- Error handling middleware

## Expected Outcome
- Data flow analysis with identified sink vulnerabilities
- File operation security assessment
- Race condition and TOCTOU identification
- Deserialization vulnerability assessment
