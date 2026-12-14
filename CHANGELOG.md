# Changelog

All notable changes to the Audit Log Service.

## [2.0.0] — 2026-12-13

Rebuild after the version 1 evaluation (61/100). Same 8 endpoints and hash-chain design.

### Security
- Three least-privilege roles: AUDIT_READER, AUDIT_WRITER, AUDIT_ADMIN, enforced at URL level and with @PreAuthorize.
- Fail-closed startup: missing, blank, weak, shared or unresolved secrets stop the application.
- BCrypt password storage; account lockout after 5 failed logins for 15 minutes.
- Rate limiting, 32 KB request-size limit, HTTPS-only prod profile, security headers, CORS denied.
- H2 console disabled by default; available only in the dev profile for ADMIN.

### Integrity
- HMAC key ring with key ids (rotation); submitted_by and recorded_at covered by the record hash.
- Chain-head check detects deletion of the newest records.
- Redaction and archive runs are recorded as events in the chain.
- Mandatory Idempotency-Key with request fingerprint (200 replay / 409 conflict).

### Testing and delivery
- 194 automated tests (unit, integration, API, security, concurrency, failure, regression).
- JaCoCo coverage gate (85 % line / 70 % branch); measured 96.5 % / 87.5 %.
- GitHub Actions CI; generated test evidence (scripts/TestEvidence.java).

### Fixed (found in first Eclipse run)
- ConfigValidatorTest: annotation value made a compile-time constant.
- AuthorizationMatrixIT: unlisted root path expects 403, not 401.

## [1.0.0] — 2026-12-10

First version (audit-log-java-h2-eclipse): hash-chained audit log with append, query, verify, export, retention, redaction and access report.
