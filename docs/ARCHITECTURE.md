# Architecture

## 1. Components and dependency direction

```
Client (Postman / service)
  │  HTTPS (prod) · HTTP Basic
  ▼
CorrelationIdFilter ─ servlet filter, highest precedence: X-Request-Id → MDC
  ▼
Spring Security filter chain (config/SecurityConfig)
  HttpsEnforcementFilter → RequestSizeLimitFilter → RateLimitFilter
  → BasicAuthenticationFilter (AuditUserDetailsService + LoginAttemptService lockout)
  → AuthorizationFilter (URL rules, deny-by-default)
  ▼
api/AuditController ─ @PreAuthorize on every method (second authorization layer),
  │                    Bean Validation on DTOs/params, principal → submittedBy/performedBy
  ▼
service/AuditLogService ─ business rules, transactions
  ├─ PayloadPolicy   (depth / size / key format / timestamp plausibility)
  ├─ CanonicalJson   (deterministic JSON)
  ├─ Hashing         (SHA-256 chain hash, HMAC-SHA256, constant-time compare)
  └─ KeyRing         (HMAC keys by id → rotation)
  ▼
JdbcTemplate (parameterised SQL only) ─▶ H2 (audit_event, chain_state)
```

| Package | Responsibility | Depends on |
|---|---|---|
| `config` | Typed configuration (`AuditProperties`), fail-closed validation (`ConfigValidator`), security wiring | `security` |
| `security` | Filters, lockout, user store, JSON 401/403, security-event logging | `config` |
| `api` | HTTP contract: controller, DTOs, error mapping | `service` |
| `service` | Domain logic and persistence | `config` (limits and keys only) |

The service layer has no dependency on HTTP or Spring Security types. The identities it records are passed in as plain strings by the controller.

## 2. Data model

**`audit_event`** has one row per event and is append-only. A row is never deleted by the application.

| Column | Purpose | Covered by `record_hash` |
|---|---|---|
| `sequence_no` (PK) | Gapless position in the chain | ✔ |
| `event_id` | UUID | ✔ |
| `event_type`, `actor_id`, `resource_type`, `resource_id` | What happened, who did it, what it affected | ✔ |
| `occurred_at` | Business timestamp. It may be in the past; a future value is rejected. | ✔ |
| `recorded_at` | Server time at insert | ✔ |
| `submitted_by` | Authenticated principal that wrote the row | ✔ |
| `previous_hash` | Link to the preceding record (`GENESIS` for record 1) | ✔ |
| `commitment_key_id`, `payload_commitment` | HMAC of the **original** canonical payload | ✔ |
| `payload_json` | Current payload. It can only change through audited redaction. | via `payload_integrity` |
| `integrity_key_id`, `payload_integrity` | HMAC of the **current** payload | checked by verify |
| `archived` | Operational flag. It hides the row from `GET /audit`; verification still covers it. | – |
| `idempotency_key` (UNIQUE), `idempotency_fingerprint` | Replay protection | – |

**`chain_state`** is a single row (`id=1`, `last_sequence`, `last_hash`) holding the head of the chain. It lets verification detect a deleted record at the end of the log, which a backward-linked chain alone cannot detect.

## 3. Integrity design

```
commitment_i = HMAC_k(canonical(original payload_i))
record_hash_i = SHA-256( len:prev_hash ‖ len:seq ‖ len:event_id ‖ len:type ‖ len:actor ‖ len:rtype ‖
                         len:rid ‖ len:occurred_at ‖ len:recorded_at ‖ len:submitted_by ‖
                         len:key_id ‖ len:commitment_i )
```

- **Length-prefixing** (`5:alice`) stops values from being shifted between adjacent fields to get the same hash.
- **Commitment instead of the raw payload:** redaction changes `payload_json` but not the commitment, so the chain stays valid. A separate `payload_integrity` HMAC still detects any change to the current payload made outside the redaction path.
- **HMAC instead of a plain hash for payloads:** someone with database write access but no key cannot recompute a valid integrity value. `AuditLogServiceIT.recomputedPayloadHmacWithoutKeyCannotHideTampering` tests this.
- **Key rotation:** each row stores the ids of the keys it used. New rows use `audit.integrity.active-key-id`, and old keys remain available for verification. Verification fails closed with `UNKNOWN_KEY_ID` if a needed key has been removed (`keyRotationKeepsOldRecordsVerifiable`).

`GET /audit/verify` walks the chain in sequence order. It reports the first violation, which is one of:

| Violation | Meaning |
|---|---|
| `SEQUENCE_GAP_OR_REORDER` | A record is missing, or sequence numbers are out of order |
| `PREVIOUS_HASH_MISMATCH` | A record does not link to the record before it |
| `CORRUPTED_PAYLOAD` / `CORRUPTED_RECORD` | Stored data cannot be read |
| `UNKNOWN_KEY_ID` | A record uses a key that is no longer configured |
| `PAYLOAD_INTEGRITY_MISMATCH` | The current payload was changed outside redaction |
| `RECORD_CONTENT_HASH_MISMATCH` | A hashed field was changed |
| `CHAIN_STATE_MISSING` / `CHAIN_STATE_MISMATCH` | The chain head is missing or disagrees with the last record, for example after the newest records were deleted |

Comparisons are constant-time (`MessageDigest.isEqual`).

## 4. Transactions and concurrency

`append` runs in one transaction:

1. `SELECT … FROM chain_state WHERE id=1 FOR UPDATE` locks the head. This serialises every append **and** every idempotency check, so two requests with the same key cannot both insert.
2. If the Idempotency-Key already exists, the service compares fingerprints. A match returns the existing record with 200. A mismatch returns 409.
3. The service then inserts the event and updates the head with `… WHERE last_sequence = :read` (compare-and-set). Any failure rolls back both statements.

Tests:

- `ConcurrencyIT` runs 8 threads × 25 appends and checks for exactly 200 contiguous records, no forks, and an intact chain. It also sends 10 threads with the same key and checks that exactly one record is created.
- `PersistenceFailureIT` makes the head update fail after the insert has succeeded, and checks that the insert is rolled back.

Redaction locks the target row and then appends its own audit event. Archiving appends an audit event too. Privileged changes are therefore **recorded inside the chain itself**, with who did it, what changed and why.

## 5. Error model

Every error has the shape `{status, error, requestId}`.

| Cause | Status |
|---|---|
| Validation failure | 400 |
| Missing or invalid credentials | 401 |
| Not authorized | 403 |
| Not found | 404 |
| Idempotency conflict | 409 |
| Body too large | 413 |
| Wrong Content-Type | 415 |
| Rate limited | 429 |
| Storage failure | 503 |
| Unexpected error | 500 |

SQL text, stack traces and class names are logged on the server only and never returned to the client.

## 6. Trade-offs and scalability

| Decision | Reason | Production path |
|---|---|---|
| H2 file DB | Zero-install prototype | PostgreSQL with a DB role allowed only `INSERT`/`SELECT` on `audit_event` and no `UPDATE`/`DELETE` except through the redaction procedure |
| Single chain head lock | Simplest correct total order | Partition chains per tenant or stream, or batch appends; the throughput limit is one writer at a time |
| In-memory users, lockout and rate-limit state | No external dependencies | OIDC/OAuth2 identity provider; Redis or gateway rate limiting for multi-instance deployments |
| HMAC keys from environment | Simple and testable | KMS/HSM-held keys, with rotation using the existing key-id column |
| Verification is O(n) over the whole log | Simple | Periodic signed checkpoints anchored outside the database, with verification resuming from the last checkpoint |
