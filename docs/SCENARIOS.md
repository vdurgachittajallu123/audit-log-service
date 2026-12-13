# Assessment Scenarios

## Scenario A: record, query and prove integrity

| Item | Detail |
|---|---|
| Behaviour | A writer service appends events with `POST /audit`. Readers filter them by actor, resource type and id, event type and time range, with pagination (newest first, at most 200 per page). `GET /audit/verify` proves that no stored record was changed, removed or reordered. |
| Edge cases handled | Retried requests (Idempotency-Key gives 200 replay or 409 conflict). Concurrent writers (head lock). Future-dated events (rejected, with 5 minutes of allowed clock skew). Very large or deeply nested payloads (rejected). Deleting the newest row (caught by the chain head). |
| Evidence | `AuditApiIT` (create, query, verify), `AuditLogServiceIT.AppendAndChain`, `AuditLogServiceIT.TamperDetection`, `ConcurrencyIT` |

## Scenario B: retention, redaction and export

| Item | Detail |
|---|---|
| Retention | `POST /audit/retention/archive` with `{"confirm":true}` marks events older than `audit.retention.days` (365 by default) as archived. Nothing is deleted. Archived rows disappear from `GET /audit` but stay in verification and exports. The run is itself appended as an `AUDIT_RECORDS_ARCHIVED` event. |
| Redaction | `POST /audit/{seq}/redact` takes `{"fields":[…],"reason":"…"}` and replaces top-level values with `[REDACTED]`. The record hash is unchanged because it covers the HMAC commitment to the original payload. `payload_integrity` is recomputed. An `AUDIT_RECORD_REDACTED` event (admin, fields, reason; never the old values) is appended. |
| Export | `GET /audit/export/actor/{id}` and `/resource/{id}` return the matching records **plus every preceding chain record**, so that an outside party can recompute the hashes from GENESIS (`exportedChainCanBeIndependentlyRecomputed`). |
| Trade-off | The preceding records may belong to other actors. The bundle carries a confidentiality note, and exports are ADMIN-only. |
| Evidence | `AuditLogServiceIT.Redaction`, `AuditLogServiceIT.RetentionExportReport`, `AuditApiIT` (archive, redact, export tests) |

## Scenario C: account-access compliance report

| Item | Detail |
|---|---|
| Behaviour | `GET /audit/compliance/access-report?from=…&to=…` groups `ACCOUNT_ACCESS` events on `ACCOUNT` resources by actor and account. It returns the access count and the first and last access time. |
| Assumptions | Matching is case-insensitive. Archived events **are** included, because compliance needs the full history. An inverted date range is rejected. |
| Evidence | `AuditLogServiceIT.accessReportGroupsByActorAndAccountWithinRange`, `AuditApiIT.accessReportReturnsGroupedResults` |
