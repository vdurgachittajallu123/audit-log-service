package com.example.auditlog.api;

/** created=false means the request was a replay of an earlier Idempotency-Key. */
public record AppendResult(AuditEventResponse event, boolean created) {
}
