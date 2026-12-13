package com.example.auditlog.api;

import java.time.Instant;
import java.util.Map;

public record AuditEventResponse(
        long sequence,
        String eventId,
        String eventType,
        String actorId,
        String resourceType,
        String resourceId,
        Map<String, Object> payload,
        Instant timestamp,
        Instant recordedAt,
        String submittedBy,
        String previousHash,
        String recordHash,
        String payloadIntegrity,
        boolean archived) {
}
