package com.example.auditlog.api;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.Map;

/**
 * Inbound DTO. Only these fields are accepted (unknown JSON properties are rejected,
 * see spring.jackson.deserialization.fail-on-unknown-properties), so server-controlled
 * columns such as sequence, hashes, submittedBy or archived cannot be mass-assigned.
 */
public record CreateAuditEventRequest(
        @NotBlank @Size(max = 120) @Pattern(regexp = "^[A-Za-z0-9_.:-]+$") String eventType,
        @NotBlank @Size(max = 200) @Pattern(regexp = "^[^\\p{Cntrl}]+$") String actorId,
        @NotBlank @Size(max = 120) @Pattern(regexp = "^[A-Za-z0-9_.:-]+$") String resourceType,
        @NotBlank @Size(max = 200) @Pattern(regexp = "^[^\\p{Cntrl}]+$") String resourceId,
        @NotEmpty Map<String, Object> payload,
        Instant timestamp) {
}
