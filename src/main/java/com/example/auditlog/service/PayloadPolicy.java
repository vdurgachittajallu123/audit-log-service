package com.example.auditlog.service;

import com.example.auditlog.config.AuditProperties;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Business-level input limits that Bean Validation cannot express: nesting depth,
 * field count, serialized size, key format and timestamp plausibility.
 * Violations raise IllegalArgumentException -> HTTP 400.
 */
@Component
public class PayloadPolicy {

    private static final Pattern KEY = Pattern.compile("^[A-Za-z0-9_.-]{1,100}$");

    private final AuditProperties.Payload limits;
    private final Clock clock;

    public PayloadPolicy(AuditProperties props, Clock clock) {
        this.limits = props.payload();
        this.clock = clock;
    }

    public int maxFields() {
        return limits.maxFields();
    }

    public void checkPayload(Map<String, Object> payload, String canonicalJson) {
        if (payload == null || payload.isEmpty()) {
            throw new IllegalArgumentException("payload must contain at least one field");
        }
        if (payload.size() > limits.maxFields()) {
            throw new IllegalArgumentException("payload has more than " + limits.maxFields() + " top-level fields");
        }
        if (canonicalJson.getBytes(StandardCharsets.UTF_8).length > limits.maxBytes()) {
            throw new IllegalArgumentException("payload exceeds " + limits.maxBytes() + " bytes");
        }
        checkNode(payload, 1);
    }

    private void checkNode(Object node, int depth) {
        if (depth > limits.maxDepth()) {
            throw new IllegalArgumentException("payload nesting exceeds depth " + limits.maxDepth());
        }
        if (node instanceof Map<?, ?> m) {
            for (var e : m.entrySet()) {
                if (!(e.getKey() instanceof String k) || !KEY.matcher(k).matches()) {
                    throw new IllegalArgumentException("payload keys must be 1-100 chars of [A-Za-z0-9_.-]");
                }
                checkNode(e.getValue(), depth + 1);
            }
        } else if (node instanceof Collection<?> c) {
            for (Object v : c) {
                checkNode(v, depth + 1);
            }
        }
    }

    /** Rejects timestamps meaningfully in the future (clock skew allowance) - prevents back/forward-dating. */
    public Instant resolveOccurredAt(Instant requested) {
        Instant now = clock.instant();
        if (requested == null) {
            return now;
        }
        if (requested.isAfter(now.plus(limits.maxFutureSkew()))) {
            throw new IllegalArgumentException("timestamp must not be in the future");
        }
        return requested;
    }

    public static boolean isValidFieldName(String name) {
        return name != null && KEY.matcher(name).matches();
    }
}
