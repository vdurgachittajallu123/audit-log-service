package com.example.auditlog.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.Map;

/**
 * Strongly typed view of every "audit.*" setting. Values are checked by
 * {@link ConfigValidator} at startup so the service fails closed when a
 * secret is missing, blank or weak.
 */
@ConfigurationProperties("audit")
public record AuditProperties(
        Retention retention,
        Security security,
        Integrity integrity,
        Payload payload) {

    public record Retention(int days) {}

    public record Security(
            boolean requireHttps,
            Credential reader,
            Credential writer,
            Credential admin,
            Lockout lockout,
            RateLimit rateLimit,
            long maxRequestBytes,
            int bcryptStrength) {}

    public record Credential(String username, String password) {
        @Override
        public String toString() {
            // Never print a password, even accidentally through logging.
            return "Credential[username=" + username + ", password=****]";
        }
    }

    public record Lockout(int maxFailures, Duration duration) {}

    public record RateLimit(int requestsPerMinute) {}

    public record Integrity(String activeKeyId, Map<String, String> keys) {
        @Override
        public String toString() {
            return "Integrity[activeKeyId=" + activeKeyId + ", keys="
                    + (keys == null ? "[]" : keys.keySet()) + "]";
        }
    }

    public record Payload(int maxDepth, int maxFields, int maxBytes, Duration maxFutureSkew) {}
}
