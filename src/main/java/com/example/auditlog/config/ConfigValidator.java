package com.example.auditlog.config;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Fail-secure startup validation. Every rule throws {@link IllegalStateException}
 * with an actionable message; the message never contains the secret itself.
 */
public final class ConfigValidator {

    static final int MIN_PASSWORD_LENGTH = 12;
    static final int MIN_HMAC_KEY_BYTES = 32;
    private static final Pattern BCRYPT = Pattern.compile("^\\{bcrypt}\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{53}$");
    private static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9._-]{3,64}$");
    private static final Pattern KEY_ID = Pattern.compile("^[A-Za-z0-9_-]{1,32}$");

    private ConfigValidator() {}

    public static void validate(AuditProperties p) {
        if (p == null || p.security() == null || p.integrity() == null
                || p.payload() == null || p.retention() == null) {
            throw new IllegalStateException("audit.* configuration block is incomplete");
        }
        validateCredentials(p.security());
        validateIntegrity(p.integrity());
        validateLimits(p);
    }

    static void validateCredentials(AuditProperties.Security s) {
        List<Map.Entry<String, AuditProperties.Credential>> creds = List.of(
                Map.entry("reader", nonNull(s.reader(), "reader")),
                Map.entry("writer", nonNull(s.writer(), "writer")),
                Map.entry("admin", nonNull(s.admin(), "admin")));

        Set<String> usernames = new HashSet<>();
        Set<String> passwords = new HashSet<>();

        for (var e : creds) {
            String role = e.getKey();
            String user = e.getValue().username();
            String pass = e.getValue().password();

            if (user == null || !USERNAME.matcher(user).matches()) {
                throw new IllegalStateException(
                        "audit.security." + role + ".username must be 3-64 chars of [A-Za-z0-9._-]");
            }
            if (pass == null || pass.isBlank() || isUnresolved(pass)) {
                throw new IllegalStateException("audit.security." + role + ".password must be set "
                        + "(environment variable missing?)");
            }
            if (pass.startsWith("{bcrypt}")) {
                if (!BCRYPT.matcher(pass).matches()) {
                    throw new IllegalStateException(
                            "audit.security." + role + ".password is not a valid {bcrypt} hash");
                }
            } else if (!isStrong(pass)) {
                throw new IllegalStateException("audit.security." + role + ".password must be at least "
                        + MIN_PASSWORD_LENGTH + " characters and contain upper, lower, digit and symbol");
            }
            if (!usernames.add(user.toLowerCase())) {
                throw new IllegalStateException("reader, writer and admin usernames must all be different");
            }
            if (!passwords.add(pass)) {
                throw new IllegalStateException("reader, writer and admin passwords must all be different");
            }
        }
    }

    static boolean isStrong(String pass) {
        return pass.length() >= MIN_PASSWORD_LENGTH
                && pass.chars().anyMatch(Character::isUpperCase)
                && pass.chars().anyMatch(Character::isLowerCase)
                && pass.chars().anyMatch(Character::isDigit)
                && pass.chars().anyMatch(c -> !Character.isLetterOrDigit(c));
    }

    static void validateIntegrity(AuditProperties.Integrity i) {
        if (i.keys() == null || i.keys().isEmpty()) {
            throw new IllegalStateException("At least one audit.integrity.keys.<id> HMAC key must be configured");
        }
        if (i.activeKeyId() == null || !i.keys().containsKey(i.activeKeyId())) {
            throw new IllegalStateException("audit.integrity.active-key-id must name a configured key");
        }
        for (var e : i.keys().entrySet()) {
            if (!KEY_ID.matcher(e.getKey()).matches()) {
                throw new IllegalStateException("HMAC key ids must be 1-32 chars of [A-Za-z0-9_-]");
            }
            String key = e.getValue();
            if (key != null && isUnresolved(key)) {
                throw new IllegalStateException("HMAC key '" + e.getKey() + "' is not set (environment variable missing?)");
            }
            if (key == null || key.getBytes(StandardCharsets.UTF_8).length < MIN_HMAC_KEY_BYTES) {
                throw new IllegalStateException("HMAC key '" + e.getKey() + "' must contain at least "
                        + MIN_HMAC_KEY_BYTES + " bytes");
            }
        }
    }

    static void validateLimits(AuditProperties p) {
        var s = p.security();
        if (s.lockout() == null || s.lockout().maxFailures() < 1 || s.lockout().duration() == null
                || s.lockout().duration().isNegative() || s.lockout().duration().isZero()) {
            throw new IllegalStateException("audit.security.lockout must have max-failures >= 1 and a positive duration");
        }
        if (s.rateLimit() == null || s.rateLimit().requestsPerMinute() < 1) {
            throw new IllegalStateException("audit.security.rate-limit.requests-per-minute must be >= 1");
        }
        if (s.maxRequestBytes() < 1024) {
            throw new IllegalStateException("audit.security.max-request-bytes must be >= 1024");
        }
        if (s.bcryptStrength() < 10 || s.bcryptStrength() > 16) {
            throw new IllegalStateException("audit.security.bcrypt-strength must be between 10 and 16");
        }
        var pl = p.payload();
        if (pl.maxDepth() < 1 || pl.maxFields() < 1 || pl.maxBytes() < 64 || pl.maxFutureSkew() == null) {
            throw new IllegalStateException("audit.payload limits must be positive");
        }
        if (p.retention().days() < 1) {
            throw new IllegalStateException("audit.retention.days must be >= 1");
        }
    }

    /** spring.datasource.password must be supplied; an unresolved ${...} or blank value is refused. */
    public static void validateDatabasePassword(String dbPassword) {
        if (dbPassword == null || dbPassword.isBlank() || isUnresolved(dbPassword)) {
            throw new IllegalStateException("spring.datasource.password must be set (AUDIT_DB_PASSWORD)");
        }
    }

    /** Spring leaves "${VAR}" in place when VAR is missing; treat that as "not configured". */
    static boolean isUnresolved(String value) {
        return value.contains("${");
    }

    private static AuditProperties.Credential nonNull(AuditProperties.Credential c, String role) {
        if (c == null) {
            throw new IllegalStateException("audit.security." + role + " credentials must be configured");
        }
        return c;
    }
}
