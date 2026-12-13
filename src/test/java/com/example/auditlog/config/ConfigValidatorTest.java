package com.example.auditlog.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Fail-secure configuration rules (SEC-02, SEC-07, SEC-09). */
class ConfigValidatorTest {

    static final String KEY = "k".repeat(32);

    static AuditProperties.Credential c(String u, String p) {
        return new AuditProperties.Credential(u, p);
    }

    static AuditProperties props(AuditProperties.Credential r, AuditProperties.Credential w,
                                 AuditProperties.Credential a, Map<String, String> keys, String active, int bcrypt) {
        return new AuditProperties(
                new AuditProperties.Retention(365),
                new AuditProperties.Security(false, r, w, a,
                        new AuditProperties.Lockout(5, Duration.ofMinutes(15)),
                        new AuditProperties.RateLimit(60), 32768, bcrypt),
                new AuditProperties.Integrity(active, keys),
                new AuditProperties.Payload(5, 50, 8192, Duration.ofMinutes(5)));
    }

    static AuditProperties valid() {
        return props(c("reader", "Reader-Pass-123!"), c("writer", "Writer-Pass-123!"),
                c("admin", "Admin-Pass-1234!"), Map.of("v1", KEY), "v1", 12);
    }

    @Test
    void acceptsValidConfiguration() {
        assertThatCode(() -> ConfigValidator.validate(valid())).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "short1!A", "alllowercase-123!", "ALLUPPERCASE-123!", "NoDigits-Here!!", "NoSymbols12345A"})
    void rejectsMissingBlankOrWeakPasswords(String bad) {
        var p = props(c("reader", bad), c("writer", "Writer-Pass-123!"), c("admin", "Admin-Pass-1234!"),
                Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(p))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("reader")
                .satisfies(e -> {
                    if (bad != null && !bad.isBlank()) {
                        assertThat(e.getMessage()).doesNotContain(bad);   // secret never echoed
                    }
                });
    }

    @Test
    void acceptsPrehashedBcryptPasswords() {
        String hash = "{bcrypt}$2a$12$" + "a".repeat(53);
        var p = props(c("reader", hash), c("writer", "Writer-Pass-123!"), c("admin", "Admin-Pass-1234!"),
                Map.of("v1", KEY), "v1", 12);
        assertThatCode(() -> ConfigValidator.validate(p)).doesNotThrowAnyException();
    }

    @Test
    void rejectsMalformedBcryptHash() {
        var p = props(c("reader", "{bcrypt}not-a-hash"), c("writer", "Writer-Pass-123!"),
                c("admin", "Admin-Pass-1234!"), Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(p)).hasMessageContaining("bcrypt");
    }

    @Test
    void rejectsSharedUsernamesOrPasswords() {
        var sameUser = props(c("ops", "Reader-Pass-123!"), c("OPS", "Writer-Pass-123!"),
                c("admin", "Admin-Pass-1234!"), Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(sameUser)).hasMessageContaining("usernames");
        var samePass = props(c("reader", "Shared-Pass-123!"), c("writer", "Shared-Pass-123!"),
                c("admin", "Admin-Pass-1234!"), Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(samePass)).hasMessageContaining("passwords");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"ab", "bad user", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"})
    void rejectsInvalidUsernames(String bad) {
        var p = props(c(bad, "Reader-Pass-123!"), c("writer", "Writer-Pass-123!"), c("admin", "Admin-Pass-1234!"),
                Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(p)).hasMessageContaining("username");
    }

    @Test
    void rejectsMissingCredentialBlock() {
        var p = props(null, c("writer", "Writer-Pass-123!"), c("admin", "Admin-Pass-1234!"),
                Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(p)).hasMessageContaining("reader");
    }

    @Test
    void rejectsShortMissingOrUnknownHmacKeys() {
        var r = c("reader", "Reader-Pass-123!");
        var w = c("writer", "Writer-Pass-123!");
        var a = c("admin", "Admin-Pass-1234!");
        assertThatThrownBy(() -> ConfigValidator.validate(props(r, w, a, Map.of(), "v1", 12)))
                .hasMessageContaining("At least one");
        assertThatThrownBy(() -> ConfigValidator.validate(props(r, w, a, Map.of("v1", "too-short"), "v1", 12)))
                .hasMessageContaining("32 bytes").satisfies(e -> assertThat(e.getMessage()).doesNotContain("too-short"));
        assertThatThrownBy(() -> ConfigValidator.validate(props(r, w, a, Map.of("v1", KEY), "v9", 12)))
                .hasMessageContaining("active-key-id");
        assertThatThrownBy(() -> ConfigValidator.validate(props(r, w, a, Map.of("bad id!", KEY), "bad id!", 12)))
                .hasMessageContaining("key ids");
    }

    @Test
    void rejectsWeakOrExcessiveBcryptCost() {
        for (int cost : new int[] {4, 9, 17}) {
            var p = props(c("reader", "Reader-Pass-123!"), c("writer", "Writer-Pass-123!"),
                    c("admin", "Admin-Pass-1234!"), Map.of("v1", KEY), "v1", cost);
            assertThatThrownBy(() -> ConfigValidator.validate(p)).hasMessageContaining("bcrypt-strength");
        }
    }

    @Test
    void unresolvedEnvironmentPlaceholdersAreTreatedAsMissing() {
        var p = props(c("reader", "${AUDIT_READER_PASSWORD}"), c("writer", "Writer-Pass-123!"),
                c("admin", "Admin-Pass-1234!"), Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(p)).hasMessageContaining("environment variable");
        var k = props(c("reader", "Reader-Pass-123!"), c("writer", "Writer-Pass-123!"),
                c("admin", "Admin-Pass-1234!"), Map.of("v1", "${AUDIT_HMAC_KEY_V1}-padding-padding-padding"), "v1", 12);
        assertThatThrownBy(() -> ConfigValidator.validate(k)).hasMessageContaining("not set");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  ", "${AUDIT_DB_PASSWORD}"})
    void databasePasswordIsRequired(String bad) {
        assertThatThrownBy(() -> ConfigValidator.validateDatabasePassword(bad)).hasMessageContaining("AUDIT_DB_PASSWORD");
        assertThatCode(() -> ConfigValidator.validateDatabasePassword("Db-Pass-123!")).doesNotThrowAnyException();
    }

    @Test
    void rejectsInvalidLimits() {
        var base = valid();
        var s = base.security();
        var badLockout = new AuditProperties(base.retention(), new AuditProperties.Security(false, s.reader(),
                s.writer(), s.admin(), new AuditProperties.Lockout(0, Duration.ZERO), s.rateLimit(), 32768, 12),
                base.integrity(), base.payload());
        assertThatThrownBy(() -> ConfigValidator.validate(badLockout)).hasMessageContaining("lockout");

        var badRate = new AuditProperties(base.retention(), new AuditProperties.Security(false, s.reader(),
                s.writer(), s.admin(), s.lockout(), new AuditProperties.RateLimit(0), 32768, 12),
                base.integrity(), base.payload());
        assertThatThrownBy(() -> ConfigValidator.validate(badRate)).hasMessageContaining("rate-limit");

        var badSize = new AuditProperties(base.retention(), new AuditProperties.Security(false, s.reader(),
                s.writer(), s.admin(), s.lockout(), s.rateLimit(), 10, 12), base.integrity(), base.payload());
        assertThatThrownBy(() -> ConfigValidator.validate(badSize)).hasMessageContaining("max-request-bytes");

        var badPayload = new AuditProperties(base.retention(), s, base.integrity(),
                new AuditProperties.Payload(0, 50, 8192, Duration.ofMinutes(5)));
        assertThatThrownBy(() -> ConfigValidator.validate(badPayload)).hasMessageContaining("payload");

        var badRetention = new AuditProperties(new AuditProperties.Retention(0), s, base.integrity(), base.payload());
        assertThatThrownBy(() -> ConfigValidator.validate(badRetention)).hasMessageContaining("retention");

        assertThatThrownBy(() -> ConfigValidator.validate(new AuditProperties(null, s, base.integrity(), base.payload())))
                .hasMessageContaining("incomplete");
    }

    @Test
    void passwordEncoderBeanRefusesToStartWithInvalidConfig() {
        var p = props(c("reader", ""), c("writer", "Writer-Pass-123!"), c("admin", "Admin-Pass-1234!"),
                Map.of("v1", KEY), "v1", 12);
        assertThatThrownBy(() -> new SecurityConfig().passwordEncoder(p, "Db-Pass-123!")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new SecurityConfig().passwordEncoder(valid(), "")).isInstanceOf(IllegalStateException.class);
        org.assertj.core.api.Assertions.assertThat(new SecurityConfig().passwordEncoder(valid(), "Db-Pass-123!")).isNotNull();
    }

    @Test
    void toStringNeverRevealsSecrets() {
        assertThat(c("reader", "Reader-Pass-123!").toString()).doesNotContain("Reader-Pass");
        assertThat(new AuditProperties.Integrity("v1", Map.of("v1", KEY)).toString()).doesNotContain(KEY);
    }
}
