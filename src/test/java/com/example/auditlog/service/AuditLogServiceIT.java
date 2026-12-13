package com.example.auditlog.service;

import com.example.auditlog.api.AppendResult;
import com.example.auditlog.api.CreateAuditEventRequest;
import com.example.auditlog.api.VerificationResponse;
import com.example.auditlog.config.AuditProperties;
import com.example.auditlog.support.IntegrationTestBase;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Service + real H2: integrity, tamper detection, retention, redaction, export, reporting, idempotency. */
class AuditLogServiceIT extends IntegrationTestBase {

    @Autowired AuditLogService service;
    @Autowired ObjectMapper mapper;
    @Autowired AuditProperties props;
    @Autowired PayloadPolicy policy;

    static CreateAuditEventRequest req(String actor, String resource, Instant ts, Map<String, Object> payload) {
        return new CreateAuditEventRequest("ACCOUNT_ACCESS", actor, "ACCOUNT", resource, payload, ts);
    }

    AppendResult add(String actor, String resource) {
        return service.append(req(actor, resource, null, Map.of("action", "viewed")),
                UUID.randomUUID().toString(), "writer");
    }

    VerificationResponse verify() {
        return service.verify();
    }

    @Nested
    class AppendAndChain {

        @Test
        void firstRecordLinksToGenesisAndChainIsContinuous() {
            var e1 = add("u1", "A1").event();
            var e2 = add("u2", "A2").event();
            assertThat(e1.sequence()).isEqualTo(1);
            assertThat(e1.previousHash()).isEqualTo(AuditLogService.GENESIS);
            assertThat(e2.previousHash()).isEqualTo(e1.recordHash());
            assertThat(e1.submittedBy()).isEqualTo("writer");
            assertThat(verify()).isEqualTo(VerificationResponse.ok(2));
        }

        @Test
        void emptyLogVerifiesAsIntact() {
            assertThat(verify().intact()).isTrue();
            assertThat(verify().recordsChecked()).isZero();
        }

        @Test
        void idempotentReplayReturnsOriginalWithoutNewRecord() {
            var r = req("u1", "A1", Instant.parse("2026-01-01T00:00:00Z"), Map.of("a", 1));
            var first = service.append(r, "key-1", "writer");
            var second = service.append(r, "key-1", "writer");
            assertThat(first.created()).isTrue();
            assertThat(second.created()).isFalse();
            assertThat(second.event().eventId()).isEqualTo(first.event().eventId());
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isEqualTo(1);
        }

        @Test
        void idempotencyKeyReusedWithDifferentBodyIsConflict() {
            service.append(req("u1", "A1", null, Map.of("a", 1)), "key-2", "writer");
            assertThatThrownBy(() -> service.append(req("u1", "A1", null, Map.of("a", 2)), "key-2", "writer"))
                    .isInstanceOf(ConflictException.class);
            assertThatThrownBy(() -> service.append(req("u1", "A1", null, Map.of("a", 1)), "key-2", "other-writer"))
                    .as("same key from a different submitter is also a conflict").isInstanceOf(ConflictException.class);
        }

        @Test
        void rejectsInvalidIdempotencyKeyAndSubmitter() {
            var r = req("u1", "A1", null, Map.of("a", 1));
            assertThatThrownBy(() -> service.append(r, "", "writer")).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.append(r, null, "writer")).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.append(r, "x".repeat(101), "writer")).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.append(r, "k", " ")).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.append(r, "k", null)).isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        void futureTimestampsAreRejectedButSmallSkewIsAllowed() {
            Instant now = clock.instant();
            assertThatThrownBy(() -> service.append(req("u", "r", now.plus(Duration.ofHours(1)), Map.of("a", 1)),
                    "k-future", "writer")).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("future");
            assertThat(service.append(req("u", "r", now.plus(Duration.ofMinutes(2)), Map.of("a", 1)),
                    "k-skew", "writer").created()).isTrue();
        }

        @Test
        void payloadPolicyRejectsDeepWideLargeAndBadKeys() {
            Map<String, Object> deep = Map.of("l1", Map.of("l2", Map.of("l3", Map.of("l4", Map.of("l5", 1)))));
            assertThatThrownBy(() -> service.append(req("u", "r", null, deep), "d", "writer"))
                    .hasMessageContaining("depth");

            Map<String, Object> wide = new LinkedHashMap<>();
            for (int i = 0; i < 51; i++) {
                wide.put("f" + i, i);
            }
            assertThatThrownBy(() -> service.append(req("u", "r", null, wide), "w", "writer"))
                    .hasMessageContaining("top-level fields");

            assertThatThrownBy(() -> service.append(req("u", "r", null, Map.of("big", "x".repeat(9000))), "b", "writer"))
                    .hasMessageContaining("bytes");

            assertThatThrownBy(() -> service.append(req("u", "r", null, Map.of("bad key!", 1)), "k", "writer"))
                    .hasMessageContaining("keys");

            assertThatThrownBy(() -> service.append(req("u", "r", null, Map.of("list", List.of(List.of(List.of(List.of(List.of(1))))))), "l", "writer"))
                    .hasMessageContaining("depth");

            assertThatThrownBy(() -> policy.checkPayload(Map.of(), "{}")).hasMessageContaining("at least one");
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isZero();
        }
    }

    @Nested
    class TamperDetection {

        void seed(int n) {
            for (int i = 1; i <= n; i++) {
                add("user-" + i, "ACC-" + i);
            }
        }

        void assertBroken(long seq, String violation) {
            var v = verify();
            assertThat(v.intact()).isFalse();
            assertThat(v.firstInvalidSequence()).isEqualTo(seq);
            assertThat(v.violation()).isEqualTo(violation);
        }

        @Test
        void modifiedActorIsDetected() {
            seed(3);
            jdbc.update("UPDATE audit_event SET actor_id = 'tampered-user' WHERE sequence_no = 2");
            assertBroken(2, "RECORD_CONTENT_HASH_MISMATCH");
        }

        @Test
        void modifiedPayloadIsDetected() {
            seed(2);
            jdbc.update("UPDATE audit_event SET payload_json = '{\"action\":\"deleted\"}' WHERE sequence_no = 1");
            assertBroken(1, "PAYLOAD_INTEGRITY_MISMATCH");
        }

        @Test
        void modifiedRecordHashIsDetectedAtNextLink() {
            seed(3);
            jdbc.update("UPDATE audit_event SET record_hash = ? WHERE sequence_no = 2", "f".repeat(64));
            assertBroken(2, "RECORD_CONTENT_HASH_MISMATCH");
        }

        @Test
        void modifiedPreviousHashIsDetected() {
            seed(3);
            jdbc.update("UPDATE audit_event SET previous_hash = ? WHERE sequence_no = 3", "0".repeat(64));
            assertBroken(3, "PREVIOUS_HASH_MISMATCH");
        }

        @Test
        void deletedMiddleRecordIsDetectedAsGap() {
            seed(3);
            jdbc.update("DELETE FROM audit_event WHERE sequence_no = 2");
            assertBroken(3, "SEQUENCE_GAP_OR_REORDER");
        }

        @Test
        void deletedNewestRecordIsDetectedByChainHead() {
            seed(3);
            jdbc.update("DELETE FROM audit_event WHERE sequence_no = 3");
            assertBroken(2, "CHAIN_STATE_MISMATCH");
        }

        @Test
        void forgedChainHeadIsDetected() {
            seed(1);
            jdbc.update("UPDATE chain_state SET last_hash = 'forged' WHERE id = 1");
            assertBroken(1, "CHAIN_STATE_MISMATCH");
        }

        @Test
        void missingChainHeadIsDetected() {
            seed(1);
            jdbc.update("DELETE FROM chain_state");
            try {
                assertBroken(1, "CHAIN_STATE_MISSING");
            } finally {
                jdbc.update("INSERT INTO chain_state (id, last_sequence, last_hash) VALUES (1, 0, 'GENESIS')");
            }
        }

        @Test
        void corruptedPayloadJsonIsReportedNotThrown() {
            seed(2);
            String bad = "{not json";
            jdbc.update("UPDATE audit_event SET payload_json = ? WHERE sequence_no = 2", bad);
            assertBroken(2, "CORRUPTED_PAYLOAD");
        }

        @Test
        void unknownKeyIdIsDetected() {
            seed(1);
            jdbc.update("UPDATE audit_event SET integrity_key_id = 'gone' WHERE sequence_no = 1");
            assertBroken(1, "UNKNOWN_KEY_ID");
        }

        @Test
        void forgedSubmitterIsDetected() {
            seed(1);
            jdbc.update("UPDATE audit_event SET submitted_by = 'admin' WHERE sequence_no = 1");
            assertBroken(1, "RECORD_CONTENT_HASH_MISMATCH");
        }

        @Test
        void recomputedPayloadHmacWithoutKeyCannotHideTampering() {
            seed(1);
            // Attacker changes payload and recomputes a plain SHA-256 (they do not hold the HMAC key).
            String forged = "{\"action\":\"deleted\"}";
            jdbc.update("UPDATE audit_event SET payload_json = ?, payload_integrity = ? WHERE sequence_no = 1",
                    forged, Hashing.sha256(forged));
            assertBroken(1, "PAYLOAD_INTEGRITY_MISMATCH");
        }
    }

    @Nested
    class Redaction {

        @Test
        void redactionKeepsChainValidUpdatesIntegrityAndIsItselfAudited() {
            var e = service.append(req("u1", "ACC-1", null, Map.of("accountNumber", "1234567890", "action", "viewed")),
                    "r-1", "writer").event();

            var redacted = service.redact(e.sequence(), List.of("accountNumber"), "GDPR request #42", "admin");

            assertThat(redacted.payload()).containsEntry("accountNumber", "[REDACTED]").containsEntry("action", "viewed");
            assertThat(redacted.recordHash()).isEqualTo(e.recordHash());
            assertThat(redacted.payloadIntegrity()).isNotEqualTo(e.payloadIntegrity());
            assertThat(verify()).isEqualTo(VerificationResponse.ok(2));

            Map<String, Object> meta = jdbc.queryForMap("SELECT * FROM audit_event WHERE sequence_no = 2");
            assertThat(meta.get("EVENT_TYPE")).isEqualTo("AUDIT_RECORD_REDACTED");
            assertThat(meta.get("ACTOR_ID")).isEqualTo("admin");
            assertThat(String.valueOf(meta.get("PAYLOAD_JSON"))).contains("GDPR request #42").doesNotContain("1234567890");
        }

        @Test
        void redactionErrors() {
            var e = add("u1", "ACC-1").event();
            assertThatThrownBy(() -> service.redact(999, List.of("action"), "r", "admin")).isInstanceOf(NotFoundException.class);
            assertThatThrownBy(() -> service.redact(e.sequence(), List.of("missing"), "r", "admin"))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("not found");
            assertThatThrownBy(() -> service.redact(e.sequence(), List.of("action", "action"), "r", "admin"))
                    .hasMessageContaining("duplicates");
            assertThatThrownBy(() -> service.redact(e.sequence(), List.of("bad name"), "r", "admin"))
                    .hasMessageContaining("invalid field");
            assertThatThrownBy(() -> service.redact(e.sequence(), List.of(), "r", "admin"))
                    .hasMessageContaining("fields");
            assertThatThrownBy(() -> service.redact(e.sequence(), null, "r", "admin"))
                    .hasMessageContaining("fields");
            assertThatThrownBy(() -> service.redact(0, List.of("action"), "r", "admin"))
                    .hasMessageContaining("positive");
            assertThat(verify().intact()).isTrue();
        }
    }

    @Nested
    class RetentionExportReport {

        @Test
        void expiredRecordsAreArchivedHiddenStillVerifiedAndOperationIsAudited() {
            service.append(req("old-user", "OLD", Instant.parse("2020-01-01T00:00:00Z"), Map.of("a", 1)), "o", "writer");
            add("new-user", "NEW");

            Map<String, Object> result = service.archiveExpired("admin");

            assertThat(result).containsEntry("archivedRecords", 1).containsEntry("auditSequence", 3L);
            assertThat(service.query("old-user", null, null, null, null, null, 0, 50)).isEmpty();
            assertThat(service.query("new-user", null, null, null, null, null, 0, 50)).hasSize(1);
            assertThat(verify()).isEqualTo(VerificationResponse.ok(3));
            assertThat(service.archiveExpired("admin")).containsEntry("archivedRecords", 0);
        }

        @Test
        void exportContainsMatchingRecordsAndPrecedingChain() {
            add("alice", "ACC-1");
            add("bob", "ACC-2");
            add("alice", "ACC-3");
            add("carol", "ACC-4");

            Map<String, Object> ex = service.exportActor("alice", "admin");
            assertThat((List<?>) ex.get("records")).hasSize(2);
            assertThat((List<?>) ex.get("chainRecords")).hasSize(3);
            assertThat(ex).containsEntry("exportedBy", "admin").containsEntry("formatVersion", 4);

            Map<String, Object> byResource = service.exportResource("ACC-2", "admin");
            assertThat((List<?>) byResource.get("records")).hasSize(1);
            assertThat((List<?>) byResource.get("chainRecords")).hasSize(2);

            Map<String, Object> none = service.exportActor("nobody", "admin");
            assertThat((List<?>) none.get("records")).isEmpty();
            assertThat((List<?>) none.get("chainRecords")).isEmpty();
        }

        @Test
        void exportedChainCanBeIndependentlyRecomputed() {
            add("alice", "ACC-1");
            add("bob", "ACC-2");
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> chain = (List<Map<String, Object>>) service.exportActor("bob", "admin").get("chainRecords");
            String prev = AuditLogService.GENESIS;
            for (Map<String, Object> r : chain) {
                String h = Hashing.recordHash(prev, (Long) r.get("sequence"), (String) r.get("eventId"),
                        (String) r.get("eventType"), (String) r.get("actorId"), (String) r.get("resourceType"),
                        (String) r.get("resourceId"), (String) r.get("timestamp"), (String) r.get("recordedAt"),
                        (String) r.get("submittedBy"), (String) r.get("commitmentKeyId"), (String) r.get("payloadCommitment"));
                assertThat(h).isEqualTo(r.get("recordHash"));
                prev = h;
            }
        }

        @Test
        void accessReportGroupsByActorAndAccountWithinRange() {
            service.append(req("u1", "ACC-100", Instant.parse("2026-01-10T10:00:00Z"), Map.of("a", 1)), "1", "writer");
            service.append(req("u1", "ACC-100", Instant.parse("2026-01-11T10:00:00Z"), Map.of("a", 2)), "2", "writer");
            service.append(req("u2", "ACC-100", Instant.parse("2026-02-01T10:00:00Z"), Map.of("a", 3)), "3", "writer");
            service.append(new CreateAuditEventRequest("USER_LOGIN", "u1", "SESSION", "s", Map.of("a", 4), null), "4", "writer");

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> all = (List<Map<String, Object>>) service.accountAccessReport(null, null).get("results");
            assertThat(all).hasSize(2);
            assertThat(all.get(0)).containsEntry("actorId", "u1").containsEntry("accessCount", 2L)
                    .containsEntry("firstAccess", Instant.parse("2026-01-10T10:00:00Z"));

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> jan = (List<Map<String, Object>>) service.accountAccessReport(
                    Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-31T00:00:00Z")).get("results");
            assertThat(jan).hasSize(1);

            assertThatThrownBy(() -> service.accountAccessReport(Instant.parse("2026-02-01T00:00:00Z"),
                    Instant.parse("2026-01-01T00:00:00Z"))).hasMessageContaining("from");
        }

        @Test
        void queryFiltersPaginatesAndValidates() {
            for (int i = 0; i < 5; i++) {
                add("alice", "ACC-" + i);
            }
            add("bob", "ACC-9");
            assertThat(service.query("alice", null, null, null, null, null, 0, 2)).hasSize(2)
                    .extracting(e -> e.sequence()).containsExactly(5L, 4L);
            assertThat(service.query("alice", null, null, null, null, null, 2, 2)).hasSize(1);
            assertThat(service.query(null, "ACCOUNT", "ACC-9", "ACCOUNT_ACCESS", null, null, 0, 50)).hasSize(1);
            assertThat(service.query(null, null, null, null, clock.instant().minusSeconds(60),
                    clock.instant().plusSeconds(60), 0, 50)).hasSize(6);
            assertThatThrownBy(() -> service.query(null, null, null, null, null, null, -1, 10)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.query(null, null, null, null, null, null, 100_001, 10)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.query(null, null, null, null, null, null, 0, 0)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.query(null, null, null, null, null, null, 0, 201)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.query(null, null, null, null, Instant.MAX, Instant.EPOCH, 0, 10)).isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        void sqlInjectionAttemptsAreTreatedAsPlainValues() {
            add("alice", "ACC-1");
            assertThat(service.query("alice' OR '1'='1", null, null, null, null, null, 0, 50)).isEmpty();
            assertThat((List<?>) service.exportActor("x' OR 1=1 --", "admin").get("records")).isEmpty();
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isEqualTo(1);
        }
    }

    @Test
    void keyRotationKeepsOldRecordsVerifiable() {
        // Records written while v1 was active...
        add("u1", "A1");
        // ...then the active key is rotated to v2 (v1 kept for verification only).
        var rotated = new AuditProperties(props.retention(), props.security(),
                new AuditProperties.Integrity("v2", props.integrity().keys()), props.payload());
        var v2Service = new AuditLogService(jdbc, mapper, new KeyRing(rotated), policy, clock, rotated);
        var e2 = v2Service.append(req("u2", "A2", null, Map.of("a", 1)), "rot-1", "writer").event();

        assertThat(jdbc.queryForObject("SELECT commitment_key_id FROM audit_event WHERE sequence_no = 2", String.class))
                .isEqualTo("v2");
        assertThat(v2Service.verify()).isEqualTo(VerificationResponse.ok(2));
        assertThat(e2.previousHash()).isNotBlank();

        // If the old key were removed, verification must fail closed rather than pass.
        var onlyV2 = new AuditProperties(props.retention(), props.security(),
                new AuditProperties.Integrity("v2", Map.of("v2", props.integrity().keys().get("v2"))), props.payload());
        var strict = new AuditLogService(jdbc, mapper, new KeyRing(onlyV2), policy, clock, onlyV2);
        assertThat(strict.verify().violation()).isEqualTo("UNKNOWN_KEY_ID");
    }

    @Test
    void keyRingRejectsUnknownKey() {
        assertThatThrownBy(() -> new KeyRing(props).hmac("nope", "x")).isInstanceOf(IllegalStateException.class);
        assertThat(new KeyRing(props).has(null)).isFalse();
    }
}
