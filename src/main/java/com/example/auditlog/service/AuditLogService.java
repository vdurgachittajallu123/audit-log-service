package com.example.auditlog.service;

import com.example.auditlog.api.AppendResult;
import com.example.auditlog.api.AuditEventResponse;
import com.example.auditlog.api.CreateAuditEventRequest;
import com.example.auditlog.api.VerificationResponse;
import com.example.auditlog.config.AuditProperties;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Append-only, hash-chained audit log.
 *
 * Integrity model:
 *  - record_hash = SHA-256(previous_hash, sequence, ids, metadata, submittedBy, HMAC commitment)
 *  - payload_commitment = HMAC(original canonical payload)   (immutable, covered by record_hash)
 *  - payload_integrity  = HMAC(currently stored payload)     (updated only by audited redaction)
 *  - chain_state holds the head; it is locked (SELECT ... FOR UPDATE) for every append so
 *    concurrent writers are serialised and cannot fork the chain.
 */
@Service
public class AuditLogService {

    public static final String GENESIS = "GENESIS";
    public static final String REDACTED = "[REDACTED]";
    public static final int MAX_PAGE_SIZE = 200;
    public static final int MAX_PAGE = 100_000;

    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final KeyRing keys;
    private final PayloadPolicy policy;
    private final Clock clock;
    private final int retentionDays;

    public AuditLogService(JdbcTemplate jdbc, ObjectMapper mapper, KeyRing keys, PayloadPolicy policy,
                           Clock clock, AuditProperties props) {
        this.jdbc = jdbc;
        this.mapper = mapper;
        this.keys = keys;
        this.policy = policy;
        this.clock = clock;
        this.retentionDays = props.retention().days();
    }

    // ------------------------------------------------------------------ append

    @Transactional
    public AppendResult append(CreateAuditEventRequest r, String idempotencyKey, String submittedBy) {
        if (idempotencyKey == null || idempotencyKey.isBlank() || idempotencyKey.length() > 100) {
            throw new IllegalArgumentException("Idempotency-Key must contain 1 to 100 characters");
        }
        if (submittedBy == null || submittedBy.isBlank()) {
            throw new IllegalArgumentException("submittedBy is required");
        }

        String payload = CanonicalJson.canonicalize(r.payload(), mapper);
        policy.checkPayload(r.payload(), payload);
        Instant occurredAt = policy.resolveOccurredAt(r.timestamp()).truncatedTo(ChronoUnit.MICROS);

        // Lock the chain head first: this serialises appends AND idempotency checks.
        Head head = jdbc.queryForObject(
                "SELECT last_sequence, last_hash FROM chain_state WHERE id = 1 FOR UPDATE",
                (rs, n) -> new Head(rs.getLong(1), rs.getString(2)));

        String fingerprint = fingerprint(r, submittedBy);
        List<String> previous = jdbc.query(
                "SELECT idempotency_fingerprint FROM audit_event WHERE idempotency_key = ?",
                (rs, n) -> rs.getString(1), idempotencyKey);
        if (!previous.isEmpty()) {
            if (!Hashing.digestEquals(fingerprint, previous.get(0))) {
                throw new ConflictException("Idempotency-Key was already used with a different request");
            }
            AuditEventResponse existing = jdbc.queryForObject(
                    "SELECT * FROM audit_event WHERE idempotency_key = ?", eventMapper(), idempotencyKey);
            return new AppendResult(existing, false);
        }

        long seq = Objects.requireNonNull(head).sequence() + 1;
        String eventId = UUID.randomUUID().toString();
        Instant recordedAt = clock.instant().truncatedTo(ChronoUnit.MICROS);
        String keyId = keys.activeKeyId();
        String commitment = keys.hmac(keyId, payload);
        String hash = Hashing.recordHash(head.hash(), seq, eventId, r.eventType(), r.actorId(),
                r.resourceType(), r.resourceId(), occurredAt.toString(), recordedAt.toString(),
                submittedBy, keyId, commitment);

        jdbc.update("""
                INSERT INTO audit_event (sequence_no, event_id, event_type, actor_id, resource_type, resource_id,
                    payload_json, occurred_at, recorded_at, submitted_by, previous_hash, record_hash,
                    commitment_key_id, payload_commitment, integrity_key_id, payload_integrity, archived,
                    idempotency_key, idempotency_fingerprint)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,FALSE,?,?)""",
                seq, eventId, r.eventType(), r.actorId(), r.resourceType(), r.resourceId(), payload,
                utc(occurredAt), utc(recordedAt), submittedBy, head.hash(), hash,
                keyId, commitment, keyId, commitment, idempotencyKey, fingerprint);

        int updated = jdbc.update(
                "UPDATE chain_state SET last_sequence = ?, last_hash = ? WHERE id = 1 AND last_sequence = ?",
                seq, hash, head.sequence());
        if (updated != 1) {
            throw new IllegalStateException("Chain head moved during append");   // rolls back the insert
        }

        return new AppendResult(new AuditEventResponse(seq, eventId, r.eventType(), r.actorId(),
                r.resourceType(), r.resourceId(), parse(payload), occurredAt, recordedAt, submittedBy,
                head.hash(), hash, commitment, false), true);
    }

    private String fingerprint(CreateAuditEventRequest r, String submittedBy) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("eventType", r.eventType());
        m.put("actorId", r.actorId());
        m.put("resourceType", r.resourceType());
        m.put("resourceId", r.resourceId());
        m.put("payload", r.payload());
        m.put("timestamp", r.timestamp() == null ? null : r.timestamp().toString());
        m.put("submittedBy", submittedBy);
        return Hashing.sha256(CanonicalJson.canonicalize(m, mapper));
    }

    // ------------------------------------------------------------------- query

    @Transactional(readOnly = true)
    public List<AuditEventResponse> query(String actorId, String resourceType, String resourceId,
                                          String eventType, Instant from, Instant to, int page, int size) {
        if (page < 0 || page > MAX_PAGE) {
            throw new IllegalArgumentException("page must be between 0 and " + MAX_PAGE);
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new IllegalArgumentException("size must be between 1 and " + MAX_PAGE_SIZE);
        }
        checkRange(from, to);

        StringBuilder sql = new StringBuilder("SELECT * FROM audit_event WHERE archived = FALSE");
        List<Object> args = new ArrayList<>();
        eq(sql, args, "actor_id", actorId);
        eq(sql, args, "resource_type", resourceType);
        eq(sql, args, "resource_id", resourceId);
        eq(sql, args, "event_type", eventType);
        if (from != null) {
            sql.append(" AND occurred_at >= ?");
            args.add(utc(from));
        }
        if (to != null) {
            sql.append(" AND occurred_at <= ?");
            args.add(utc(to));
        }
        sql.append(" ORDER BY sequence_no DESC LIMIT ? OFFSET ?");
        args.add(size);
        args.add((long) page * size);
        return jdbc.query(sql.toString(), eventMapper(), args.toArray());
    }

    /** Column names are constants chosen by this class; only values are bound as parameters. */
    private static void eq(StringBuilder sql, List<Object> args, String column, String value) {
        if (value != null && !value.isBlank()) {
            sql.append(" AND ").append(column).append(" = ?");
            args.add(value);
        }
    }

    private static void checkRange(Instant from, Instant to) {
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException("from must not be after to");
        }
    }

    // ------------------------------------------------------------------ verify

    @Transactional(readOnly = true)
    public VerificationResponse verify() {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT * FROM audit_event ORDER BY sequence_no");

        String prev = GENESIS;
        long expected = 1;

        for (Map<String, Object> row : rows) {
            long checked = expected - 1;
            Stored e;
            try {
                e = Stored.of(row);
            } catch (RuntimeException ex) {
                return VerificationResponse.broken(expected, "CORRUPTED_RECORD", checked);
            }

            if (e.seq() != expected) {
                return VerificationResponse.broken(e.seq(), "SEQUENCE_GAP_OR_REORDER", checked);
            }
            if (!Objects.equals(e.prev(), prev)) {
                return VerificationResponse.broken(e.seq(), "PREVIOUS_HASH_MISMATCH", checked);
            }
            try {
                parse(e.payload());
            } catch (RuntimeException ex) {
                return VerificationResponse.broken(e.seq(), "CORRUPTED_PAYLOAD", checked);
            }
            var integrity = keys.tryHmac(e.integrityKeyId(), e.payload());
            if (integrity.isEmpty() || !keys.has(e.commitmentKeyId())) {
                return VerificationResponse.broken(e.seq(), "UNKNOWN_KEY_ID", checked);
            }
            if (!Hashing.digestEquals(integrity.get(), e.integrity())) {
                return VerificationResponse.broken(e.seq(), "PAYLOAD_INTEGRITY_MISMATCH", checked);
            }
            String recalculated = Hashing.recordHash(e.prev(), e.seq(), e.eventId(), e.eventType(), e.actorId(),
                    e.resourceType(), e.resourceId(), e.occurredAt().toString(), e.recordedAt().toString(),
                    e.submittedBy(), e.commitmentKeyId(), e.commitment());
            if (!Hashing.digestEquals(recalculated, e.hash())) {
                return VerificationResponse.broken(e.seq(), "RECORD_CONTENT_HASH_MISMATCH", checked);
            }
            prev = e.hash();
            expected++;
        }

        long last = expected - 1;
        List<Head> heads = jdbc.query("SELECT last_sequence, last_hash FROM chain_state WHERE id = 1",
                (rs, n) -> new Head(rs.getLong(1), rs.getString(2)));
        if (heads.isEmpty()) {
            return VerificationResponse.broken(last, "CHAIN_STATE_MISSING", rows.size());
        }
        Head head = heads.get(0);
        if (head.sequence() != last || !Objects.equals(head.hash(), prev)) {
            // Also catches deletion of the newest record(s) (truncation).
            return VerificationResponse.broken(last, "CHAIN_STATE_MISMATCH", rows.size());
        }
        return VerificationResponse.ok(rows.size());
    }

    // ------------------------------------------------------------------ export

    @Transactional(readOnly = true)
    public Map<String, Object> exportActor(String actorId, String exportedBy) {
        return bundle("actorId", actorId, exportedBy, jdbc.query(
                "SELECT * FROM audit_event WHERE actor_id = ? ORDER BY sequence_no", exportMapper(), actorId));
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportResource(String resourceId, String exportedBy) {
        return bundle("resourceId", resourceId, exportedBy, jdbc.query(
                "SELECT * FROM audit_event WHERE resource_id = ? ORDER BY sequence_no", exportMapper(), resourceId));
    }

    private Map<String, Object> bundle(String field, String value, String exportedBy,
                                       List<Map<String, Object>> matching) {
        Map<String, Object> b = new LinkedHashMap<>();
        b.put("formatVersion", 4);
        b.put("hashAlgorithm", "SHA-256");
        b.put("commitmentAlgorithm", "HMAC-SHA256");
        b.put("filter", Map.of("field", field, "value", value));
        b.put("exportedBy", exportedBy);
        b.put("exportedAt", clock.instant().toString());
        b.put("records", matching);

        List<Map<String, Object>> chain = List.of();
        if (!matching.isEmpty()) {
            long maxSeq = matching.stream().mapToLong(m -> (Long) m.get("sequence")).max().orElse(0);
            chain = jdbc.query("SELECT * FROM audit_event WHERE sequence_no <= ? ORDER BY sequence_no",
                    exportMapper(), maxSeq);
        }
        b.put("chainRecords", chain);
        b.put("verificationNote", "Recompute recordHash for chainRecords from GENESIS using previousHash, "
                + "metadata and payloadCommitment. Payload HMACs require the configured key.");
        b.put("privacyNote", "chainRecords can contain unrelated audit data; treat this export as confidential.");
        return b;
    }

    // --------------------------------------------------------------- retention

    /** Marks old records archived (never deletes) and records the operation in the chain itself. */
    @Transactional
    public Map<String, Object> archiveExpired(String performedBy) {
        Instant cutoff = clock.instant().minus(retentionDays, ChronoUnit.DAYS);
        int count = jdbc.update("UPDATE audit_event SET archived = TRUE WHERE occurred_at < ? AND archived = FALSE",
                utc(cutoff));

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("archivedRecords", count);
        details.put("cutoff", cutoff.toString());
        details.put("retentionDays", retentionDays);
        AppendResult meta = append(new CreateAuditEventRequest("AUDIT_RECORDS_ARCHIVED", performedBy,
                "AUDIT_LOG", "retention", details, null), "system:archive:" + UUID.randomUUID(), performedBy);

        Map<String, Object> result = new LinkedHashMap<>(details);
        result.put("auditSequence", meta.event().sequence());
        return result;
    }

    // --------------------------------------------------------------- redaction

    /**
     * Replaces top-level payload values with [REDACTED]. The commitment and record hash are
     * untouched (chain stays valid); payload_integrity is recomputed; the redaction itself is
     * appended to the chain as an AUDIT_RECORD_REDACTED event (who, what, why).
     */
    @Transactional
    public AuditEventResponse redact(long sequence, List<String> fields, String reason, String performedBy) {
        if (sequence < 1) {
            throw new IllegalArgumentException("sequence must be positive");
        }
        if (fields == null || fields.isEmpty() || fields.size() > policy.maxFields()) {
            throw new IllegalArgumentException("fields must contain 1 to " + policy.maxFields() + " names");
        }
        LinkedHashSet<String> unique = new LinkedHashSet<>(fields);
        if (unique.size() != fields.size()) {
            throw new IllegalArgumentException("fields must not contain duplicates");
        }
        for (String f : unique) {
            if (!PayloadPolicy.isValidFieldName(f)) {
                throw new IllegalArgumentException("invalid field name");
            }
        }

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT payload_json, archived FROM audit_event WHERE sequence_no = ? FOR UPDATE", sequence);
        if (rows.isEmpty()) {
            throw new NotFoundException("Audit record not found");
        }
        Map<String, Object> payload = parse(String.valueOf(rows.get(0).get("PAYLOAD_JSON")));
        for (String f : unique) {
            if (!payload.containsKey(f)) {
                throw new IllegalArgumentException("payload field not found: " + f);
            }
            payload.put(f, REDACTED);
        }

        String updated = CanonicalJson.canonicalize(payload, mapper);
        String keyId = keys.activeKeyId();
        jdbc.update("UPDATE audit_event SET payload_json = ?, payload_integrity = ?, integrity_key_id = ? "
                + "WHERE sequence_no = ?", updated, keys.hmac(keyId, updated), keyId, sequence);

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("targetSequence", sequence);
        details.put("fields", List.copyOf(unique));
        details.put("reason", reason);
        append(new CreateAuditEventRequest("AUDIT_RECORD_REDACTED", performedBy, "AUDIT_EVENT",
                Long.toString(sequence), details, null), "system:redact:" + UUID.randomUUID(), performedBy);

        return jdbc.queryForObject("SELECT * FROM audit_event WHERE sequence_no = ?", eventMapper(), sequence);
    }

    // --------------------------------------------------------------- reporting

    @Transactional(readOnly = true)
    public Map<String, Object> accountAccessReport(Instant from, Instant to) {
        checkRange(from, to);
        StringBuilder sql = new StringBuilder("""
                SELECT actor_id, resource_id, COUNT(*) AS access_count,
                       MIN(occurred_at) AS first_access, MAX(occurred_at) AS last_access
                FROM audit_event
                WHERE UPPER(event_type) = 'ACCOUNT_ACCESS' AND UPPER(resource_type) = 'ACCOUNT'""");
        List<Object> args = new ArrayList<>();
        if (from != null) {
            sql.append(" AND occurred_at >= ?");
            args.add(utc(from));
        }
        if (to != null) {
            sql.append(" AND occurred_at <= ?");
            args.add(utc(to));
        }
        sql.append(" GROUP BY actor_id, resource_id ORDER BY actor_id, resource_id");

        List<Map<String, Object>> results = jdbc.query(sql.toString(), (rs, n) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("actorId", rs.getString("actor_id"));
            m.put("resourceId", rs.getString("resource_id"));
            m.put("accessCount", rs.getLong("access_count"));
            m.put("firstAccess", instantCol(rs, "first_access"));
            m.put("lastAccess", instantCol(rs, "last_access"));
            return m;
        }, args.toArray());

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("reportType", "ACCOUNT_ACCESS");
        report.put("generatedAt", clock.instant().toString());
        report.put("from", from);
        report.put("to", to);
        report.put("assumption", "Includes ACCOUNT_ACCESS events on resourceType ACCOUNT, including archived ones.");
        report.put("results", results);
        return report;
    }

    // ----------------------------------------------------------------- mapping

    private RowMapper<AuditEventResponse> eventMapper() {
        return (rs, n) -> new AuditEventResponse(
                rs.getLong("sequence_no"), rs.getString("event_id"), rs.getString("event_type"),
                rs.getString("actor_id"), rs.getString("resource_type"), rs.getString("resource_id"),
                parse(rs.getString("payload_json")), instantCol(rs, "occurred_at"),
                instantCol(rs, "recorded_at"), rs.getString("submitted_by"),
                rs.getString("previous_hash"), rs.getString("record_hash"),
                rs.getString("payload_integrity"), rs.getBoolean("archived"));
    }

    private RowMapper<Map<String, Object>> exportMapper() {
        return (rs, n) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sequence", rs.getLong("sequence_no"));
            m.put("eventId", rs.getString("event_id"));
            m.put("eventType", rs.getString("event_type"));
            m.put("actorId", rs.getString("actor_id"));
            m.put("resourceType", rs.getString("resource_type"));
            m.put("resourceId", rs.getString("resource_id"));
            m.put("payload", parse(rs.getString("payload_json")));
            m.put("timestamp", instantCol(rs, "occurred_at").toString());
            m.put("recordedAt", instantCol(rs, "recorded_at").toString());
            m.put("submittedBy", rs.getString("submitted_by"));
            m.put("previousHash", rs.getString("previous_hash"));
            m.put("recordHash", rs.getString("record_hash"));
            m.put("commitmentKeyId", rs.getString("commitment_key_id"));
            m.put("payloadCommitment", rs.getString("payload_commitment"));
            m.put("integrityKeyId", rs.getString("integrity_key_id"));
            m.put("payloadIntegrity", rs.getString("payload_integrity"));
            m.put("archived", rs.getBoolean("archived"));
            return m;
        };
    }

    private static OffsetDateTime utc(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instantCol(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }

    Map<String, Object> parse(String json) {
        try {
            Map<String, Object> m = mapper.readValue(json, new TypeReference<LinkedHashMap<String, Object>>() {});
            if (m == null) {
                throw new IllegalStateException("Stored payload is null");
            }
            return m;
        } catch (Exception e) {
            throw new IllegalStateException("Stored audit payload is unreadable", e);
        }
    }

    private record Head(long sequence, String hash) {}

    /** Row snapshot used by verify(); built defensively so corrupted rows are reported, not thrown. */
    private record Stored(long seq, String eventId, String eventType, String actorId, String resourceType,
                          String resourceId, String payload, Instant occurredAt, Instant recordedAt,
                          String submittedBy, String prev, String hash, String commitmentKeyId,
                          String commitment, String integrityKeyId, String integrity) {

        static Stored of(Map<String, Object> r) {
            return new Stored(((Number) r.get("SEQUENCE_NO")).longValue(), str(r, "EVENT_ID"),
                    str(r, "EVENT_TYPE"), str(r, "ACTOR_ID"), str(r, "RESOURCE_TYPE"), str(r, "RESOURCE_ID"),
                    clob(r.get("PAYLOAD_JSON")), instant(r.get("OCCURRED_AT")), instant(r.get("RECORDED_AT")),
                    str(r, "SUBMITTED_BY"), str(r, "PREVIOUS_HASH"), str(r, "RECORD_HASH"),
                    str(r, "COMMITMENT_KEY_ID"), str(r, "PAYLOAD_COMMITMENT"), str(r, "INTEGRITY_KEY_ID"),
                    str(r, "PAYLOAD_INTEGRITY"));
        }

        private static String str(Map<String, Object> r, String k) {
            return (String) r.get(k);
        }

        private static String clob(Object o) {
            try {
                return o instanceof java.sql.Clob c ? c.getSubString(1, (int) c.length()) : (String) o;
            } catch (java.sql.SQLException e) {
                throw new IllegalStateException(e);
            }
        }

        private static Instant instant(Object o) {
            if (o instanceof java.time.OffsetDateTime odt) {
                return odt.toInstant().truncatedTo(ChronoUnit.MICROS);
            }
            if (o instanceof Timestamp ts) {
                return ts.toInstant();
            }
            throw new IllegalStateException("Unexpected timestamp type");
        }
    }
}
