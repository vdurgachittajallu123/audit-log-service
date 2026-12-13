package com.example.auditlog.service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Pure cryptographic helpers (no Spring). SHA-256 for chaining, HMAC-SHA256 for payload commitments. */
public final class Hashing {

    private Hashing() {}

    public static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String hmacSha256(String data, String secret) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("HMAC secret must not be empty");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** Constant-time comparison of two hex digests. */
    public static boolean digestEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Record hash. Every field is length-prefixed ("len:value") so that moving characters
     * between adjacent fields always changes the hash. The mutable payload is NOT hashed
     * directly; the immutable HMAC commitment to the original payload is, which allows
     * redaction without breaking the chain.
     */
    public static String recordHash(String previousHash, long sequence, String eventId, String eventType,
                                    String actorId, String resourceType, String resourceId,
                                    String occurredAt, String recordedAt, String submittedBy,
                                    String commitmentKeyId, String payloadCommitment) {
        return sha256(p(previousHash) + p(Long.toString(sequence)) + p(eventId) + p(eventType)
                + p(actorId) + p(resourceType) + p(resourceId) + p(occurredAt) + p(recordedAt)
                + p(submittedBy) + p(commitmentKeyId) + p(payloadCommitment));
    }

    static String p(String s) {
        String v = s == null ? "" : s;
        return v.length() + ":" + v;
    }
}
