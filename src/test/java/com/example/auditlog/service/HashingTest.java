package com.example.auditlog.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HashingTest {

    private static final String K1 = "test-hmac-key-v1-at-least-32-bytes-long!!";
    private static final String K2 = "test-hmac-key-v2-at-least-32-bytes-long!!";

    @Test
    void sha256MatchesKnownVector() {
        assertThat(Hashing.sha256("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void hmacMatchesRfc4231TestCase2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        assertThat(Hashing.hmacSha256("what do ya want for nothing?", "Jefe"))
                .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    @Test
    void hmacDependsOnKeyAndData() {
        assertThat(Hashing.hmacSha256("{}", K1)).isNotEqualTo(Hashing.hmacSha256("{}", K2));
        assertThat(Hashing.hmacSha256("{\"a\":1}", K1)).isNotEqualTo(Hashing.hmacSha256("{\"a\":2}", K1));
    }

    @Test
    void hmacRejectsMissingSecret() {
        assertThatThrownBy(() -> Hashing.hmacSha256("x", "")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Hashing.hmacSha256("x", null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void lengthPrefixingPreventsFieldBoundaryCollisions() {
        String a = Hashing.recordHash("p", 1, "id", "ab", "c", "t", "r", "o", "w", "s", "k", "c1");
        String b = Hashing.recordHash("p", 1, "id", "a", "bc", "t", "r", "o", "w", "s", "k", "c1");
        assertThat(a).isNotEqualTo(b);
    }

    @Test
    void recordHashIsDeterministicAndCoversEveryField() {
        String base = Hashing.recordHash("p", 1, "id", "T", "A", "RT", "RID", "o", "w", "s", "k", "c");
        assertThat(base).hasSize(64)
                .isEqualTo(Hashing.recordHash("p", 1, "id", "T", "A", "RT", "RID", "o", "w", "s", "k", "c"));
        assertThat(base).isNotEqualTo(Hashing.recordHash("x", 1, "id", "T", "A", "RT", "RID", "o", "w", "s", "k", "c"));
        assertThat(base).isNotEqualTo(Hashing.recordHash("p", 2, "id", "T", "A", "RT", "RID", "o", "w", "s", "k", "c"));
        assertThat(base).isNotEqualTo(Hashing.recordHash("p", 1, "id", "T", "A", "RT", "RID", "o", "w", "X", "k", "c"));
        assertThat(base).isNotEqualTo(Hashing.recordHash("p", 1, "id", "T", "A", "RT", "RID", "o", "w", "s", "k2", "c"));
        assertThat(base).isNotEqualTo(Hashing.recordHash("p", 1, "id", "T", "A", "RT", "RID", "o", "w", "s", "k", "c2"));
    }

    @Test
    void nullFieldsAreEncodedSafely() {
        assertThat(Hashing.p(null)).isEqualTo("0:");
    }

    @Test
    void digestEqualsIsNullSafe() {
        assertThat(Hashing.digestEquals("ab", "ab")).isTrue();
        assertThat(Hashing.digestEquals("ab", "ac")).isFalse();
        assertThat(Hashing.digestEquals(null, "ab")).isFalse();
        assertThat(Hashing.digestEquals("ab", null)).isFalse();
    }
}
