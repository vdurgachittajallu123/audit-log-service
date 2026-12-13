package com.example.auditlog.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CanonicalJsonTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void sortsKeysRecursivelyButKeepsArrayOrder() {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("z", 1);
        inner.put("a", 2);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("b", List.of(3, 1, 2));
        m.put("a", inner);
        assertThat(CanonicalJson.canonicalize(m, mapper)).isEqualTo("{\"a\":{\"a\":2,\"z\":1},\"b\":[3,1,2]}");
    }

    @Test
    void equivalentObjectsWithDifferentKeyOrderAreIdentical() {
        Map<String, Object> x = new LinkedHashMap<>();
        x.put("one", 1);
        x.put("two", Map.of("k", "v"));
        Map<String, Object> y = new LinkedHashMap<>();
        y.put("two", Map.of("k", "v"));
        y.put("one", 1);
        assertThat(CanonicalJson.canonicalize(x, mapper)).isEqualTo(CanonicalJson.canonicalize(y, mapper));
    }

    @Test
    void sortsObjectsNestedInsideArrays() {
        Map<String, Object> el = new LinkedHashMap<>();
        el.put("y", 1);
        el.put("x", 2);
        assertThat(CanonicalJson.canonicalize(Map.of("list", List.of(el)), mapper))
                .isEqualTo("{\"list\":[{\"x\":2,\"y\":1}]}");
    }
}
