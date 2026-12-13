package com.example.auditlog.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Deterministic JSON: object keys sorted recursively, array order preserved. */
public final class CanonicalJson {

    private CanonicalJson() {}

    public static String canonicalize(Object value, ObjectMapper mapper) {
        try {
            return mapper.writeValueAsString(sort(mapper.valueToTree(value)));
        } catch (Exception e) {
            throw new IllegalArgumentException("Payload cannot be serialised as JSON", e);
        }
    }

    static JsonNode sort(JsonNode n) {
        if (n.isObject()) {
            ObjectNode o = JsonNodeFactory.instance.objectNode();
            List<String> keys = new ArrayList<>();
            n.fieldNames().forEachRemaining(keys::add);
            Collections.sort(keys);
            for (String k : keys) {
                o.set(k, sort(n.get(k)));
            }
            return o;
        }
        if (n.isArray()) {
            ArrayNode a = JsonNodeFactory.instance.arrayNode();
            n.forEach(v -> a.add(sort(v)));
            return a;
        }
        return n;
    }
}
