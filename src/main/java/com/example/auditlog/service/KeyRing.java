package com.example.auditlog.service;

import com.example.auditlog.config.AuditProperties;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;

/**
 * HMAC key ring with key ids, so keys can be rotated: new records use the active key,
 * existing records are still verified with the key id stored on the row.
 * Keys come only from configuration (environment variables), never from source.
 */
@Component
public class KeyRing {

    private final String activeKeyId;
    private final Map<String, String> keys;

    public KeyRing(AuditProperties props) {
        this.activeKeyId = props.integrity().activeKeyId();
        this.keys = Map.copyOf(props.integrity().keys());
    }

    public String activeKeyId() {
        return activeKeyId;
    }

    public String hmac(String keyId, String data) {
        String key = keys.get(keyId);
        if (key == null) {
            throw new IllegalStateException("Unknown HMAC key id");
        }
        return Hashing.hmacSha256(data, key);
    }

    public boolean has(String keyId) {
        return keyId != null && keys.containsKey(keyId);
    }

    public Optional<String> tryHmac(String keyId, String data) {
        return keys.containsKey(keyId) ? Optional.of(hmac(keyId, data)) : Optional.empty();
    }
}
