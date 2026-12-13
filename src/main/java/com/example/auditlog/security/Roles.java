package com.example.auditlog.security;

/**
 * Least-privilege roles. Separation of duties: the WRITER service account can
 * only append events, READER can only read, and ADMIN performs privileged
 * operations (export, archive, redact) but cannot forge new events.
 */
public final class Roles {
    public static final String READER = "AUDIT_READER";
    public static final String WRITER = "AUDIT_WRITER";
    public static final String ADMIN = "AUDIT_ADMIN";

    private Roles() {}
}
