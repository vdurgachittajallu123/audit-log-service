package com.example.auditlog.service;

/** Mapped to HTTP 409 by ApiExceptionHandler (e.g. Idempotency-Key reused with a different body). */
public class ConflictException extends RuntimeException {
    public ConflictException(String message) {
        super(message);
    }
}
