package com.example.auditlog.service;

/** Mapped to HTTP 404 by ApiExceptionHandler. */
public class NotFoundException extends RuntimeException {
    public NotFoundException(String message) {
        super(message);
    }
}
