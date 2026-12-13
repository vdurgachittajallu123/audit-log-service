package com.example.auditlog.api;

public record VerificationResponse(
        boolean intact,
        Long firstInvalidSequence,
        String violation,
        long recordsChecked) {

    public static VerificationResponse ok(long checked) {
        return new VerificationResponse(true, null, null, checked);
    }

    public static VerificationResponse broken(long sequence, String violation, long checked) {
        return new VerificationResponse(false, sequence, violation, checked);
    }
}
