package com.example.auditlog.api;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.List;

/** Body of POST /audit/{sequence}/redact. Field names are format-checked; reason is mandatory. */
public record RedactionRequest(
        @NotEmpty @Size(max = 50) List<@NotBlank @Pattern(regexp = "^[A-Za-z0-9_.-]{1,100}$") String> fields,
        @NotBlank @Size(max = 300) @Pattern(regexp = "^[^\\p{Cntrl}]+$") String reason) {
}
