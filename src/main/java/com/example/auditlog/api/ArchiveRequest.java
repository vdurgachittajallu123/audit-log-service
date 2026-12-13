package com.example.auditlog.api;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;

/** Body of POST /audit/retention/archive. An explicit confirmation prevents accidental runs. */
public record ArchiveRequest(@NotNull @AssertTrue Boolean confirm) {
}
