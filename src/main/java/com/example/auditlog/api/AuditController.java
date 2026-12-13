package com.example.auditlog.api;

import com.example.auditlog.security.SecurityEventLogger;
import com.example.auditlog.service.AuditLogService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * REST API. Every method repeats its role requirement with @PreAuthorize (the URL rules in
 * SecurityConfig are the first layer). State-changing endpoints only consume application/json.
 * Identities used for accountability (submittedBy / performedBy) come from the authenticated
 * principal, never from the request body.
 */
@RestController
@RequestMapping(path = "/audit", produces = MediaType.APPLICATION_JSON_VALUE)
@Validated
public class AuditController {

    private static final String SAFE_ID = "^[^\\p{Cntrl}/\\\\]{1,200}$";

    private final AuditLogService service;
    private final SecurityEventLogger events;

    public AuditController(AuditLogService service, SecurityEventLogger events) {
        this.service = service;
        this.events = events;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasRole('AUDIT_WRITER')")
    public ResponseEntity<AuditEventResponse> append(
            @Valid @RequestBody CreateAuditEventRequest request,
            @RequestHeader("Idempotency-Key") @NotBlank @Size(max = 100)
            @Pattern(regexp = "^[A-Za-z0-9._:-]+$") String idempotencyKey,
            Authentication auth) {
        AppendResult result = service.append(request, idempotencyKey, auth.getName());
        return ResponseEntity.status(result.created() ? HttpStatus.CREATED : HttpStatus.OK)
                .header("Idempotent-Replay", Boolean.toString(!result.created()))
                .body(result.event());
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('AUDIT_READER','AUDIT_ADMIN')")
    public List<AuditEventResponse> query(
            @RequestParam(required = false) @Size(max = 200) String actorId,
            @RequestParam(required = false) @Size(max = 120) String resourceType,
            @RequestParam(required = false) @Size(max = 200) String resourceId,
            @RequestParam(required = false) @Size(max = 120) String eventType,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(defaultValue = "0") @Min(0) @Max(AuditLogService.MAX_PAGE) int page,
            @RequestParam(defaultValue = "50") @Min(1) @Max(AuditLogService.MAX_PAGE_SIZE) int size) {
        return service.query(actorId, resourceType, resourceId, eventType, from, to, page, size);
    }

    @GetMapping("/verify")
    @PreAuthorize("hasAnyRole('AUDIT_READER','AUDIT_ADMIN')")
    public VerificationResponse verify() {
        return service.verify();
    }

    @GetMapping("/export/actor/{actorId}")
    @PreAuthorize("hasRole('AUDIT_ADMIN')")
    public Map<String, Object> exportActor(@PathVariable @Pattern(regexp = SAFE_ID) String actorId,
                                           Authentication auth) {
        events.privilegedAction(auth.getName(), "EXPORT_ACTOR", actorId);
        return service.exportActor(actorId, auth.getName());
    }

    @GetMapping("/export/resource/{resourceId}")
    @PreAuthorize("hasRole('AUDIT_ADMIN')")
    public Map<String, Object> exportResource(@PathVariable @Pattern(regexp = SAFE_ID) String resourceId,
                                              Authentication auth) {
        events.privilegedAction(auth.getName(), "EXPORT_RESOURCE", resourceId);
        return service.exportResource(resourceId, auth.getName());
    }

    @PostMapping(path = "/retention/archive", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasRole('AUDIT_ADMIN')")
    public Map<String, Object> archive(@Valid @RequestBody ArchiveRequest request, Authentication auth) {
        events.privilegedAction(auth.getName(), "ARCHIVE", "retention");
        return service.archiveExpired(auth.getName());
    }

    @PostMapping(path = "/{sequence}/redact", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasRole('AUDIT_ADMIN')")
    public AuditEventResponse redact(@PathVariable @Positive long sequence,
                                     @Valid @RequestBody RedactionRequest request,
                                     Authentication auth) {
        events.privilegedAction(auth.getName(), "REDACT", Long.toString(sequence));
        return service.redact(sequence, request.fields(), request.reason(), auth.getName());
    }

    @GetMapping("/compliance/access-report")
    @PreAuthorize("hasAnyRole('AUDIT_READER','AUDIT_ADMIN')")
    public Map<String, Object> accessReport(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to) {
        return service.accountAccessReport(from, to);
    }
}
