package com.example.auditlog.security;

import com.example.auditlog.api.AuditController;
import com.example.auditlog.api.CreateAuditEventRequest;
import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * SEC-03 / SEC-04 / TEST-04: the full endpoint x role matrix (documented in docs/SECURITY_REVIEW.md),
 * plus denied methods/paths and the second (method-level) authorization layer.
 */
class AuthorizationMatrixIT extends IntegrationTestBase {

    @Autowired AuditController controller;

    enum Who { NONE, READER, WRITER, ADMIN }

    record Endpoint(String name, HttpMethod method, String path, String body, Who... allowed) {
        @Override
        public String toString() {
            return method + " " + path;
        }
    }

    static final String EVENT = "{\"eventType\":\"ACCOUNT_ACCESS\",\"actorId\":\"u\",\"resourceType\":\"ACCOUNT\",\"resourceId\":\"A\",\"payload\":{\"action\":\"viewed\"}}";

    static final List<Endpoint> ENDPOINTS = List.of(
            new Endpoint("append", HttpMethod.POST, "/audit", EVENT, Who.WRITER),
            new Endpoint("query", HttpMethod.GET, "/audit", null, Who.READER, Who.ADMIN),
            new Endpoint("verify", HttpMethod.GET, "/audit/verify", null, Who.READER, Who.ADMIN),
            new Endpoint("report", HttpMethod.GET, "/audit/compliance/access-report", null, Who.READER, Who.ADMIN),
            new Endpoint("exportActor", HttpMethod.GET, "/audit/export/actor/u", null, Who.ADMIN),
            new Endpoint("exportResource", HttpMethod.GET, "/audit/export/resource/A", null, Who.ADMIN),
            new Endpoint("archive", HttpMethod.POST, "/audit/retention/archive", "{\"confirm\":true}", Who.ADMIN),
            new Endpoint("redact", HttpMethod.POST, "/audit/1/redact", "{\"fields\":[\"action\"],\"reason\":\"r\"}", Who.ADMIN));

    static Stream<Arguments> matrix() {
        return ENDPOINTS.stream().flatMap(e -> Stream.of(Who.values())
                .map(w -> Arguments.of(e, w, List.of(e.allowed()).contains(w))));
    }

    @ParameterizedTest(name = "{0} as {1} -> allowed={2}")
    @MethodSource("matrix")
    void endpointRoleMatrix(Endpoint e, Who who, boolean allowed) throws Exception {
        // seed one record so redact/export have something to act on
        mvc.perform(postEvent(EVENT)).andExpect(status().isCreated());

        MockHttpServletRequestBuilder req = MockMvcRequestBuilders.request(e.method(), e.path());
        if (e.body() != null) {
            req.contentType(MediaType.APPLICATION_JSON).content(e.body());
        }
        if (e.method() == HttpMethod.POST && e.path().equals("/audit")) {
            req.header("Idempotency-Key", UUID.randomUUID().toString());
        }
        RequestPostProcessor auth = switch (who) {
            case READER -> READER;
            case WRITER -> WRITER;
            case ADMIN -> ADMIN;
            case NONE -> r -> r;
        };
        int code = mvc.perform(req.with(auth)).andReturn().getResponse().getStatus();

        if (who == Who.NONE) {
            assertThat(code).isEqualTo(401);
        } else if (allowed) {
            assertThat(code).as("allowed call must succeed").isBetween(200, 201);
        } else {
            assertThat(code).as("forbidden call").isEqualTo(403);
        }
    }

    @Test
    void unlistedMethodsAndPathsAreDeniedForEveryone() throws Exception {
        for (RequestPostProcessor who : List.of(READER, WRITER, ADMIN)) {
            mvc.perform(MockMvcRequestBuilders.delete("/audit/1").with(who)).andExpect(status().isForbidden());
            mvc.perform(MockMvcRequestBuilders.put("/audit").with(who)).andExpect(status().isForbidden());
            mvc.perform(MockMvcRequestBuilders.patch("/audit/1/redact").with(who)).andExpect(status().isForbidden());
            mvc.perform(MockMvcRequestBuilders.get("/admin").with(who)).andExpect(status().isForbidden());
            mvc.perform(MockMvcRequestBuilders.get("/actuator/env").with(who)).andExpect(status().isForbidden());
            mvc.perform(MockMvcRequestBuilders.get("/h2-console").with(who)).andExpect(status().isForbidden());
            mvc.perform(MockMvcRequestBuilders.get("/audit/export/actor").with(who)).andExpect(status().isForbidden());
        }
        mvc.perform(MockMvcRequestBuilders.get("/")).andExpect(status().isUnauthorized());
    }

    @Test
    void writerCannotReadBackOrTamper() throws Exception {
        mvc.perform(postEvent(EVENT)).andExpect(status().isCreated());
        mvc.perform(MockMvcRequestBuilders.get("/audit").with(WRITER)).andExpect(status().isForbidden());
        mvc.perform(MockMvcRequestBuilders.post("/audit/1/redact").with(WRITER).contentType(MediaType.APPLICATION_JSON)
                .content("{\"fields\":[\"action\"],\"reason\":\"r\"}")).andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("SELECT payload_json FROM audit_event WHERE sequence_no = 1", String.class))
                .doesNotContain("REDACTED");
    }

    @Test
    void methodSecurityIsEnforcedEvenIfUrlRulesWereBypassed() {
        try {
            SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                    "reader", "n/a", List.of(new SimpleGrantedAuthority("ROLE_AUDIT_READER"))));
            var auth = SecurityContextHolder.getContext().getAuthentication();
            assertThatThrownBy(() -> controller.redact(1, new com.example.auditlog.api.RedactionRequest(
                    List.of("a"), "r"), auth)).isInstanceOf(AccessDeniedException.class);
            assertThatThrownBy(() -> controller.append(new CreateAuditEventRequest("T", "a", "R", "r",
                    Map.of("a", 1), null), "k", auth)).isInstanceOf(AccessDeniedException.class);
            assertThatThrownBy(() -> controller.exportActor("a", auth)).isInstanceOf(AccessDeniedException.class);
            assertThat(controller.verify().intact()).isTrue();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void submittedByCannotBeSpoofedThroughTheBody() throws Exception {
        String spoof = "{\"eventType\":\"ACCOUNT_ACCESS\",\"actorId\":\"u\",\"resourceType\":\"ACCOUNT\","
                + "\"resourceId\":\"A\",\"payload\":{\"action\":\"viewed\"},\"submittedBy\":\"admin\"}";
        mvc.perform(postEvent(spoof)).andExpect(status().isBadRequest());
        mvc.perform(postEvent(EVENT)).andExpect(status().isCreated());
        assertThat(jdbc.queryForObject("SELECT submitted_by FROM audit_event WHERE sequence_no = 1", String.class))
                .isEqualTo("writer");
    }
}
