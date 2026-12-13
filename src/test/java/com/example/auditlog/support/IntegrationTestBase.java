package com.example.auditlog.support;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Instant;
import java.util.UUID;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Full application context (real security filter chain, real H2, real service) driven through MockMvc.
 * No security or persistence is mocked.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TestClockConfig.class)
public abstract class IntegrationTestBase {

    public static final RequestPostProcessor READER = httpBasic("reader", "Reader-Test-Pass1!");
    public static final RequestPostProcessor WRITER = httpBasic("writer", "Writer-Test-Pass1!");
    public static final RequestPostProcessor ADMIN = httpBasic("admin", "Admin-Test-Pass1!");

    @Autowired protected MockMvc mvc;
    @Autowired protected JdbcTemplate jdbc;
    @Autowired protected MutableClock clock;
    @Autowired protected com.example.auditlog.security.LoginAttemptService loginAttempts;

    @BeforeEach
    void resetState() {
        clock.set(Instant.now());
        loginAttempts.reset();
        jdbc.update("DELETE FROM audit_event");
        jdbc.update("UPDATE chain_state SET last_sequence = 0, last_hash = 'GENESIS' WHERE id = 1");
    }

    protected static String event(String type, String actor, String rtype, String rid, String payloadJson) {
        return """
            {"eventType":"%s","actorId":"%s","resourceType":"%s","resourceId":"%s","payload":%s}
            """.formatted(type, actor, rtype, rid, payloadJson);
    }

    protected static String accountAccess(String actor, String account) {
        return event("ACCOUNT_ACCESS", actor, "ACCOUNT", account, "{\"action\":\"viewed\",\"ip\":\"192.0.2.10\"}");
    }

    protected static MockHttpServletRequestBuilder postEvent(String body) {
        return postEvent(body, UUID.randomUUID().toString());
    }

    protected static MockHttpServletRequestBuilder postEvent(String body, String idempotencyKey) {
        return post("/audit").with(WRITER).header("Idempotency-Key", idempotencyKey)
                .contentType(MediaType.APPLICATION_JSON).content(body);
    }
}
