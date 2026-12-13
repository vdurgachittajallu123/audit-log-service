package com.example.auditlog.service;

import com.example.auditlog.api.CreateAuditEventRequest;
import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** TEST-06: database failures fail closed (503, no partial writes, no SQL in responses). Uses its own DB. */
@TestPropertySource(properties = "spring.datasource.url=jdbc:h2:mem:failures;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000")
class PersistenceFailureIT extends IntegrationTestBase {

    @Autowired AuditLogService service;

    @AfterEach
    void restore() {
        jdbc.update("DELETE FROM chain_state");
        jdbc.update("INSERT INTO chain_state (id, last_sequence, last_hash) VALUES (1, 0, 'GENESIS')");
    }

    @Test
    void missingChainHeadMakesAppendFailWithoutWritingAnything() throws Exception {
        jdbc.update("DELETE FROM chain_state");
        mvc.perform(postEvent(accountAccess("u", "A")))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("Audit storage is temporarily unavailable"))
                .andExpect(content().string(not(containsString("chain_state"))))
                .andExpect(content().string(not(containsString("SQL"))));
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isZero();
    }

    @Test
    void failureAfterInsertRollsBackTheWholeAppend() {
        // The INSERT of record 2 succeeds, then the chain-head UPDATE violates a constraint.
        // The transaction must roll back the already-inserted row so the log never diverges from its head.
        service.append(new CreateAuditEventRequest("T", "a", "R", "r", Map.of("a", 1), null), "ok-1", "writer");
        jdbc.execute("ALTER TABLE chain_state ADD CONSTRAINT chk_no_second CHECK (last_sequence < 2)");
        try {
            assertThatThrownBy(() -> service.append(
                    new CreateAuditEventRequest("T", "a", "R", "r", Map.of("a", 2), null), "fail-1", "writer"))
                    .isInstanceOf(org.springframework.dao.DataAccessException.class);
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isEqualTo(1);
            assertThat(jdbc.queryForObject("SELECT last_sequence FROM chain_state WHERE id = 1", Long.class)).isEqualTo(1);
            assertThat(service.verify().intact()).isTrue();
        } finally {
            jdbc.execute("ALTER TABLE chain_state DROP CONSTRAINT chk_no_second");
        }
    }

    @Test
    void unavailableTableReturns503OnReads() throws Exception {
        jdbc.execute("ALTER TABLE audit_event RENAME TO audit_event_offline");
        try {
            mvc.perform(get("/audit").with(READER))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(content().string(not(containsString("AUDIT_EVENT"))));
            mvc.perform(get("/audit/verify").with(READER)).andExpect(status().isServiceUnavailable());
        } finally {
            jdbc.execute("ALTER TABLE audit_event_offline RENAME TO audit_event");
        }
    }
}
