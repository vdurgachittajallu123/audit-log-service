package com.example.auditlog;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * TEST-10: one regression test per defect raised in the previous evaluation (scorecard dated 2026-12-11).
 * IDs match docs/TEST_MATRIX.md section "Regression".
 */
class RegressionIT extends IntegrationTestBase {

    @Value("${spring.h2.console.enabled}") boolean h2Console;

    @Test
    @DisplayName("REG-01 (SEC-02): no blank/default credentials or secrets in the shipped configuration")
    void shippedConfigHasNoBlankSecretDefaults() throws Exception {
        String yml = new ClassPathResource("application.yml").getContentAsString(StandardCharsets.UTF_8);
        for (String var : new String[] {"AUDIT_READER_PASSWORD", "AUDIT_WRITER_PASSWORD", "AUDIT_ADMIN_PASSWORD",
                "AUDIT_HMAC_KEY_V1", "AUDIT_DB_PASSWORD"}) {
            assertThat(yml).contains("${" + var + "}").doesNotContain("${" + var + ":");
        }
        assertThat(yml).doesNotContainPattern("(?m)password:\\s*$");
    }

    @Test
    @DisplayName("REG-02 (SEC-03): read, write and admin duties are separate roles")
    void rolesAreSeparated() throws Exception {
        mvc.perform(get("/audit/export/actor/u").with(READER)).andExpect(status().isForbidden());
        mvc.perform(get("/audit").with(WRITER)).andExpect(status().isForbidden());
        mvc.perform(post("/audit").with(ADMIN).header("Idempotency-Key", "reg-02")
                .contentType(MediaType.APPLICATION_JSON).content(accountAccess("u", "A")))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("REG-03 (SEC-04/09): H2 console is disabled outside the dev profile")
    void h2ConsoleDisabledByDefault() throws Exception {
        assertThat(h2Console).isFalse();
        mvc.perform(get("/h2-console").with(ADMIN)).andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("REG-04 (SEC-06): oversized requests and request floods are bounded")
    void limitsExist() throws Exception {
        mvc.perform(post("/audit").contentType(MediaType.APPLICATION_JSON).content("x".repeat(40_000)))
                .andExpect(status().isPayloadTooLarge());
        mvc.perform(get("/audit").with(READER)).andExpect(
                org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().exists("X-RateLimit-Limit"));
    }

    @Test
    @DisplayName("REG-05 (SEC-05): redaction body is a bounded, format-checked object, not an unrestricted list")
    void redactionBodyIsRestricted() throws Exception {
        mvc.perform(postEvent(accountAccess("u", "A")));
        mvc.perform(post("/audit/1/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON).content("[\"action\"]"))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("REG-06 (TEST-07): replayed POST with same Idempotency-Key does not duplicate")
    void replayDoesNotDuplicate() throws Exception {
        String body = accountAccess("u", "A");
        mvc.perform(postEvent(body, "reg-06")).andExpect(status().isCreated());
        mvc.perform(postEvent(body, "reg-06")).andExpect(status().isOk());
        mvc.perform(get("/audit").with(READER)).andExpect(jsonPath("$.length()").value(1));
    }

    @Test
    @DisplayName("REG-07 (SEC-08): security failures produce structured, correlated responses")
    void authFailureHasRequestId() throws Exception {
        mvc.perform(get("/audit")).andExpect(jsonPath("$.requestId").isNotEmpty());
    }
}
