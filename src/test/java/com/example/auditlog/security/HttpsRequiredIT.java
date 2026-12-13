package com.example.auditlog.security;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SEC-09: with require-https (prod profile behaviour) plain HTTP is refused before credentials are read. */
@TestPropertySource(properties = {
        "audit.security.require-https=true",
        "spring.datasource.url=jdbc:h2:mem:https;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000"})
class HttpsRequiredIT extends IntegrationTestBase {

    @Test
    void plainHttpIsRefusedAndHttpsWorks() throws Exception {
        mvc.perform(get("/audit").with(READER).secure(false))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("HTTPS is required"));
        mvc.perform(get("/audit").with(READER).secure(true)).andExpect(status().isOk());
    }
}
