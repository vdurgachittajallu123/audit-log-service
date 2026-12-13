package com.example.auditlog.config;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SEC-04 / SEC-09: the H2 console exists only in the dev profile and only for ADMIN. */
@ActiveProfiles({"test", "dev"})
@TestPropertySource(properties = "spring.datasource.url=jdbc:h2:mem:devprofile;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000")
class DevProfileIT extends IntegrationTestBase {

    @Test
    void h2ConsoleIsAdminOnlyInDev() throws Exception {
        mvc.perform(get("/h2-console/")).andExpect(status().isUnauthorized());
        mvc.perform(get("/h2-console/").with(READER)).andExpect(status().isForbidden());
        mvc.perform(get("/h2-console/").with(WRITER)).andExpect(status().isForbidden());
        int adminStatus = mvc.perform(get("/h2-console/").with(ADMIN)).andReturn().getResponse().getStatus();
        assertThat(adminStatus).as("admin passes authorization (MockMvc has no H2 servlet, so 404)").isNotIn(401, 403);
    }
}
