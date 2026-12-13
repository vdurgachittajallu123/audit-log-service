package com.example.auditlog.security;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import java.time.Duration;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SEC-06: throttling applies before authentication, so it also slows password guessing. */
@TestPropertySource(properties = {
        "audit.security.rate-limit.requests-per-minute=5",
        "spring.datasource.url=jdbc:h2:mem:ratelimit;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000"})
class RateLimitIT extends IntegrationTestBase {

    @Test
    void sixthRequestInAMinuteIsThrottledThenRecovers() throws Exception {
        clock.advance(Duration.ofMinutes(1));   // fresh window
        for (int i = 0; i < 5; i++) {
            mvc.perform(get("/audit").with(READER)).andExpect(status().isOk());
        }
        mvc.perform(get("/audit").with(READER))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.status").value(429));
        // anonymous / brute-force attempts are throttled too
        mvc.perform(get("/audit").with(httpBasic("admin", "guess-1"))).andExpect(status().isTooManyRequests());

        clock.advance(Duration.ofMinutes(1));
        mvc.perform(get("/audit").with(READER)).andExpect(status().isOk());
    }
}
