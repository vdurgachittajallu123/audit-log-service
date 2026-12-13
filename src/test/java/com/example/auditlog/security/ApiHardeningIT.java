package com.example.auditlog.security;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.matchesPattern;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SEC-06 / SEC-08 / TEST-03: request-size limits, security headers, CORS, correlation ids, error hygiene. */
class ApiHardeningIT extends IntegrationTestBase {

    @Test
    void oversizedBodyIsRejectedWith413BeforeAuthentication() throws Exception {
        String huge = "{\"x\":\"" + "a".repeat(40_000) + "\"}";
        mvc.perform(post("/audit").contentType(MediaType.APPLICATION_JSON).content(huge))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.status").value(413));
        mvc.perform(postEvent(huge)).andExpect(status().isPayloadTooLarge());
    }

    @Test
    void securityHeadersArePresent() throws Exception {
        mvc.perform(get("/audit").with(READER).secure(true))
                .andExpect(status().isOk())
                .andExpect(header().string("Strict-Transport-Security", containsString("max-age=31536000")))
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("Cache-Control", containsString("no-store")));
    }

    @Test
    void headersAreAlsoSentOnErrorResponses() throws Exception {
        mvc.perform(get("/audit"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Cache-Control", containsString("no-store")));
    }

    @Test
    void crossOriginPreflightIsRefused() throws Exception {
        mvc.perform(options("/audit")
                        .header("Origin", "https://evil.example")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(get("/audit").with(READER).header("Origin", "https://evil.example"))
                .andExpect(status().isForbidden());
    }

    @Test
    void safeRequestIdIsEchoedAndUnsafeOneIsReplaced() throws Exception {
        mvc.perform(get("/audit").with(READER).header("X-Request-Id", "abc12345-trace"))
                .andExpect(header().string("X-Request-Id", "abc12345-trace"));
        mvc.perform(get("/audit").with(READER).header("X-Request-Id", "bad id with spaces & <script>"))
                .andExpect(header().string("X-Request-Id", matchesPattern("^[0-9a-f-]{36}$")));
        mvc.perform(get("/audit").header("X-Request-Id", "corr-12345678"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.requestId").value("corr-12345678"));
    }

    @Test
    void errorBodiesNeverLeakInternals() throws Exception {
        mvc.perform(post("/audit/1/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fields\":[\"action\"],\"reason\":\"r\"}"))
                .andExpect(status().isNotFound())
                .andExpect(content().string(not(containsString("SELECT"))))
                .andExpect(content().string(not(containsString("org.springframework"))));
    }

    @Test
    void rateLimitHeadersAreReported() throws Exception {
        mvc.perform(get("/audit").with(READER))
                .andExpect(header().exists("X-RateLimit-Limit"))
                .andExpect(header().exists("X-RateLimit-Remaining"));
    }
}
