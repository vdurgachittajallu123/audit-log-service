package com.example.auditlog.security;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SEC-02 / TEST-04: missing, invalid, forged, malformed and brute-forced credentials. */
class AuthenticationIT extends IntegrationTestBase {

    static String basic(String raw) {
        return "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void missingCredentialsReturn401WithChallengeAndJsonBody() throws Exception {
        mvc.perform(get("/audit"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", containsString("Basic realm=\"audit-log-service\"")))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Authentication required"))
                .andExpect(jsonPath("$.requestId").isNotEmpty());
    }

    @Test
    void wrongPasswordReturns401() throws Exception {
        mvc.perform(get("/audit").with(httpBasic("reader", "Wrong-Pass-123!"))).andExpect(status().isUnauthorized());
    }

    @Test
    void unknownUserGetsSameResponseAsWrongPassword() throws Exception {
        String unknown = mvc.perform(get("/audit").with(httpBasic("ghost", "Whatever-123!")))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        String wrong = mvc.perform(get("/audit").with(httpBasic("reader", "Whatever-123!")))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        // identical error text => no username enumeration (request ids differ, so compare the error field)
        org.assertj.core.api.Assertions.assertThat(unknown.replaceAll("\"requestId\":\"[^\"]+\"", ""))
                .isEqualTo(wrong.replaceAll("\"requestId\":\"[^\"]+\"", ""));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "Basic not-base64!!!",
        "Basic ",
        "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJBVURJVF9BRE1JTiJ9.",
        "Digest username=\"admin\"",
        "admin:Admin-Test-Pass1!"
    })
    void malformedOrForgedAuthorizationHeadersAreRejected(String headerValue) throws Exception {
        mvc.perform(get("/audit/verify").header("Authorization", headerValue))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(not(containsString("Exception"))));
    }

    @Test
    void basicWithoutColonOrEmptyPasswordIsRejected() throws Exception {
        mvc.perform(get("/audit").header("Authorization", basic("readeronly"))).andExpect(status().isUnauthorized());
        mvc.perform(get("/audit").header("Authorization", basic("reader:"))).andExpect(status().isUnauthorized());
        mvc.perform(get("/audit").header("Authorization", basic(":Reader-Test-Pass1!"))).andExpect(status().isUnauthorized());
    }

    @Test
    void passwordIsCaseSensitiveAndNotTrimmed() throws Exception {
        mvc.perform(get("/audit").with(httpBasic("reader", "reader-test-pass1!"))).andExpect(status().isUnauthorized());
        mvc.perform(get("/audit").with(httpBasic("reader", " Reader-Test-Pass1!"))).andExpect(status().isUnauthorized());
    }

    @Test
    void validCredentialsSucceed() throws Exception {
        mvc.perform(get("/audit").with(READER)).andExpect(status().isOk());
    }

    @Test
    void accountLocksAfterFiveFailuresEvenForCorrectPasswordThenUnlocks() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(get("/audit").with(httpBasic("reader", "Wrong-Pass-" + i + "!A"))).andExpect(status().isUnauthorized());
        }
        // Correct password is refused while locked.
        mvc.perform(get("/audit").with(READER)).andExpect(status().isUnauthorized());
        // Other accounts are unaffected.
        mvc.perform(get("/audit").with(ADMIN)).andExpect(status().isOk());

        clock.advance(Duration.ofMinutes(16));
        mvc.perform(get("/audit").with(READER)).andExpect(status().isOk());
    }

    @Test
    void successfulLoginResetsFailureCounter() throws Exception {
        for (int i = 0; i < 4; i++) {
            mvc.perform(get("/audit").with(httpBasic("writer", "Bad-Pass-" + i + "!A"))).andExpect(status().isUnauthorized());
        }
        mvc.perform(postEvent(accountAccess("u", "A"))).andExpect(status().isCreated());
        mvc.perform(get("/audit").with(httpBasic("writer", "Bad-Pass-9!A"))).andExpect(status().isUnauthorized());
        mvc.perform(postEvent(accountAccess("u", "B"))).andExpect(status().isCreated());
    }

    @Test
    void noSessionCookieIsIssued() throws Exception {
        mvc.perform(get("/audit").with(READER))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("Set-Cookie"));
    }
}
