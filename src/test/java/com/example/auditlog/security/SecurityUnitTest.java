package com.example.auditlog.security;

import com.example.auditlog.config.AuditProperties;
import com.example.auditlog.support.MutableClock;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Unit tests for security building blocks, isolated from Spring. */
class SecurityUnitTest {

    private final SecurityEventLogger events = new SecurityEventLogger();

    static AuditProperties props(int maxFailures) {
        return new AuditProperties(new AuditProperties.Retention(30),
                new AuditProperties.Security(false,
                        new AuditProperties.Credential("reader", "Reader-Test-Pass1!"),
                        new AuditProperties.Credential("writer", "{bcrypt}" + new BCryptPasswordEncoder(4).encode("Writer-Test-Pass1!")),
                        new AuditProperties.Credential("admin", "Admin-Test-Pass1!"),
                        new AuditProperties.Lockout(maxFailures, Duration.ofMinutes(15)),
                        new AuditProperties.RateLimit(3), 2048, 4),
                new AuditProperties.Integrity("v1", Map.of("v1", "k".repeat(32))),
                new AuditProperties.Payload(5, 50, 8192, Duration.ofMinutes(5)));
    }

    @Test
    void logSanitizerStripsControlCharactersAndTruncates() {
        assertThat(LogSanitizer.clean("evil\r\nSECURITY_EVENT type=FAKE")).doesNotContain("\n").doesNotContain("\r");
        assertThat(LogSanitizer.clean(null)).isEqualTo("-");
        assertThat(LogSanitizer.clean("x".repeat(500))).hasSize(123).endsWith("...");
    }

    @Test
    void lockoutAfterMaxFailuresThenExpires() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        LoginAttemptService svc = new LoginAttemptService(props(3), clock, events);
        var bad = new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken("Reader", "x"), new BadCredentialsException("bad"));

        svc.onFailure(bad);
        svc.onFailure(bad);
        assertThat(svc.isLocked("reader")).isFalse();
        svc.onFailure(bad);
        assertThat(svc.isLocked("READER")).as("case-insensitive").isTrue();

        clock.advance(Duration.ofMinutes(16));
        assertThat(svc.isLocked("reader")).isFalse();
        assertThat(svc.isLocked("nobody")).isFalse();
    }

    @Test
    void successfulLoginClearsFailures() {
        MutableClock clock = new MutableClock(Instant.now());
        LoginAttemptService svc = new LoginAttemptService(props(2), clock, events);
        var bad = new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken("writer", "x"), new BadCredentialsException("bad"));
        svc.onFailure(bad);
        svc.onSuccess(new AuthenticationSuccessEvent(new UsernamePasswordAuthenticationToken("writer", "x")));
        svc.onFailure(bad);
        assertThat(svc.isLocked("writer")).isFalse();
    }

    @Test
    void userDetailsServiceAppliesRolesLockAndAcceptsPrehashedPasswords() {
        MutableClock clock = new MutableClock(Instant.now());
        LoginAttemptService attempts = new LoginAttemptService(props(1), clock, events);
        var uds = new AuditUserDetailsService(props(1).security(), new BCryptPasswordEncoder(4), attempts);

        var admin = uds.loadUserByUsername("ADMIN");
        assertThat(admin.getAuthorities()).extracting(Object::toString)
                .containsExactlyInAnyOrder("ROLE_AUDIT_READER", "ROLE_AUDIT_ADMIN");
        assertThat(admin.getPassword()).startsWith("$2a$").doesNotContain("Admin-Test-Pass1!");

        var writer = uds.loadUserByUsername("writer");
        assertThat(writer.getAuthorities()).extracting(Object::toString).containsExactly("ROLE_AUDIT_WRITER");
        assertThat(new BCryptPasswordEncoder().matches("Writer-Test-Pass1!", writer.getPassword())).isTrue();

        attempts.onFailure(new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken("reader", "x"), new BadCredentialsException("bad")));
        assertThat(uds.loadUserByUsername("reader").isAccountNonLocked()).isFalse();

        assertThatThrownBy(() -> uds.loadUserByUsername("ghost")).isInstanceOf(UsernameNotFoundException.class);
        assertThatThrownBy(() -> uds.loadUserByUsername(null)).isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void rateLimitFilterResetsEachMinute() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        RateLimitFilter f = new RateLimitFilter(2, clock, events);
        assertThat(call(f).getStatus()).isEqualTo(200);
        assertThat(call(f).getStatus()).isEqualTo(200);
        MockHttpServletResponse limited = call(f);
        assertThat(limited.getStatus()).isEqualTo(429);
        assertThat(limited.getHeader("Retry-After")).isNotNull();
        clock.advance(Duration.ofSeconds(61));
        assertThat(call(f).getStatus()).isEqualTo(200);
    }

    @Test
    void requestSizeFilterRejectsDeclaredAndStreamedOversizeBodies() throws Exception {
        RequestSizeLimitFilter f = new RequestSizeLimitFilter(10, events);
        MockHttpServletRequest declared = new MockHttpServletRequest("POST", "/audit");
        declared.setContent(new byte[11]);
        MockHttpServletResponse res = new MockHttpServletResponse();
        f.doFilter(declared, res, new MockFilterChain());
        assertThat(res.getStatus()).isEqualTo(413);

        // Chunked request: no Content-Length, so the limit is enforced while reading.
        MockHttpServletRequest chunked = new MockHttpServletRequest("POST", "/audit") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        chunked.setContent(new byte[50]);
        MockHttpServletResponse res2 = new MockHttpServletResponse();
        f.doFilter(chunked, res2, (rq, rs) -> {
            var in = rq.getInputStream();
            assertThatThrownBy(() -> {
                while (in.read() != -1) { /* drain */ }
            }).isInstanceOf(IOException.class);
        });
    }

    @Test
    void httpsFilterBlocksPlainHttpOnlyWhenRequired() throws Exception {
        MockHttpServletRequest plain = new MockHttpServletRequest("GET", "/audit");
        MockHttpServletResponse r1 = new MockHttpServletResponse();
        new HttpsEnforcementFilter(true, events).doFilter(plain, r1, new MockFilterChain());
        assertThat(r1.getStatus()).isEqualTo(403);
        assertThat(r1.getContentAsString()).contains("HTTPS is required");

        MockHttpServletRequest secure = new MockHttpServletRequest("GET", "/audit");
        secure.setSecure(true);
        MockHttpServletResponse r2 = new MockHttpServletResponse();
        new HttpsEnforcementFilter(true, events).doFilter(secure, r2, new MockFilterChain());
        assertThat(r2.getStatus()).isEqualTo(200);

        MockHttpServletResponse r3 = new MockHttpServletResponse();
        new HttpsEnforcementFilter(false, events).doFilter(plain, r3, new MockFilterChain());
        assertThat(r3.getStatus()).isEqualTo(200);
    }

    private static MockHttpServletResponse call(RateLimitFilter f) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/audit");
        req.setRemoteAddr("198.51.100.7");
        MockHttpServletResponse res = new MockHttpServletResponse();
        f.doFilter(req, res, new MockFilterChain());
        return res;
    }
}
