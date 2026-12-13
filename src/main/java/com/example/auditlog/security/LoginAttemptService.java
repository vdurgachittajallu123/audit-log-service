package com.example.auditlog.security;

import com.example.auditlog.config.AuditProperties;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Temporary account lockout after repeated bad passwords (brute-force protection).
 * Driven by Spring Security's authentication events, so it covers every login path.
 * Unknown usernames are tracked too, so responses do not reveal which accounts exist.
 */
@Component
public class LoginAttemptService {

    private static final int MAX_TRACKED = 10_000;

    private final int maxFailures;
    private final Duration lockDuration;
    private final Clock clock;
    private final SecurityEventLogger events;
    private final Map<String, Attempts> attempts = new ConcurrentHashMap<>();

    public LoginAttemptService(AuditProperties props, Clock clock, SecurityEventLogger events) {
        this.maxFailures = props.security().lockout().maxFailures();
        this.lockDuration = props.security().lockout().duration();
        this.clock = clock;
        this.events = events;
    }

    @EventListener
    public void onFailure(AuthenticationFailureBadCredentialsEvent event) {
        String user = key(event.getAuthentication().getName());
        events.authFailure(user, "-", "BAD_CREDENTIALS");
        if (attempts.size() > MAX_TRACKED) {
            attempts.entrySet().removeIf(e -> !isLockedAt(e.getValue(), clock.instant()));
        }
        Attempts a = attempts.compute(user, (k, old) -> {
            Attempts n = old == null ? new Attempts(0, null) : old;
            int failures = n.failures + 1;
            Instant until = failures >= maxFailures ? clock.instant().plus(lockDuration) : n.lockedUntil;
            return new Attempts(failures, until);
        });
        if (a.failures == maxFailures) {
            events.accountLocked(user);
        }
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        String user = key(event.getAuthentication().getName());
        attempts.remove(user);
        events.authSuccess(user);
    }

    public boolean isLocked(String username) {
        Attempts a = attempts.get(key(username));
        if (a == null) {
            return false;
        }
        if (a.lockedUntil != null && !isLockedAt(a, clock.instant())) {
            attempts.remove(key(username), a);   // lock expired: start over
            return false;
        }
        return a.lockedUntil != null;
    }

    /** Operational unlock of all accounts (also used to isolate tests). */
    public void reset() {
        attempts.clear();
    }

    private static boolean isLockedAt(Attempts a, Instant now) {
        return a.lockedUntil != null && now.isBefore(a.lockedUntil);
    }

    private static String key(String username) {
        return username == null ? "" : username.toLowerCase(Locale.ROOT);
    }

    private record Attempts(int failures, Instant lockedUntil) {}
}
