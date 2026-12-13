package com.example.auditlog.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Fixed-window rate limiter per client address, applied before authentication so
 * it also throttles password guessing. Returns 429 with Retry-After.
 * In-memory: a multi-instance deployment needs a shared store (documented limitation).
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private static final int MAX_TRACKED_CLIENTS = 10_000;

    private final int limitPerMinute;
    private final Clock clock;
    private final SecurityEventLogger events;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    public RateLimitFilter(int limitPerMinute, Clock clock, SecurityEventLogger events) {
        this.limitPerMinute = limitPerMinute;
        this.clock = clock;
        this.events = events;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long minute = clock.millis() / 60_000;
        if (windows.size() > MAX_TRACKED_CLIENTS) {
            windows.entrySet().removeIf(e -> e.getValue().minute != minute);
        }
        Window w = windows.compute(request.getRemoteAddr(),
                (k, old) -> old == null || old.minute != minute ? new Window(minute) : old);
        int used = w.count.incrementAndGet();
        response.setHeader("X-RateLimit-Limit", Integer.toString(limitPerMinute));
        response.setHeader("X-RateLimit-Remaining", Integer.toString(Math.max(0, limitPerMinute - used)));
        if (used > limitPerMinute) {
            long retryAfter = 60 - (clock.millis() / 1000) % 60;
            response.setHeader("Retry-After", Long.toString(retryAfter));
            events.rejected("RATE_LIMITED", request.getRemoteAddr(), request.getRequestURI());
            JsonErrorWriter.write(response, 429, "Too many requests");
            return;
        }
        chain.doFilter(request, response);
    }

    private static final class Window {
        final long minute;
        final AtomicInteger count = new AtomicInteger();

        Window(long minute) {
            this.minute = minute;
        }
    }
}
