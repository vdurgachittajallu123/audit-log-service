package com.example.auditlog.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.io.IOException;

/** 401 for missing, malformed, wrong, unknown or locked credentials. The message is deliberately generic. */
public class JsonAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final SecurityEventLogger events;

    public JsonAuthenticationEntryPoint(SecurityEventLogger events) {
        this.events = events;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
            throws IOException {
        events.rejected("UNAUTHENTICATED:" + ex.getClass().getSimpleName(), request.getRemoteAddr(),
                request.getRequestURI());
        response.setHeader("WWW-Authenticate", "Basic realm=\"audit-log-service\"");
        JsonErrorWriter.write(response, HttpServletResponse.SC_UNAUTHORIZED, "Authentication required");
    }
}
