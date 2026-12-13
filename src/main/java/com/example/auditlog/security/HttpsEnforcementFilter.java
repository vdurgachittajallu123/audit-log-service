package com.example.auditlog.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/** When audit.security.require-https=true (prod profile) plain HTTP is refused before authentication. */
public class HttpsEnforcementFilter extends OncePerRequestFilter {

    private final boolean requireHttps;
    private final SecurityEventLogger events;

    public HttpsEnforcementFilter(boolean requireHttps, SecurityEventLogger events) {
        this.requireHttps = requireHttps;
        this.events = events;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (requireHttps && !request.isSecure()) {
            events.rejected("HTTPS_REQUIRED", request.getRemoteAddr(), request.getRequestURI());
            JsonErrorWriter.write(response, HttpServletResponse.SC_FORBIDDEN, "HTTPS is required");
            return;
        }
        chain.doFilter(request, response);
    }
}
