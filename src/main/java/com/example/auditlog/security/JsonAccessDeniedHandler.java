package com.example.auditlog.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.access.AccessDeniedHandler;

import java.io.IOException;

/** 403 for authenticated callers without the required role; logged as an alertable event. */
public class JsonAccessDeniedHandler implements AccessDeniedHandler {

    private final SecurityEventLogger events;

    public JsonAccessDeniedHandler(SecurityEventLogger events) {
        this.events = events;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException ex)
            throws IOException {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        events.accessDenied(auth == null ? null : auth.getName(), request.getMethod(), request.getRequestURI());
        JsonErrorWriter.write(response, HttpServletResponse.SC_FORBIDDEN, "Access denied");
    }
}
