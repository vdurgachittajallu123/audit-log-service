package com.example.auditlog.security;

import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Writes the same {"status","error","requestId"} body that ApiExceptionHandler uses. */
public final class JsonErrorWriter {

    private JsonErrorWriter() {}

    public static void write(HttpServletResponse response, int status, String message) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        String requestId = MDC.get(CorrelationIdFilter.MDC_KEY);
        response.getWriter().write("{\"status\":" + status
                + ",\"error\":\"" + escape(message) + "\""
                + ",\"requestId\":\"" + escape(requestId == null ? "none" : requestId) + "\"}");
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
