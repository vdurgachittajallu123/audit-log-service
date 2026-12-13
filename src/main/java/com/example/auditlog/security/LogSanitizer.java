package com.example.auditlog.security;

/** Neutralises CR/LF and control characters so user input cannot forge log lines. */
public final class LogSanitizer {

    private static final int MAX = 120;

    private LogSanitizer() {}

    public static String clean(String value) {
        if (value == null) {
            return "-";
        }
        StringBuilder sb = new StringBuilder(Math.min(value.length(), MAX));
        for (int i = 0; i < value.length() && sb.length() < MAX; i++) {
            char c = value.charAt(i);
            sb.append(Character.isISOControl(c) ? '_' : c);
        }
        if (value.length() > MAX) {
            sb.append("...");
        }
        return sb.toString();
    }
}
