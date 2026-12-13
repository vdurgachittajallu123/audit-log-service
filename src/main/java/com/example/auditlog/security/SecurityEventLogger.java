package com.example.auditlog.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Single place for security-relevant log lines. Every line starts with
 * "SECURITY_EVENT type=..." so it can be alerted on, carries the request id via
 * MDC, and never contains passwords, HMAC keys or payload data.
 */
@Component
public class SecurityEventLogger {

    private static final Logger LOG = LoggerFactory.getLogger("SECURITY");

    public void authFailure(String username, String remote, String reason) {
        LOG.warn("SECURITY_EVENT type=AUTH_FAILURE user={} remote={} reason={}",
                LogSanitizer.clean(username), LogSanitizer.clean(remote), LogSanitizer.clean(reason));
    }

    public void authSuccess(String username) {
        LOG.info("SECURITY_EVENT type=AUTH_SUCCESS user={}", LogSanitizer.clean(username));
    }

    public void accountLocked(String username) {
        LOG.warn("SECURITY_EVENT type=ACCOUNT_LOCKED user={}", LogSanitizer.clean(username));
    }

    public void accessDenied(String username, String method, String path) {
        LOG.warn("SECURITY_EVENT type=ACCESS_DENIED user={} method={} path={}",
                LogSanitizer.clean(username), LogSanitizer.clean(method), LogSanitizer.clean(path));
    }

    public void rejected(String type, String remote, String path) {
        LOG.warn("SECURITY_EVENT type={} remote={} path={}",
                LogSanitizer.clean(type), LogSanitizer.clean(remote), LogSanitizer.clean(path));
    }

    public void privilegedAction(String username, String action, String target) {
        LOG.info("SECURITY_EVENT type=PRIVILEGED_ACTION user={} action={} target={}",
                LogSanitizer.clean(username), LogSanitizer.clean(action), LogSanitizer.clean(target));
    }
}
