package com.example.auditlog.security;

import com.example.auditlog.config.AuditProperties;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Three least-privilege service identities loaded from configuration. Passwords
 * are only ever held as BCrypt hashes (either supplied pre-hashed as {bcrypt}...,
 * or hashed once at startup). Locked accounts are reported via accountNonLocked,
 * which DaoAuthenticationProvider checks before comparing passwords.
 */
public class AuditUserDetailsService implements UserDetailsService {

    private final Map<String, Account> accounts;
    private final LoginAttemptService attempts;

    public AuditUserDetailsService(AuditProperties.Security s, PasswordEncoder encoder, LoginAttemptService attempts) {
        this.attempts = attempts;
        this.accounts = List.of(
                        account(s.reader(), encoder, Roles.READER),
                        account(s.writer(), encoder, Roles.WRITER),
                        account(s.admin(), encoder, Roles.READER, Roles.ADMIN))
                .stream()
                .collect(Collectors.toUnmodifiableMap(a -> a.username.toLowerCase(Locale.ROOT), a -> a));
    }

    private static Account account(AuditProperties.Credential c, PasswordEncoder encoder, String... roles) {
        String pw = c.password();
        String hash = pw.startsWith("{bcrypt}") ? pw.substring("{bcrypt}".length()) : encoder.encode(pw);
        return new Account(c.username(), hash, roles);
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        Account a = username == null ? null : accounts.get(username.toLowerCase(Locale.ROOT));
        if (a == null) {
            throw new UsernameNotFoundException("Unknown user");
        }
        return User.withUsername(a.username)
                .password(a.hash)
                .roles(a.roles)
                .accountLocked(attempts.isLocked(a.username))
                .build();
    }

    private record Account(String username, String hash, String[] roles) {}
}
