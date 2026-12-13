package com.example.auditlog.config;

import com.example.auditlog.security.AuditUserDetailsService;
import com.example.auditlog.security.HttpsEnforcementFilter;
import com.example.auditlog.security.JsonAccessDeniedHandler;
import com.example.auditlog.security.JsonAuthenticationEntryPoint;
import com.example.auditlog.security.LoginAttemptService;
import com.example.auditlog.security.RateLimitFilter;
import com.example.auditlog.security.RequestSizeLimitFilter;
import com.example.auditlog.security.SecurityEventLogger;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.time.Clock;

import static com.example.auditlog.security.Roles.ADMIN;
import static com.example.auditlog.security.Roles.READER;
import static com.example.auditlog.security.Roles.WRITER;

/**
 * Security filter chain. Every endpoint is classified explicitly below (see also
 * docs/SECURITY_REVIEW.md); anything not listed is denied. Controller methods carry
 * matching @PreAuthorize rules, so authorization is enforced twice (defence in depth).
 *
 * Request pipeline: CorrelationId -> HTTPS check -> size limit -> rate limit ->
 * HTTP Basic (lockout-aware) -> URL authorization -> method authorization -> controller.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    public PasswordEncoder passwordEncoder(AuditProperties props,
                                           @Value("${spring.datasource.password:}") String dbPassword) {
        ConfigValidator.validate(props);   // fail closed before any user is created
        ConfigValidator.validateDatabasePassword(dbPassword);
        return new BCryptPasswordEncoder(props.security().bcryptStrength());
    }

    @Bean
    public UserDetailsService userDetailsService(AuditProperties props, PasswordEncoder encoder,
                                                 LoginAttemptService attempts) {
        return new AuditUserDetailsService(props.security(), encoder, attempts);
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        // A configuration with NO allowed origins: any cross-origin browser request (and every
        // preflight) is rejected with 403. Server-to-server clients and Postman send no Origin.
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", new CorsConfiguration());
        return source;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, AuditProperties props, Clock clock,
                                                   SecurityEventLogger events,
                                                   @Value("${spring.h2.console.enabled:false}") boolean h2Console)
            throws Exception {

        var s = props.security();

        http
            // CSRF tokens are not used: the API is stateless (no session, no cookies), and every
            // state-changing endpoint only accepts Content-Type application/json, which a cross-site
            // HTML form cannot send without a CORS preflight that this service never approves.
            .csrf(csrf -> csrf.disable())
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .requestCache(rc -> rc.disable())
            .formLogin(f -> f.disable())
            .logout(l -> l.disable())
            .anonymous(a -> a.disable())

            .addFilterBefore(new HttpsEnforcementFilter(s.requireHttps(), events), BasicAuthenticationFilter.class)
            .addFilterBefore(new RequestSizeLimitFilter(s.maxRequestBytes(), events), BasicAuthenticationFilter.class)
            .addFilterBefore(new RateLimitFilter(s.rateLimit().requestsPerMinute(), clock, events),
                    BasicAuthenticationFilter.class)

            .httpBasic(b -> b
                    .realmName("audit-log-service")
                    .authenticationEntryPoint(new JsonAuthenticationEntryPoint(events)))
            .exceptionHandling(e -> e
                    .authenticationEntryPoint(new JsonAuthenticationEntryPoint(events))
                    .accessDeniedHandler(new JsonAccessDeniedHandler(events)))

            .headers(h -> h
                    .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31_536_000))
                    .contentSecurityPolicy(csp -> csp.policyDirectives(h2Console
                            ? "default-src 'self'; frame-ancestors 'self'"
                            : "default-src 'none'; frame-ancestors 'none'"))
                    .frameOptions(f -> {
                        if (h2Console) {
                            f.sameOrigin();
                        } else {
                            f.deny();
                        }
                    })
                    .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)))

            .authorizeHttpRequests(auth -> {
                auth
                    // Read endpoints
                    .requestMatchers(ant(HttpMethod.GET, "/audit"), ant(HttpMethod.GET, "/audit/verify"),
                            ant(HttpMethod.GET, "/audit/compliance/access-report"))
                        .hasAnyRole(READER, ADMIN)
                    // Append: only the writer service identity
                    .requestMatchers(ant(HttpMethod.POST, "/audit")).hasRole(WRITER)
                    // Privileged operations
                    .requestMatchers(ant(HttpMethod.GET, "/audit/export/actor/*"),
                            ant(HttpMethod.GET, "/audit/export/resource/*"))
                        .hasRole(ADMIN)
                    .requestMatchers(ant(HttpMethod.POST, "/audit/retention/archive"),
                            ant(HttpMethod.POST, "/audit/*/redact"))
                        .hasRole(ADMIN);
                if (h2Console) {
                    // Only reachable when the "dev" profile enables the console.
                    auth.requestMatchers(AntPathRequestMatcher.antMatcher("/h2-console/**")).hasRole(ADMIN);
                }
                // Everything else (other paths, other HTTP methods) is denied.
                auth.anyRequest().denyAll();
            });

        return http.build();
    }

    private static AntPathRequestMatcher ant(HttpMethod method, String pattern) {
        return AntPathRequestMatcher.antMatcher(method, pattern);
    }
}
