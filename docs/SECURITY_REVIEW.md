# Security and API Review

This review covers the complete request path: configuration, filters, authentication, authorization, controller, service, persistence, logging and errors. Every control below cites the code that implements it **and** the test that exercises it.

## 1. Endpoint inventory

There are no public endpoints. Every route requires authentication, and anything not listed here is denied (`anyRequest().denyAll()`).

| # | Method | Path | Classification | URL rule (SecurityConfig) | Method rule (@PreAuthorize) | Input controls |
|---|---|---|---|---|---|---|
| E1 | POST | `/audit` | Protected – write | `hasRole(AUDIT_WRITER)` | `hasRole('AUDIT_WRITER')` | JSON only, DTO validation, unknown fields rejected, PayloadPolicy, `Idempotency-Key` pattern ≤100 |
| E2 | GET | `/audit` | Protected – read | `hasAnyRole(READER, ADMIN)` | same | Filter length limits, page 0..100000, size 1..200, ISO dates, from ≤ to |
| E3 | GET | `/audit/verify` | Protected – read | `hasAnyRole(READER, ADMIN)` | same | – |
| E4 | GET | `/audit/compliance/access-report` | Protected – read | `hasAnyRole(READER, ADMIN)` | same | ISO dates, from ≤ to |
| E5 | GET | `/audit/export/actor/{actorId}` | Protected – privileged | `hasRole(AUDIT_ADMIN)` | same | Path value ≤200, no control characters, `/` or `\` |
| E6 | GET | `/audit/export/resource/{resourceId}` | Protected – privileged | `hasRole(AUDIT_ADMIN)` | same | as E5 |
| E7 | POST | `/audit/retention/archive` | Protected – privileged | `hasRole(AUDIT_ADMIN)` | same | JSON only, `{"confirm":true}` required |
| E8 | POST | `/audit/{sequence}/redact` | Protected – privileged | `hasRole(AUDIT_ADMIN)` | same | JSON only, positive sequence, 1–50 unique field names matching `[A-Za-z0-9_.-]{1,100}`, mandatory reason |
| – | any | `/h2-console/**` | Dev profile only | `hasRole(AUDIT_ADMIN)` when `dev` is active; otherwise denied | – | – |
| – | any other method or path | – | Denied | `denyAll()` | – | – |

**Role matrix**

| | E1 | E2 | E3 | E4 | E5 | E6 | E7 | E8 |
|---|---|---|---|---|---|---|---|---|
| Unauthenticated | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 |
| READER | 403 | ✔ | ✔ | ✔ | 403 | 403 | 403 | 403 |
| WRITER | ✔ | 403 | 403 | 403 | 403 | 403 | 403 | 403 |
| ADMIN | 403 | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |

Each of these 32 cells is a separate test case in `AuthorizationMatrixIT.endpointRoleMatrix`.

**Resource ownership (BOLA/IDOR).** This is a single-tenant system of record. There is no "owner" of an audit event that a caller could impersonate, so object-level access is governed by role scope. The two identity fields that matter for accountability are bound to the principal on the server side:

- `submittedBy` (on append) and `performedBy` (on redact and archive) come from `Authentication`, never from the body.
- A body that tries to set `submittedBy` is rejected (`submittedByCannotBeSpoofedThroughTheBody`), and the field is covered by the record hash (`forgedSubmitterIsDetected`).

Multi-tenant ownership checks are listed as a limitation (section 5).

## 2. Controls mapped to the review parameters

| ID | Control | Implementation | Evidence (tests) |
|---|---|---|---|
| SEC-01 | Spring Security 6 (Boot 3.4.3) filter chain is active on every request. URL rules plus `@EnableMethodSecurity` give two layers. Deny by default. | `config/SecurityConfig`, `api/AuditController` | `AuthorizationMatrixIT` (all), `methodSecurityIsEnforcedEvenIfUrlRulesWereBypassed` |
| SEC-02 | HTTP Basic over TLS (prod). Three BCrypt-hashed identities (cost 12, enforced range 10–16), or pre-hashed `{bcrypt}` input. Lockout after 5 failures for 15 min. Unknown users get the same response (no enumeration). Stateless, so there is no session to steal. Credentials are rotated by changing the environment variables and restarting; there is no hard-coded credential. | `AuditUserDetailsService`, `LoginAttemptService`, `ConfigValidator` | `AuthenticationIT` (missing / wrong / unknown / malformed / forged Bearer / Digest / no-colon / empty password / case / lockout and unlock / reset / no cookie), `ConfigValidatorTest`, `SecurityUnitTest` |
| SEC-03 | Least privilege with separation of duties: WRITER cannot read, ADMIN cannot forge events. Identity fields are bound to the principal. | `Roles`, `SecurityConfig`, `AuditController` | `AuthorizationMatrixIT`, `writerCannotReadBackOrTamper`, `RegressionIT.rolesAreSeparated` |
| SEC-04 | Explicit classification of every route (table above). Unlisted methods (PUT, DELETE, PATCH) and paths are denied. The H2 console exists only in `dev` and only for ADMIN. | `SecurityConfig` | `unlistedMethodsAndPathsAreDeniedForEveryone`, `DevProfileIT`, `RegressionIT.h2ConsoleDisabledByDefault` |
| SEC-05 | Bean Validation on DTOs and parameters. Unknown JSON properties are rejected (mass-assignment protection). Regex allow-lists on identifiers. `PayloadPolicy` limits depth (5), top-level fields (50), size (8 KB) and key format, and rejects future timestamps. JdbcTemplate uses bound parameters only; column names are constants. | `CreateAuditEventRequest`, `RedactionRequest`, `ArchiveRequest`, `PayloadPolicy`, `AuditLogService.eq` | `AuditApiIT.invalidCreateBodiesReturn400AndPersistNothing` (15 cases), `invalidRedactionBodiesReturn400`, `invalidQueryParametersReturn400`, `payloadPolicyRejectsDeepWideLargeAndBadKeys`, `sqlInjectionAttemptsAreTreatedAsPlainValues` |
| SEC-06 | **CSRF:** the API is stateless with no cookies, and all state-changing endpoints require `application/json`, which a cross-site form cannot send without a CORS preflight. **CORS:** no origin is allowed, so preflights get 403. **Rate limit:** 120/min per client (60 in prod), 429 with `Retry-After`, applied *before* authentication. **Body limit:** 32 KB, 413 before authentication. **Replay:** mandatory `Idempotency-Key` with a request fingerprint, 409 on mismatch. **Pagination:** capped. | `SecurityConfig`, `RateLimitFilter`, `RequestSizeLimitFilter`, `AuditLogService.append` | `ApiHardeningIT`, `RateLimitIT`, `nonJsonContentTypeIsRejectedWith415`, `replaySameKeyReturns200AndSameEvent`, `sameKeyDifferentBodyReturns409`, `ConcurrencyIT.sameIdempotencyKeyFromManyThreadsCreatesExactlyOneRecord` |
| SEC-07 | Secrets come only from the environment. The service will not start without them, or with weak ones. HMAC-SHA256 key ring with key ids allows rotation. SHA-256 chain with length-prefixing. Constant-time digest comparison. `toString()` masks secrets. | `ConfigValidator`, `KeyRing`, `Hashing`, `AuditProperties` | `ConfigValidatorTest`, `HashingTest` (NIST and RFC 4231 vectors), `keyRotationKeepsOldRecordsVerifiable`, `toStringNeverRevealsSecrets`, `RegressionIT.shippedConfigHasNoBlankSecretDefaults` |
| SEC-08 | Structured `SECURITY_EVENT type=…` log lines (AUTH_FAILURE, AUTH_SUCCESS, ACCOUNT_LOCKED, ACCESS_DENIED, RATE_LIMITED, PAYLOAD_TOO_LARGE, HTTPS_REQUIRED, PRIVILEGED_ACTION), each carrying the request id. Log injection is neutralised (`LogSanitizer`). No secrets or payloads are logged. Error bodies are generic. Redaction and archive are also recorded *in the tamper-evident chain*. | `SecurityEventLogger`, `LogSanitizer`, `CorrelationIdFilter`, `ApiExceptionHandler` | `logSanitizerStripsControlCharactersAndTruncates`, `safeRequestIdIsEchoedAndUnsafeOneIsReplaced`, `errorBodiesNeverLeakInternals`, `redactionKeepsChainValidUpdatesIntegrityAndIsItselfAudited` |
| SEC-09 | `prod` profile: TLS 1.2/1.3 keystore, `require-https` filter, stricter rate limit. HSTS, CSP `default-src 'none'`, `X-Frame-Options: DENY`, nosniff, no-referrer, no-store. `server.error.include-*` set to never. No actuator is exposed. Default profile has the H2 console disabled. Minimal dependency set (web, validation, security, jdbc, h2). | `application-prod.yml`, `HttpsEnforcementFilter`, `SecurityConfig.headers` | `HttpsRequiredIT`, `securityHeadersArePresent`, `headersAreAlsoSentOnErrorResponses`, `SecurityUnitTest.httpsFilterBlocksPlainHttpOnlyWhenRequired` |
| SEC-10 | Every control above has at least one executable negative test, and the build fails if coverage drops (JaCoCo gate). Failures are fail-secure: missing config means no start, a missing key means verify fails, a DB failure gives 503 with no partial write. | `pom.xml` (jacoco check) | `docs/TEST_MATRIX.md`, `PersistenceFailureIT` |

## 3. Threat model (STRIDE summary)

| Threat | Example | Mitigation | Residual risk |
|---|---|---|---|
| Spoofing | Password guessing | BCrypt, lockout, pre-authentication rate limit, TLS in prod | Basic auth has no MFA; an IdP is needed for that |
| Tampering | Editing rows in the DB file | Hash chain, HMAC integrity, chain head, verify endpoint | An attacker with **both** DB write access and the HMAC key could rebuild the chain. External signed checkpoints would address this. |
| Repudiation | "I never redacted that" | `submittedBy` and `performedBy` from the principal, hashed, and redactions appended to the chain | – |
| Information disclosure | Export of unrelated records | ADMIN only, confidentiality note in the bundle, redaction | `chainRecords` necessarily includes earlier records |
| Denial of service | Large or deep JSON, request floods | 32 KB body limit, depth and size policy, rate limit, page caps | In-memory limiter is per instance |
| Elevation of privilege | READER calls redact | URL plus method authorization, deny by default | – |

## 4. Dependency and configuration review

| Item | Notes |
|---|---|
| Dependencies | `spring-boot-starter-web`, `-validation`, `-security`, `-jdbc`, and `h2` (runtime). Test scope adds `spring-boot-starter-test` and `spring-security-test`. No unused starters, and no actuator or devtools. |
| Versions | Managed by the Spring Boot 3.4.3 BOM. Running OWASP Dependency-Check or `mvn versions:display-dependency-updates` in CI is recommended (not included in this repository). |
| Secure defaults | H2 console off, error details off, every secret required, BCrypt cost 12. |

## 5. Known limitations

| Limitation | Notes |
|---|---|
| Identity store | In-memory, three static identities. No IdP, MFA or per-user tokens; tokens with expiry would come with OIDC. |
| Tenancy | Single tenant. Tenant and resource ownership checks would be needed for multi-tenant use. |
| Rate limit and lockout state | Held per instance and lost on restart. |
| Database | H2 (prototype). There is no database-level `UPDATE`/`DELETE` restriction for the application user. |
| HMAC keys | Held in process memory, with no KMS/HSM. |
