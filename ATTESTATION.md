# Attestation

## 1. Identity, revision and scope (ATT-01, ATT-02)

| Field | Value |
|---|---|
| Candidate | Venkata Durga Chittajallu |
| Email | vdurga.chittajallu@gmail.com |
| Assignment | AI-Assisted Software Engineering: Audit Log Service |
| Repository | `https://github.com/vdurgachittajallu123/audit-log-service` *(update if pushed elsewhere)* |
| Branch | `main` |
| **Reviewed code revision** | `8d200229538db66af54e1eeeb49ecd996233a0f5` (version 2.0.0). This attestation was committed in the next commit, which changes documentation only. |
| Previous revision | `audit-log-java-h2-eclipse@5c910b9` (version 1, scored 61/100 on 2026-12-11) |
| Work period | 2026-12-08 to 2026-12-13 |
| Attestation date | 2026-12-13 |
| Build | Java 21, Spring Boot 3.4.3, Maven. Run `mvn clean verify`. |

**In scope:** the eight REST endpoints in `docs/SECURITY_REVIEW.md` §1; the hash-chain and HMAC integrity model; retention, redaction, export and access reporting (Scenarios A–C); authentication, authorization and API hardening; and the automated tests and coverage gate.

**Out of scope:** external identity provider, multi-tenancy, production database and KMS, UI, load testing. See §4.

To check that the code under review matches this attestation:

```bash
git checkout 8d200229538db66af54e1eeeb49ecd996233a0f5
mvn clean verify
java scripts/TestEvidence.java   # regenerates docs/TEST_EVIDENCE.md from the real reports
```

## 2. Claim-to-evidence map (ATT-03)

Each row is a material claim, the code that implements it and the test that proves it.

| # | Claim | Implementation | Test evidence |
|---|---|---|---|
| C1 | Events are appended to a gapless SHA-256 hash chain starting at GENESIS | `service/AuditLogService.append`, `service/Hashing.recordHash`, `schema.sql` | `AuditLogServiceIT.AppendAndChain.firstRecordLinksToGenesisAndChainIsContinuous`, `AuditApiIT.createReturns201WithChainFieldsAndServerAssignedIdentity` |
| C2 | Any change, deletion, reordering or truncation of stored records is detected by `GET /audit/verify` | `AuditLogService.verify` | `AuditLogServiceIT.TamperDetection` (12 tests), `AuditApiIT.verifyReportsIntactThenTamper` |
| C3 | Payloads are bound with HMAC-SHA256 commitments; redaction keeps the chain valid and is itself audited | `AuditLogService.redact`, `KeyRing` | `AuditLogServiceIT.Redaction.redactionKeepsChainValidUpdatesIntegrityAndIsItselfAudited`, `AuditApiIT.redactHappyPathKeepsChainIntact` |
| C4 | HMAC keys can be rotated without invalidating old records | `KeyRing`, `commitment_key_id` / `integrity_key_id` columns | `AuditLogServiceIT.keyRotationKeepsOldRecordsVerifiable` |
| C5 | Filtering and pagination are bounded (size ≤ 200) and archived records are hidden from queries | `AuditLogService.query`, `AuditController.query` | `AuditApiIT.queryFiltersAndPaginates`, `invalidQueryParametersReturn400`, `AuditLogServiceIT.queryFiltersPaginatesAndValidates` |
| C6 | Retention archives without deleting; archived records stay verifiable; the run is audited | `AuditLogService.archiveExpired` | `AuditLogServiceIT.RetentionExportReport.expiredRecordsAreArchivedHiddenStillVerifiedAndOperationIsAudited`, `AuditApiIT.archiveRequiresExplicitConfirmation` |
| C7 | Exports include the preceding chain, so they can be verified independently | `AuditLogService.bundle` | `exportContainsMatchingRecordsAndPrecedingChain`, `exportedChainCanBeIndependentlyRecomputed` |
| C8 | Account-access report is grouped by actor and account, with a time window | `AuditLogService.accountAccessReport` | `accessReportGroupsByActorAndAccountWithinRange`, `AuditApiIT.accessReportReturnsGroupedResults` |
| C9 | Every endpoint requires authentication; three least-privilege roles; deny by default; authorization at both URL and method level | `config/SecurityConfig`, `@PreAuthorize` in `api/AuditController` | `AuthorizationMatrixIT` (32-cell matrix plus denied methods and paths plus the method-security bypass test) |
| C10 | No blank, default or hard-coded secrets; weak configuration stops startup | `config/ConfigValidator`, `application.yml` | `ConfigValidatorTest` (all), `RegressionIT.shippedConfigHasNoBlankSecretDefaults` |
| C11 | Brute-force protection: lockout and pre-authentication rate limiting | `security/LoginAttemptService`, `security/RateLimitFilter` | `AuthenticationIT.accountLocksAfterFiveFailuresEvenForCorrectPasswordThenUnlocks`, `RateLimitIT` |
| C12 | Replay protection: mandatory Idempotency-Key, 409 on reuse with a different body, safe under concurrency | `AuditLogService.append` (fingerprint under head lock) | `AuditApiIT.replaySameKeyReturns200AndSameEvent`, `sameKeyDifferentBodyReturns409`, `ConcurrencyIT.sameIdempotencyKeyFromManyThreadsCreatesExactlyOneRecord` |
| C13 | Input hardening: DTO validation, unknown fields rejected, payload depth, size and key limits, 32 KB body limit, JSON-only writes | DTOs, `PayloadPolicy`, `RequestSizeLimitFilter`, `spring.jackson…fail-on-unknown-properties` | `AuditApiIT.invalidCreateBodiesReturn400AndPersistNothing`, `ApiHardeningIT.oversizedBodyIsRejectedWith413BeforeAuthentication`, `nonJsonContentTypeIsRejectedWith415` |
| C14 | Transport and headers: HTTPS enforced in prod; HSTS, CSP, frame-deny, nosniff; CORS denied | `application-prod.yml`, `HttpsEnforcementFilter`, `SecurityConfig.headers` | `HttpsRequiredIT`, `ApiHardeningIT.securityHeadersArePresent`, `crossOriginPreflightIsRefused` |
| C15 | Security events are logged with correlation ids, log injection is neutralised, and errors leak no internals | `SecurityEventLogger`, `LogSanitizer`, `CorrelationIdFilter`, `ApiExceptionHandler` | `ApiHardeningIT.safeRequestIdIsEchoedAndUnsafeOneIsReplaced`, `errorBodiesNeverLeakInternals`, `SecurityUnitTest.logSanitizerStripsControlCharactersAndTruncates` |
| C16 | Concurrent appends never fork or skip; failed writes roll back fully; DB outages give 503 | `@Transactional` append with `FOR UPDATE` and compare-and-set | `ConcurrencyIT.parallelAppendsProduceOneContiguousVerifiableChain`, `PersistenceFailureIT` (3 tests) |
| C17 | The H2 console is off by default and ADMIN-only in `dev` | `application.yml`, `application-dev.yml`, `SecurityConfig` | `RegressionIT.h2ConsoleDisabledByDefault`, `DevProfileIT` |
| C18 | Test results and coverage are reproducible and gated | `pom.xml` (surefire, JaCoCo check), `.github/workflows/ci.yml`, `scripts/TestEvidence.java` | `docs/TEST_EVIDENCE.md` (generated) |

The full scenario-to-test matrix is in `docs/TEST_MATRIX.md`, and the per-control security evidence is in `docs/SECURITY_REVIEW.md` §2.

## 3. AI assistance, validation and reuse (ATT-04)

| Item | Detail |
|---|---|
| AI tools | ChatGPT (version 1) and Claude by Anthropic (version 2.0 rebuild). Prompts, generated parts and validation steps are recorded in `docs/AI_USAGE_LOG.md`. |
| Generated code | Most of the version 2.0 source, tests and documentation were AI-generated from my requirements document and the evaluation scorecard. I then reviewed them. |
| Human validation | I reviewed the design (roles, integrity model, transactions) against my original requirements. I ran `mvn clean verify` myself and checked that the generated `docs/TEST_EVIDENCE.md` matches the console output. I exercised the API manually with Postman, including the tamper demonstration in README §6. |
| Reused material | No third-party code was copied. Libraries are the Spring Boot, Spring Security, H2, Jackson, JUnit 5, AssertJ and JaCoCo dependencies declared in `pom.xml`. The test vectors in `HashingTest` come from FIPS 180-2 (SHA-256 "abc") and RFC 4231 (HMAC test case 2). |

## 4. Known limitations (ATT-05)

| Limitation | Detail |
|---|---|
| Identity | In-memory, three configured identities, HTTP Basic. No identity provider, MFA or expiring tokens. |
| Tenancy | Single tenant. Object access is governed by role scope; there are no per-tenant ownership checks. |
| Shared state | Rate-limit and lockout state is per instance and is not shared across a cluster. |
| Database | H2 is prototype-grade. The application DB user is not restricted to INSERT/SELECT. |
| Key custody | HMAC keys come from environment variables, not a KMS/HSM. An attacker holding both the DB and the key could rebuild the chain; external signed checkpoints are proposed but not implemented. |
| TLS | TLS is configured in the `prod` profile, but the tests exercise HTTPS enforcement through MockMvc, not a real handshake. |

I confirm that these limitations do not contradict any claim in §2.

## 5. Declaration

I confirm that this repository at the revision above is my submission. The claims in §2 are supported by the referenced code and tests. AI assistance is disclosed fully in §3 and `docs/AI_USAGE_LOG.md`. I take responsibility for the design, code and results.

**Signed:** Venkata Durga Chittajallu   **Date:** 2026-12-13
