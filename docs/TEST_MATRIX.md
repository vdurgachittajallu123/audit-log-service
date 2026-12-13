# Test Matrix

All tests run with `mvn clean verify`. Results and coverage for the reviewed revision are in [TEST_EVIDENCE.md](TEST_EVIDENCE.md).

## Test types and boundaries

| Type | Classes | What is real / what is replaced |
|---|---|---|
| Unit | `HashingTest`, `CanonicalJsonTest`, `ConfigValidatorTest`, `SecurityUnitTest` | Pure classes and filters with Spring mock servlet objects. No mocking frameworks. |
| Integration (service and persistence) | `AuditLogServiceIT`, `ConcurrencyIT`, `PersistenceFailureIT` | Real Spring context, real H2, real transactions. Only the clock is controllable. |
| API / contract and security (end-to-end in-process) | `AuditApiIT`, `AuthenticationIT`, `AuthorizationMatrixIT`, `ApiHardeningIT`, `RateLimitIT`, `HttpsRequiredIT`, `DevProfileIT` | Full filter chain, controller, service and DB through MockMvc. **No security is mocked**: real HTTP Basic headers go through real BCrypt. |
| Regression | `RegressionIT` | One test per defect raised in the previous evaluation |

No test is `@Disabled`. Surefire runs both `*Test` and `*IT` classes.

## 1. Requirements and endpoints → tests

| Requirement / endpoint | Happy path | Negative / boundary |
|---|---|---|
| **E1 POST /audit**: append, hash chain, 201 | `AuditApiIT.createReturns201WithChainFieldsAndServerAssignedIdentity`, `AuditLogServiceIT.AppendAndChain.firstRecordLinksToGenesisAndChainIsContinuous` | `invalidCreateBodiesReturn400AndPersistNothing` (15 bodies: blank, whitespace, null/empty/missing payload, bad characters, control characters, invalid or future date, mass-assignment of `sequence`/`submittedBy`, array payload, too deep, malformed JSON, empty body), `oversizedFieldValuesReturn400`, `nonJsonContentTypeIsRejectedWith415`, `payloadPolicyRejectsDeepWideLargeAndBadKeys`, `futureTimestampsAreRejectedButSmallSkewIsAllowed` |
| Idempotency / replay | `replaySameKeyReturns200AndSameEvent`, `idempotentReplayReturnsOriginalWithoutNewRecord` | `sameKeyDifferentBodyReturns409`, `idempotencyKeyReusedWithDifferentBodyIsConflict`, `idempotencyKeyHeaderIsMandatoryAndFormatChecked`, `rejectsInvalidIdempotencyKeyAndSubmitter`, `ConcurrencyIT.sameIdempotencyKeyFromManyThreadsCreatesExactlyOneRecord` |
| **E2 GET /audit**: filters, pagination, archived hidden | `AuditApiIT.queryFiltersAndPaginates`, `AuditLogServiceIT.queryFiltersPaginatesAndValidates` | `invalidQueryParametersReturn400` (7 cases), `overlongFilterReturns400`, `sqlInjectionAttemptsAreTreatedAsPlainValues` |
| **E3 GET /audit/verify** | `verifyReportsIntactThenTamper`, `emptyLogVerifiesAsIntact` | See section 2 (12 tamper and corruption cases) |
| **E4 access report** (Scenario C) | `accessReportReturnsGroupedResults`, `accessReportGroupsByActorAndAccountWithinRange` | Inverted range gives 400, unparseable date gives 400 |
| **E5/E6 exports** (Scenario B) | `exportsReturnBundles`, `exportContainsMatchingRecordsAndPrecedingChain`, `exportedChainCanBeIndependentlyRecomputed` | `exportRejectsUnsafePathValues` (too long, encoded newline), empty export |
| **E7 archive** (Scenario B) | `expiredRecordsAreArchivedHiddenStillVerifiedAndOperationIsAudited` | `archiveRequiresExplicitConfirmation` (false, `{}`, empty, wrong type, no Content-Type) |
| **E8 redact** (Scenario B) | `redactHappyPathKeepsChainIntact`, `redactionKeepsChainValidUpdatesIntegrityAndIsItselfAudited` | `invalidRedactionBodiesReturn400` (9 cases), `redactionFieldListIsBounded`, `redactUnknownOrInvalidSequence` (404 / 400 / 400), `redactionErrors` |
| Hashing / canonical JSON | `HashingTest` (SHA-256 vector, RFC 4231 HMAC vector, every field covered), `CanonicalJsonTest` | `lengthPrefixingPreventsFieldBoundaryCollisions`, `hmacRejectsMissingSecret`, `digestEqualsIsNullSafe` |
| Key rotation | `keyRotationKeepsOldRecordsVerifiable` | Removed key makes verify fail closed with `UNKNOWN_KEY_ID`; `keyRingRejectsUnknownKey` |

## 2. Integrity, tampering and corruption (`AuditLogServiceIT.TamperDetection`)

| Scenario | Expected violation | Test |
|---|---|---|
| Actor changed in the DB | `RECORD_CONTENT_HASH_MISMATCH` @2 | `modifiedActorIsDetected` |
| Payload changed in the DB | `PAYLOAD_INTEGRITY_MISMATCH` @1 | `modifiedPayloadIsDetected` |
| Payload changed and integrity recomputed without the key | `PAYLOAD_INTEGRITY_MISMATCH` | `recomputedPayloadHmacWithoutKeyCannotHideTampering` |
| Record hash overwritten | `RECORD_CONTENT_HASH_MISMATCH` | `modifiedRecordHashIsDetectedAtNextLink` |
| Previous-hash link broken | `PREVIOUS_HASH_MISMATCH` | `modifiedPreviousHashIsDetected` |
| Middle record deleted | `SEQUENCE_GAP_OR_REORDER` | `deletedMiddleRecordIsDetectedAsGap` |
| Newest record deleted (truncation) | `CHAIN_STATE_MISMATCH` | `deletedNewestRecordIsDetectedByChainHead` |
| Chain head forged | `CHAIN_STATE_MISMATCH` | `forgedChainHeadIsDetected` |
| Chain head deleted | `CHAIN_STATE_MISSING` | `missingChainHeadIsDetected` |
| Corrupted (unparseable) payload | `CORRUPTED_PAYLOAD` (reported, not thrown) | `corruptedPayloadJsonIsReportedNotThrown` |
| Integrity key id changed or unknown | `UNKNOWN_KEY_ID` | `unknownKeyIdIsDetected` |
| `submitted_by` forged | `RECORD_CONTENT_HASH_MISMATCH` | `forgedSubmitterIsDetected` |
| Archived records still verified | intact | `expiredRecordsAreArchivedHiddenStillVerifiedAndOperationIsAudited` |
| Redaction does not break the chain | intact | `redactionKeepsChainValidUpdatesIntegrityAndIsItselfAudited` |

## 3. Authentication failures (`AuthenticationIT`)

| Case | Expected |
|---|---|
| No credentials | 401 with `WWW-Authenticate` and JSON body |
| Wrong password, wrong case, padded password | 401 |
| Unknown user | 401, body identical to wrong password (no enumeration) |
| Invalid base64, empty Basic, forged JWT Bearer (`alg:none`), Digest, raw `user:pass` | 401 (`malformedOrForgedAuthorizationHeadersAreRejected`, 5 cases) |
| Basic with no colon, empty password, empty username | 401 |
| 5 bad passwords, then the correct one | 401 (locked); other accounts unaffected; 200 after 16 minutes |
| Success resets the failure counter | `successfulLoginResetsFailureCounter` |
| No session cookie issued | `noSessionCookieIsIssued` |
| Expired credentials | Not applicable: Basic credentials have no expiry. Rotation is done through configuration, and tokens with expiry are listed as a limitation. |

## 4. Authorization failures (`AuthorizationMatrixIT`)

| Case | Test |
|---|---|
| 8 endpoints × {none, reader, writer, admin} = 32 cases, each asserting 401, 403 or success | `endpointRoleMatrix` |
| PUT, DELETE and PATCH; unknown paths; `/actuator/env`; `/h2-console`; partial paths are 403 for every role | `unlistedMethodsAndPathsAreDeniedForEveryone` |
| Writer cannot read the log or redact | `writerCannotReadBackOrTamper` |
| Method-level `@PreAuthorize` blocks the call even when URL rules are bypassed | `methodSecurityIsEnforcedEvenIfUrlRulesWereBypassed` |
| Identity spoofing through the body is rejected | `submittedByCannotBeSpoofedThroughTheBody` |
| H2 console: admin-only and dev-only | `DevProfileIT.h2ConsoleIsAdminOnlyInDev` |

## 5. Abuse, limits and transport (`ApiHardeningIT`, `RateLimitIT`, `HttpsRequiredIT`, `SecurityUnitTest`)

| Case | Expected | Test |
|---|---|---|
| Body over 32 KB, with or without credentials | 413 before authentication | `oversizedBodyIsRejectedWith413BeforeAuthentication` |
| Chunked body with no Content-Length over the limit | Read aborted | `requestSizeFilterRejectsDeclaredAndStreamedOversizeBodies` |
| More requests than the limit per minute | 429 with `Retry-After`; brute-force attempts are throttled too; recovers in the next window | `sixthRequestInAMinuteIsThrottledThenRecovers`, `rateLimitFilterResetsEachMinute` |
| Plain HTTP when HTTPS is required | 403 | `plainHttpIsRefusedAndHttpsWorks` |
| Cross-origin preflight or request | 403 with no ACAO header | `crossOriginPreflightIsRefused` |
| Security headers on success and on errors | Present | `securityHeadersArePresent`, `headersAreAlsoSentOnErrorResponses` |
| Log injection through `X-Request-Id` or username | Neutralised | `safeRequestIdIsEchoedAndUnsafeOneIsReplaced`, `logSanitizerStripsControlCharactersAndTruncates` |
| Error bodies | No SQL, class names or stack traces | `errorBodiesNeverLeakInternals`, plus assertions in `invalidCreateBodiesReturn400AndPersistNothing` |

## 6. Persistence, transactions and concurrency

| Case | Test |
|---|---|
| 8 threads × 25 appends: 200 contiguous records, no fork, chain intact | `ConcurrencyIT.parallelAppendsProduceOneContiguousVerifiableChain` |
| 10 threads with the same Idempotency-Key: exactly one record | `ConcurrencyIT.sameIdempotencyKeyFromManyThreadsCreatesExactlyOneRecord` |
| Chain head missing: append gives 503 and nothing is written | `PersistenceFailureIT.missingChainHeadMakesAppendFailWithoutWritingAnything` |
| Insert succeeds, then the head update fails: full rollback, chain still valid | `PersistenceFailureIT.failureAfterInsertRollsBackTheWholeAppend` |
| Table unavailable: reads and verify give 503 with no SQL leaked | `PersistenceFailureIT.unavailableTableReturns503OnReads` |

## 7. Configuration (fail-closed startup) — `ConfigValidatorTest`

| Case | Expected |
|---|---|
| Blank, null or weak passwords (8 cases) | Refused |
| Malformed `{bcrypt}` hash | Refused |
| Shared usernames or passwords | Refused |
| Bad usernames (5 cases) | Refused |
| Missing credential block | Refused |
| HMAC key missing, short, unknown active id or bad id | Refused |
| BCrypt cost below 10 outside tests | Refused |
| Invalid lockout, rate, size, payload or retention limits | Refused |
| The `passwordEncoder` bean | Refuses to start with invalid configuration |
| Secrets | Never appear in exception messages or `toString()` |

## 8. Regression (previous evaluation findings) — `RegressionIT`

| ID | Finding (scorecard 2026-12-11) | Test |
|---|---|---|
| REG-01 | SEC-02 blank credential default | `shippedConfigHasNoBlankSecretDefaults` |
| REG-02 | SEC-03 single shared role | `rolesAreSeparated` |
| REG-03 | SEC-04 H2 console enabled | `h2ConsoleDisabledByDefault` |
| REG-04 | SEC-06 no rate or size limits | `limitsExist` |
| REG-05 | SEC-05 unrestricted redaction list | `redactionBodyIsRestricted` |
| REG-06 | TEST-07 no replay suite | `replayDoesNotDuplicate` |
| REG-07 | SEC-08 no correlation on security events | `authFailureHasRequestId` |

## 9. Known gaps

| Gap | Notes |
|---|---|
| Real TLS handshake | Not exercised. The prod profile is checked through the `require-https` filter. A deployment smoke test with a real keystore is recommended. |
| Multi-instance behaviour of rate limiting and lockout | Not tested; they are in-memory by design. |
| Performance and load | Not tested beyond 200 concurrent appends. |
