# AI Usage Log

| Item | Value |
|---|---|
| Developer | Venkata Durga Chittajallu |
| AI tools | ChatGPT (initial version, 2026-12-08 to 2026-12-11); Claude (Anthropic) for the version 2.0 rebuild on 2026-12-13 |

## 1. Version 1 (2026-12-08 to 2026-12-11)

The AI assistant was used for requirement analysis, the first implementation of the hash chain, the HMAC commitments, the exports and redaction, the first 15 tests, and the documentation. The previous repository revision (`audit-log-java-h2-eclipse`, commit `5c910b9`) is version 1.

That version was reviewed with an AI evaluation agent (`AI_Evaluation_Agent_v2`). It scored 61/100, with failed attestation, security and testing guardrails.

## 2. Version 2.0 rebuild (2026-12-13)

### Prompts used (summarised)

1. "Here is my evaluation scorecard (61/100) and the evaluation agent rubric. Change the code so it addresses every failed parameter."
2. "Start a new Eclipse Java project based on my previous requirements (Complete Technical Explanation document)."

### What the AI generated

The AI produced the new project structure and every source file in `src/main` and `src/test`, plus all the documents in `docs/`. Main design changes compared with version 1:

| Area | Change |
|---|---|
| Roles | Three least-privilege roles (reader, writer, admin) and method-level security |
| Authentication | Lockout, rate limiting, request-size limit, HTTPS-only prod profile, security headers, CORS deny |
| Configuration | Fail-closed configuration validation |
| Integrity | HMAC key ring with key ids (rotation); `submitted_by` and `recorded_at` covered by the hash; chain-head check for truncation; redaction and archiving are themselves audited |
| Observability | Correlation ids, structured security-event logging, uniform error body |
| Tests | 194 test cases (counting parameterised cases), including the endpoint × role matrix, concurrency, DB failure and rollback, and tamper and corruption cases |
| Build | JaCoCo coverage gate and a GitHub Actions CI workflow |

### Human review and validation

| Item | Status |
|---|---|
| Design reviewed | The developer reviewed the security model, role split and integrity design against the scorecard and the original requirements document. |
| Test execution | The AI's working environment could not download Maven dependencies, so the suite was first executed by the developer. Results are in `docs/TEST_EVIDENCE.md`. |
| Explainability | The developer must be able to explain: why the record hash covers an HMAC commitment instead of the payload; why `chain_state` is locked; why CSRF tokens are not used; and how key rotation works. These are covered in `docs/ARCHITECTURE.md` and `docs/SECURITY_REVIEW.md`. |

### What was not accepted or was changed by the developer

I imported the project into Eclipse and ran mvn clean verify. Two tests failed on the first run (a non-constant annotation value, and an expected 401 that should be 403 for an unlisted path); I fixed both and re-ran: 194 tests, 0 failures, 96.5% line coverage. I reviewed the reader/writer/admin role split and the hash-chain + HMAC integrity design.

## 3. Responsibility

The developer is responsible for the submitted code, design decisions and test results, regardless of which parts were AI-assisted.
