# Audit Log Service

A tamper-evident audit log REST service. Built with Java 21, Spring Boot 3.4.3, Spring Security, JdbcTemplate and H2.

Each audit event is appended to a **SHA-256 hash chain**. Payloads are bound to the chain with **HMAC-SHA256 commitments**, so a record can be redacted without breaking verification. Every change to the stored data is detectable by `GET /audit/verify`.

| Capability | Endpoint |
|---|---|
| Append an event (idempotent) | `POST /audit` |
| Query with filters and pagination | `GET /audit` |
| Verify the whole chain | `GET /audit/verify` |
| Export by actor / by resource | `GET /audit/export/actor/{actorId}`, `GET /audit/export/resource/{resourceId}` |
| Retention archiving | `POST /audit/retention/archive` |
| Field redaction | `POST /audit/{sequence}/redact` |
| Account-access compliance report | `GET /audit/compliance/access-report` |

The documentation is in `docs/`:

| Document | Contents |
|---|---|
| [ATTESTATION.md](ATTESTATION.md) | Reviewed revision, scope, claim-to-evidence map, AI disclosure, limitations |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data model, integrity design, concurrency, trade-offs |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Endpoint inventory (public/protected, role), controls mapped to SEC-01…SEC-10, threat model |
| [docs/TEST_MATRIX.md](docs/TEST_MATRIX.md) | Every requirement, endpoint and risk mapped to the exact test class and method |
| [docs/TEST_EVIDENCE.md](docs/TEST_EVIDENCE.md) | Exact command, test counts and JaCoCo line/branch coverage of the reviewed revision |
| [docs/SCENARIOS.md](docs/SCENARIOS.md) | Scenarios A, B and C: behaviour, edge cases and evidence |
| [docs/AI_USAGE_LOG.md](docs/AI_USAGE_LOG.md) | AI tools, prompts, what was generated and how it was validated |

---

## 1. Import into Eclipse

1. Install **JDK 21** and **Eclipse IDE for Enterprise Java** (it includes m2e for Maven).
2. Open `File → Import… → Maven → Existing Maven Projects`, select this folder, then click **Finish**.
3. Right-click the project and choose `Maven → Update Project…` so Eclipse downloads the dependencies.
4. Set the environment variables (section 2) in `Run → Run Configurations… → Java Application → AuditLogApplication → Environment`.
5. Run `AuditLogApplication` (`Run As → Java Application`).
6. To run the tests, right-click `src/test/java` and choose `Run As → JUnit Test`. To run everything with the coverage gate, use `Run As → Maven build…` with goals `clean verify`.

## 2. Required configuration (fail-closed)

The service **refuses to start** if any secret is missing, blank or weak. Nothing secret is stored in the repository.

| Variable | Rule |
|---|---|
| `AUDIT_READER_USERNAME` / `AUDIT_READER_PASSWORD` | Read-only identity |
| `AUDIT_WRITER_USERNAME` / `AUDIT_WRITER_PASSWORD` | Append-only service identity |
| `AUDIT_ADMIN_USERNAME` / `AUDIT_ADMIN_PASSWORD` | Export, archive and redact |
| `AUDIT_HMAC_KEY_V1` | HMAC key, at least 32 bytes |
| `AUDIT_DB_PASSWORD` | H2 database password |
| `AUDIT_HMAC_ACTIVE_KEY_ID` (optional, default `v1`) | Active key id, used for key rotation |

The validation rules are:

- Each password needs at least 12 characters, with upper case, lower case, a digit and a symbol. A password can instead be given pre-hashed as `{bcrypt}$2a$12$…`, so the plain text never has to be stored.
- All three usernames and all three passwords must be different.

Example for bash:

```bash
export AUDIT_READER_USERNAME=auditreader   AUDIT_READER_PASSWORD='Reader#2026-Strong'
export AUDIT_WRITER_USERNAME=auditwriter   AUDIT_WRITER_PASSWORD='Writer#2026-Strong'
export AUDIT_ADMIN_USERNAME=auditadmin     AUDIT_ADMIN_PASSWORD='Admin#2026-Strong!'
export AUDIT_HMAC_KEY_V1="$(openssl rand -base64 48)"
export AUDIT_DB_PASSWORD="$(openssl rand -base64 24)"
mvn spring-boot:run
```

Example for PowerShell:

```powershell
$env:AUDIT_READER_USERNAME="auditreader"; $env:AUDIT_READER_PASSWORD="Reader#2026-Strong"
$env:AUDIT_WRITER_USERNAME="auditwriter"; $env:AUDIT_WRITER_PASSWORD="Writer#2026-Strong"
$env:AUDIT_ADMIN_USERNAME="auditadmin";   $env:AUDIT_ADMIN_PASSWORD="Admin#2026-Strong!"
$env:AUDIT_HMAC_KEY_V1=[Convert]::ToBase64String((1..48 | % {Get-Random -Max 256}))
$env:AUDIT_DB_PASSWORD="Db-Local-Only-2026!"
mvn spring-boot:run
```

### Profiles

| Profile | Purpose |
|---|---|
| *(default)* | Protected mode: H2 console off, all secrets required |
| `dev` | Enables the H2 console at `/h2-console`, for **ADMIN only** |
| `prod` | TLS required (`AUDIT_TLS_KEYSTORE`, `AUDIT_TLS_KEYSTORE_PASSWORD`). Plain HTTP is refused, and the rate limit is stricter. |

## 3. Roles (least privilege)

| Role | Holder | Can call |
|---|---|---|
| `AUDIT_WRITER` | Producing service | `POST /audit` only. It cannot read the log back. |
| `AUDIT_READER` | Auditors / dashboards | Query, verify, access report |
| `AUDIT_ADMIN` | Compliance officer | Everything READER can, plus export, archive and redact. It **cannot** append events. |

`docs/SECURITY_REVIEW.md` has the full endpoint × role matrix, which `AuthorizationMatrixIT` tests one cell at a time.

## 4. Example calls (curl / Postman)

```bash
# Append (writer). Idempotency-Key is mandatory; a retry with the same key and body returns 200, not a duplicate.
curl -u auditwriter:'Writer#2026-Strong' -H 'Content-Type: application/json' \
     -H 'Idempotency-Key: login-2026-12-13-0001' \
     -d '{"eventType":"ACCOUNT_ACCESS","actorId":"user-101","resourceType":"ACCOUNT","resourceId":"ACC-9001",
          "payload":{"ipAddress":"192.0.2.10","result":"SUCCESS"}}' \
     http://localhost:8080/audit

curl -u auditreader:'Reader#2026-Strong' 'http://localhost:8080/audit?actorId=user-101&page=0&size=20'
curl -u auditreader:'Reader#2026-Strong'  http://localhost:8080/audit/verify

curl -u auditadmin:'Admin#2026-Strong!' -H 'Content-Type: application/json' \
     -d '{"fields":["ipAddress"],"reason":"Privacy request #42"}' http://localhost:8080/audit/1/redact

curl -u auditadmin:'Admin#2026-Strong!' -H 'Content-Type: application/json' \
     -d '{"confirm":true}' http://localhost:8080/audit/retention/archive
```

Errors always have the shape `{"status":400,"error":"…","requestId":"…"}`. The `requestId` is also returned in the `X-Request-Id` header and written to every log line.

## 5. Build, test and coverage

```bash
mvn clean verify          # compiles, runs all tests, writes reports, enforces coverage gate
```

| Output | Location |
|---|---|
| Test reports | `target/surefire-reports/` |
| Coverage report | `target/site/jacoco/index.html` |
| Coverage gate | The build fails below **85 % line** or **70 % branch** coverage |
| CI | `.github/workflows/ci.yml` runs the same command on every push and uploads both reports |

## 6. Demonstrating tamper detection

1. Start with `--spring.profiles.active=dev` and create a few events.
2. In the H2 console (as admin), run `UPDATE audit_event SET actor_id='tampered-user' WHERE sequence_no=1;`
3. Call `GET /audit/verify`. It returns `{"intact":false,"firstInvalidSequence":1,"violation":"RECORD_CONTENT_HASH_MISMATCH"}`.

The same check runs automatically in `AuditLogServiceIT.TamperDetection`. It is applied to 12 kinds of tampering.
