package com.example.auditlog.api;

import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Every endpoint through the real HTTP stack: happy paths, validation and error contracts (TEST-01..03). */
class AuditApiIT extends IntegrationTestBase {

    ResultActions create(String actor, String account) throws Exception {
        return mvc.perform(postEvent(accountAccess(actor, account)));
    }

    // ---------------------------------------------------------------- POST /audit

    @Test
    void createReturns201WithChainFieldsAndServerAssignedIdentity() throws Exception {
        create("user-101", "ACC-1")
                .andExpect(status().isCreated())
                .andExpect(header().string("Idempotent-Replay", "false"))
                .andExpect(jsonPath("$.sequence").value(1))
                .andExpect(jsonPath("$.previousHash").value("GENESIS"))
                .andExpect(jsonPath("$.recordHash", notNullValue()))
                .andExpect(jsonPath("$.submittedBy").value("writer"))
                .andExpect(jsonPath("$.payload.action").value("viewed"));
    }

    @Test
    void replaySameKeyReturns200AndSameEvent() throws Exception {
        String body = accountAccess("u", "A");
        mvc.perform(postEvent(body, "replay-1")).andExpect(status().isCreated());
        mvc.perform(postEvent(body, "replay-1"))
                .andExpect(status().isOk())
                .andExpect(header().string("Idempotent-Replay", "true"))
                .andExpect(jsonPath("$.sequence").value(1));
        mvc.perform(get("/audit").with(READER)).andExpect(jsonPath("$", hasSize(1)));
    }

    @Test
    void sameKeyDifferentBodyReturns409() throws Exception {
        mvc.perform(postEvent(accountAccess("u", "A"), "conflict-1")).andExpect(status().isCreated());
        mvc.perform(postEvent(accountAccess("u", "B"), "conflict-1"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", containsString("Idempotency-Key")));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"eventType\":\"\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1}}",
        "{\"eventType\":\"T\",\"actorId\":\" \",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1}}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":null}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{}}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\"}",
        "{\"eventType\":\"BAD TYPE<script>\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1}}",
        "{\"eventType\":\"T\",\"actorId\":\"line\\nbreak\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1}}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1},\"timestamp\":\"not-a-date\"}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1},\"timestamp\":\"2999-01-01T00:00:00Z\"}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1},\"sequence\":99}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":1},\"submittedBy\":\"admin\"}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":[1,2]}",
        "{\"eventType\":\"T\",\"actorId\":\"a\",\"resourceType\":\"R\",\"resourceId\":\"r\",\"payload\":{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}}",
        "{not json",
        ""
    })
    void invalidCreateBodiesReturn400AndPersistNothing(String body) throws Exception {
        mvc.perform(postEvent(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.requestId", notNullValue()))
                .andExpect(content().string(not(containsString("Exception"))))
                .andExpect(content().string(not(containsString("at com."))));
        mvc.perform(get("/audit").with(READER)).andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    void oversizedFieldValuesReturn400() throws Exception {
        String longActor = "a".repeat(201);
        mvc.perform(postEvent(event("T", longActor, "R", "r", "{\"a\":1}"))).andExpect(status().isBadRequest());
        mvc.perform(postEvent(event("T", "a", "R", "r", "{\"big\":\"" + "x".repeat(9000) + "\"}")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error", containsString("bytes")));
    }

    @Test
    void idempotencyKeyHeaderIsMandatoryAndFormatChecked() throws Exception {
        String body = accountAccess("u", "A");
        mvc.perform(post("/audit").with(WRITER).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error", containsString("required")));
        for (String bad : new String[] {"", "   ", "x".repeat(101), "bad key!", "key;drop"}) {
            mvc.perform(postEvent(body, bad)).andExpect(status().isBadRequest());
        }
    }

    @Test
    void nonJsonContentTypeIsRejectedWith415() throws Exception {
        mvc.perform(post("/audit").with(WRITER).header("Idempotency-Key", "ct-1")
                        .contentType(MediaType.TEXT_PLAIN).content(accountAccess("u", "A")))
                .andExpect(status().isUnsupportedMediaType());
        mvc.perform(post("/audit").with(WRITER).header("Idempotency-Key", "ct-2")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED).content("eventType=T"))
                .andExpect(status().isUnsupportedMediaType());
    }

    // ----------------------------------------------------------------- GET /audit

    @Test
    void queryFiltersAndPaginates() throws Exception {
        create("alice", "ACC-1");
        create("alice", "ACC-2");
        create("bob", "ACC-3");
        mvc.perform(get("/audit").with(READER).param("actorId", "alice"))
                .andExpect(status().isOk()).andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[0].sequence").value(2));
        mvc.perform(get("/audit").with(READER).param("size", "1").param("page", "1"))
                .andExpect(jsonPath("$", hasSize(1))).andExpect(jsonPath("$[0].sequence").value(2));
        mvc.perform(get("/audit").with(ADMIN).param("resourceId", "ACC-3").param("eventType", "ACCOUNT_ACCESS")
                        .param("resourceType", "ACCOUNT"))
                .andExpect(jsonPath("$", hasSize(1)));
        mvc.perform(get("/audit").with(READER).param("from", "2000-01-01T00:00:00Z").param("to", "2999-01-01T00:00:00Z"))
                .andExpect(jsonPath("$", hasSize(3)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"page=-1", "page=100001", "size=0", "size=201", "size=abc", "from=yesterday",
            "from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z"})
    void invalidQueryParametersReturn400(String query) throws Exception {
        mvc.perform(get("/audit?" + query).with(READER))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.status").value(400));
    }

    @Test
    void overlongFilterReturns400() throws Exception {
        mvc.perform(get("/audit").with(READER).param("actorId", "a".repeat(201))).andExpect(status().isBadRequest());
    }

    // ---------------------------------------------------------- GET /audit/verify

    @Test
    void verifyReportsIntactThenTamper() throws Exception {
        create("u1", "A");
        create("u2", "B");
        mvc.perform(get("/audit/verify").with(READER))
                .andExpect(status().isOk()).andExpect(jsonPath("$.intact").value(true))
                .andExpect(jsonPath("$.recordsChecked").value(2));
        jdbc.update("UPDATE audit_event SET actor_id = 'tampered-user' WHERE sequence_no = 1");
        mvc.perform(get("/audit/verify").with(READER))
                .andExpect(jsonPath("$.intact").value(false))
                .andExpect(jsonPath("$.firstInvalidSequence").value(1))
                .andExpect(jsonPath("$.violation").value("RECORD_CONTENT_HASH_MISMATCH"));
    }

    // ------------------------------------------------------------------- exports

    @Test
    void exportsReturnBundles() throws Exception {
        create("alice", "ACC-1");
        create("bob", "ACC-2");
        mvc.perform(get("/audit/export/actor/bob").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.records", hasSize(1)))
                .andExpect(jsonPath("$.chainRecords", hasSize(2)))
                .andExpect(jsonPath("$.exportedBy").value("admin"));
        mvc.perform(get("/audit/export/resource/ACC-1").with(ADMIN))
                .andExpect(status().isOk()).andExpect(jsonPath("$.records", hasSize(1)));
    }

    @Test
    void exportRejectsUnsafePathValues() throws Exception {
        mvc.perform(get("/audit/export/actor/" + "a".repeat(201)).with(ADMIN)).andExpect(status().isBadRequest());
        mvc.perform(get(java.net.URI.create("/audit/export/actor/bad%0Avalue")).with(ADMIN)).andExpect(status().isBadRequest());
    }

    // ------------------------------------------------------------------- archive

    @Test
    void archiveRequiresExplicitConfirmation() throws Exception {
        mvc.perform(post("/audit/retention/archive").with(ADMIN).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirm\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.archivedRecords").value(0))
                .andExpect(jsonPath("$.auditSequence").value(1));
        for (String bad : new String[] {"{\"confirm\":false}", "{}", "", "{\"confirm\":\"yes\"}"}) {
            mvc.perform(post("/audit/retention/archive").with(ADMIN).contentType(MediaType.APPLICATION_JSON).content(bad))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(post("/audit/retention/archive").with(ADMIN)).andExpect(status().isUnsupportedMediaType());
    }

    // -------------------------------------------------------------------- redact

    @Test
    void redactHappyPathKeepsChainIntact() throws Exception {
        mvc.perform(postEvent(event("ACCOUNT_ACCESS", "u", "ACCOUNT", "A",
                "{\"accountNumber\":\"1234567890\",\"action\":\"viewed\"}"))).andExpect(status().isCreated());
        mvc.perform(post("/audit/1/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fields\":[\"accountNumber\"],\"reason\":\"privacy request\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.payload.accountNumber").value("[REDACTED]"));
        mvc.perform(get("/audit/verify").with(READER)).andExpect(jsonPath("$.intact").value(true));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"fields\":[],\"reason\":\"r\"}",
        "{\"fields\":[\"action\"]}",
        "{\"fields\":[\"action\"],\"reason\":\" \"}",
        "{\"fields\":[\"bad field!\"],\"reason\":\"r\"}",
        "{\"fields\":[\"\"],\"reason\":\"r\"}",
        "{\"fields\":[\"missing\"],\"reason\":\"r\"}",
        "{\"fields\":[\"action\",\"action\"],\"reason\":\"r\"}",
        "[\"action\"]",
        "{\"fields\":\"action\",\"reason\":\"r\"}"
    })
    void invalidRedactionBodiesReturn400(String body) throws Exception {
        create("u", "A");
        mvc.perform(post("/audit/1/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
    }

    @Test
    void redactionFieldListIsBounded() throws Exception {
        create("u", "A");
        StringBuilder fields = new StringBuilder();
        for (int i = 0; i < 51; i++) {
            fields.append(i == 0 ? "" : ",").append("\"f").append(i).append('"');
        }
        mvc.perform(post("/audit/1/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fields\":[" + fields + "],\"reason\":\"r\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void redactUnknownOrInvalidSequence() throws Exception {
        String body = "{\"fields\":[\"action\"],\"reason\":\"r\"}";
        mvc.perform(post("/audit/999/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isNotFound());
        mvc.perform(post("/audit/0/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/audit/abc/redact").with(ADMIN).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
    }

    // ------------------------------------------------------------- access report

    @Test
    void accessReportReturnsGroupedResults() throws Exception {
        create("u1", "ACC-1");
        create("u1", "ACC-1");
        create("u2", "ACC-1");
        mvc.perform(get("/audit/compliance/access-report").with(READER))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.reportType").value("ACCOUNT_ACCESS"))
                .andExpect(jsonPath("$.results", hasSize(2)))
                .andExpect(jsonPath("$.results[0].accessCount").value(2));
        mvc.perform(get("/audit/compliance/access-report").with(READER)
                        .param("from", "2026-02-01T00:00:00Z").param("to", "2026-01-01T00:00:00Z"))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/audit/compliance/access-report").with(READER).param("from", "garbage"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error", is("Parameter 'from' has an invalid format")));
    }
}
