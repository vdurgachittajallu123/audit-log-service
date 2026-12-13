package com.example.auditlog.service;

import com.example.auditlog.api.AppendResult;
import com.example.auditlog.api.CreateAuditEventRequest;
import com.example.auditlog.support.IntegrationTestBase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/** TEST-06: concurrent writers cannot fork the chain, skip/duplicate sequences or double-apply an Idempotency-Key. */
class ConcurrencyIT extends IntegrationTestBase {

    @Autowired AuditLogService service;

    static CreateAuditEventRequest req(int i) {
        return new CreateAuditEventRequest("ACCOUNT_ACCESS", "user-" + i, "ACCOUNT", "ACC-" + i, Map.of("n", i), null);
    }

    @Test
    void parallelAppendsProduceOneContiguousVerifiableChain() throws Exception {
        int threads = 8;
        int perThread = 25;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            int base = t * perThread;
            futures.add(pool.submit(() -> {
                start.await();
                for (int i = 0; i < perThread; i++) {
                    service.append(req(base + i), UUID.randomUUID().toString(), "writer");
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) {
            f.get();
        }
        pool.shutdown();

        int total = threads * perThread;
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isEqualTo(total);
        assertThat(jdbc.queryForObject("SELECT MAX(sequence_no) FROM audit_event", Long.class)).isEqualTo(total);
        assertThat(jdbc.queryForObject("SELECT COUNT(DISTINCT previous_hash) FROM audit_event", Long.class))
                .as("no two records share a parent => no fork").isEqualTo(total);
        assertThat(service.verify().intact()).isTrue();
    }

    @Test
    void sameIdempotencyKeyFromManyThreadsCreatesExactlyOneRecord() throws Exception {
        int threads = 10;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<AppendResult>> futures = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            Callable<AppendResult> c = () -> {
                start.await();
                return service.append(req(1), "shared-key", "writer");
            };
            futures.add(pool.submit(c));
        }
        start.countDown();
        int created = 0;
        String eventId = null;
        for (Future<AppendResult> f : futures) {
            AppendResult r = f.get();
            created += r.created() ? 1 : 0;
            eventId = eventId == null ? r.event().eventId() : eventId;
            assertThat(r.event().eventId()).isEqualTo(eventId);
        }
        pool.shutdown();
        assertThat(created).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event", Long.class)).isEqualTo(1);
    }
}
