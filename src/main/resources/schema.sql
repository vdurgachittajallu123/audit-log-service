-- Append-only audit log schema (H2).

CREATE TABLE IF NOT EXISTS chain_state (
    id            INT PRIMARY KEY,
    last_sequence BIGINT      NOT NULL,
    last_hash     VARCHAR(64) NOT NULL
);

-- Initialise the chain head once; never overwrite an existing head.
INSERT INTO chain_state (id, last_sequence, last_hash)
SELECT 1, 0, 'GENESIS' WHERE NOT EXISTS (SELECT 1 FROM chain_state WHERE id = 1);

CREATE TABLE IF NOT EXISTS audit_event (
    sequence_no             BIGINT        PRIMARY KEY,
    event_id                VARCHAR(36)   NOT NULL UNIQUE,
    event_type              VARCHAR(120)  NOT NULL,
    actor_id                VARCHAR(200)  NOT NULL,
    resource_type           VARCHAR(120)  NOT NULL,
    resource_id             VARCHAR(200)  NOT NULL,
    payload_json            CLOB          NOT NULL,
    occurred_at             TIMESTAMP WITH TIME ZONE NOT NULL,
    recorded_at             TIMESTAMP WITH TIME ZONE NOT NULL,
    submitted_by            VARCHAR(100)  NOT NULL,
    previous_hash           VARCHAR(64)   NOT NULL,
    record_hash             VARCHAR(64)   NOT NULL,
    commitment_key_id       VARCHAR(32)   NOT NULL,
    payload_commitment      VARCHAR(64)   NOT NULL,
    integrity_key_id        VARCHAR(32)   NOT NULL,
    payload_integrity       VARCHAR(64)   NOT NULL,
    archived                BOOLEAN       NOT NULL DEFAULT FALSE,
    idempotency_key         VARCHAR(100)  NOT NULL,
    idempotency_fingerprint VARCHAR(64)   NOT NULL,
    CONSTRAINT uq_audit_idempotency UNIQUE (idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_audit_actor     ON audit_event(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_resource  ON audit_event(resource_type, resource_id);
CREATE INDEX IF NOT EXISTS idx_audit_type_time ON audit_event(event_type, occurred_at);
