-- Tenants ---------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tenants (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    -- SHA-256 of the API key. The key itself is shown once at creation and
    -- never stored, so a database dump does not contain usable credentials.
    api_key_hash  BYTEA NOT NULL UNIQUE CHECK (octet_length(api_key_hash) = 32),
    -- Optional request-signing secret. In production this column would hold a
    -- KMS-wrapped value or a secret-manager reference, not the secret.
    hmac_secret   TEXT,
    config        JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Audit chain -----------------------------------------------------------
--
-- Append-only, one hash chain per tenant:
--
--   hash(n) = SHA-256( fields(n) || hash(n-1) )
--
-- Changing or deleting any row breaks every hash after it. See
-- gateway/internal/audit for the exact byte layout.

CREATE TABLE IF NOT EXISTS audit_log (
    tenant_id   TEXT        NOT NULL,
    seq         BIGINT      NOT NULL CHECK (seq > 0),
    ts          TIMESTAMPTZ NOT NULL,
    request_id  TEXT        NOT NULL,
    event_type  TEXT        NOT NULL,
    -- The payload is stored as the exact bytes that were hashed. JSONB would
    -- reorder keys and normalise numbers, so a hash recomputed from it would
    -- not match even for an untouched row.
    payload     TEXT        NOT NULL,
    prev_hash   BYTEA       NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash        BYTEA       NOT NULL CHECK (octet_length(hash) = 32),
    -- Queryable view of the payload. Generated, so it cannot drift from the
    -- hashed text.
    payload_json JSONB GENERATED ALWAYS AS (payload::jsonb) STORED,
    PRIMARY KEY (tenant_id, seq)
);

CREATE INDEX IF NOT EXISTS audit_log_request_idx ON audit_log (request_id);
CREATE INDEX IF NOT EXISTS audit_log_ts_idx ON audit_log (tenant_id, ts);

-- Head of each chain. Writers lock per tenant, read the head, append, and
-- move the head in one transaction.
CREATE TABLE IF NOT EXISTS audit_heads (
    tenant_id  TEXT PRIMARY KEY,
    seq        BIGINT NOT NULL,
    hash       BYTEA  NOT NULL CHECK (octet_length(hash) = 32)
);

-- Signed checkpoints. A hash chain alone proves internal consistency; someone
-- with write access could rewrite a chain from row k to the head and it would
-- still verify. A checkpoint is an HMAC over (tenant, seq, hash) made with a
-- key that is not in this database, so a rewritten chain no longer matches the
-- checkpoints taken before the rewrite. Exporting checkpoints off-box (object
-- lock storage, a transparency log) closes the remaining gap.
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    tenant_id   TEXT        NOT NULL,
    seq         BIGINT      NOT NULL,
    hash        BYTEA       NOT NULL,
    mac         BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, seq)
);

-- Defence in depth: the table refuses UPDATE and DELETE even from a role that
-- holds those privileges. This does not stop a superuser (who can drop the
-- trigger); it stops bugs, ORMs and curious operators. The chain is what
-- makes superuser tampering detectable.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
