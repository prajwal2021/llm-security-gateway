-- Signed tree heads replace the HMAC checkpoints of 001.
--
-- A tree head commits to the first `tree_size` rows of a tenant's chain with a
-- Merkle root and an Ed25519 signature. Unlike the HMAC it can be verified
-- with a public key, and it supports inclusion and consistency proofs (see
-- gateway/internal/audit/merkle.go).

DROP TABLE IF EXISTS audit_checkpoints;

CREATE TABLE IF NOT EXISTS audit_tree_heads (
    tenant_id   TEXT        NOT NULL,
    tree_size   BIGINT      NOT NULL CHECK (tree_size > 0),
    root_hash   BYTEA       NOT NULL CHECK (octet_length(root_hash) = 32),
    signature   BYTEA       NOT NULL CHECK (octet_length(signature) = 64),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, tree_size)
);
