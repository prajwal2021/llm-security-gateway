-- Six demo tenants with deliberately different policies, so each code path in
-- the gateway has a tenant that exercises it.
--
-- DEMO CREDENTIALS. These keys are published in the README and exist only so
-- the stack can be exercised locally. Never load this file outside a
-- development environment.

INSERT INTO tenants (id, name, api_key_hash, hmac_secret, config) VALUES

-- Strict default: block attacks, redact PII, fail closed.
('acme', 'Acme Corp (strict)', sha256('sk-demo-acme-4f1d9a7c2b6e'::bytea), NULL, '{
  "rate_limit": {"rps": 50, "burst": 100},
  "providers": ["mock-primary", "mock-secondary"]
}'),

-- Requires HMAC-signed requests.
('globex', 'Globex (signed requests)', sha256('sk-demo-globex-8c3e5b1a9d7f'::bytea), 'demo-globex-signing-secret', '{
  "rate_limit": {"rps": 50, "burst": 100},
  "providers": ["mock-primary", "mock-secondary"]
}'),

-- Availability over strictness: flag instead of block, fail open.
('initech', 'Initech (monitor only)', sha256('sk-demo-initech-2a6f8d4c1e9b'::bytea), NULL, '{
  "rate_limit": {"rps": 50, "burst": 100},
  "providers": ["mock-secondary", "mock-primary"],
  "policy": {
    "injection": {"threshold": 0.85, "action": "flag"},
    "jailbreak": {"threshold": 0.80, "action": "flag"},
    "pii": {"action": "flag", "min_score": 0.5},
    "on_detector_error": "fail_open",
    "session": {"degraded_factor": 1.0, "critical_action": "flag"}
  }
}'),

-- Regulated: PII is not allowed at all, audit is synchronous.
('umbrella', 'Umbrella Health (regulated)', sha256('sk-demo-umbrella-7e9b3c5a1f2d'::bytea), NULL, '{
  "rate_limit": {"rps": 20, "burst": 40},
  "providers": ["mock-primary", "mock-secondary"],
  "policy": {
    "pii": {"action": "block", "min_score": 0.4},
    "audit": "sync"
  }
}'),

-- Tight rate limit, for demonstrating 429s.
('hooli', 'Hooli (rate limited)', sha256('sk-demo-hooli-5d2c7a9e3b1f'::bytea), NULL, '{
  "rate_limit": {"rps": 2, "burst": 4},
  "providers": ["mock-primary", "mock-secondary"]
}'),

-- Redacts PII but does not rehydrate; also scans assistant history.
('stark', 'Stark Industries (no rehydration)', sha256('sk-demo-stark-9a1f3e7c5b2d'::bytea), NULL, '{
  "rate_limit": {"rps": 50, "burst": 100},
  "providers": ["mock-primary", "mock-secondary"],
  "policy": {
    "pii": {"action": "redact", "min_score": 0.5, "rehydrate": false},
    "scan_roles": ["user", "tool", "assistant"]
  }
}')

ON CONFLICT (id) DO UPDATE
   SET name = EXCLUDED.name,
       api_key_hash = EXCLUDED.api_key_hash,
       hmac_secret = EXCLUDED.hmac_secret,
       config = EXCLUDED.config,
       updated_at = now();
