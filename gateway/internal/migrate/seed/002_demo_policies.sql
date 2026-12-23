-- Demo tenants for the features added after the first seed.

-- acme: cut a response that reproduces the system prompt.
UPDATE tenants
   SET config = jsonb_set(config, '{policy}', COALESCE(config->'policy', '{}'::jsonb) || '{"prompt_leak": "block"}'::jsonb),
       updated_at = now()
 WHERE id = 'acme';

-- initech: monitor-only tenant that is trialling a blocking policy in shadow
-- mode. Its live decisions stay "flag"; what the stricter policy would have
-- done is recorded next to each one.
UPDATE tenants
   SET config = config || '{"shadow_policy": {
         "injection": {"threshold": 0.85, "action": "block"},
         "jailbreak": {"threshold": 0.80, "action": "block"},
         "pii": {"action": "redact", "min_score": 0.5}
       }}'::jsonb,
       updated_at = now()
 WHERE id = 'initech';

-- hooli: tight concurrency cap as well as its tight rate limit.
UPDATE tenants
   SET config = config || '{"max_concurrency": 2}'::jsonb, updated_at = now()
 WHERE id = 'hooli';
