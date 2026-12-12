-- ENFORIX Licence Manager schema (PostgreSQL 14+). Migration 0001.
-- Isolated database; never shared with SmartEPT.

CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE IF NOT EXISTS customers (
  id          text PRIMARY KEY,
  name        text NOT NULL CHECK (length(name) BETWEEN 2 AND 200),
  gstin       text CHECK (gstin IS NULL OR gstin ~ '^[0-9]{2}[A-Z0-9]{10}[0-9A-Z]Z[0-9A-Z]$'),
  state_code  text CHECK (state_code IS NULL OR state_code ~ '^[0-9]{2}$'),
  email       text,
  phone       text CHECK (phone IS NULL OR phone ~ '^\+91[6-9][0-9]{9}$'),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed')),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id             text PRIMARY KEY,
  customer_id    text NOT NULL REFERENCES customers(id),
  seats          int  NOT NULL CHECK (seats > 0 AND seats <= 100000),
  state          text NOT NULL CHECK (state IN ('created','payment_pending','paid','cancelled','revoked')),
  term_start     timestamptz NOT NULL,
  term_end       timestamptz NOT NULL CHECK (term_end > term_start),
  grace_days     int  NOT NULL DEFAULT 15 CHECK (grace_days BETWEEN 0 AND 90),
  trial          boolean NOT NULL DEFAULT false,
  complimentary  boolean NOT NULL DEFAULT false,
  approved_by    text,          -- required for trial / complimentary
  price_snapshot jsonb,         -- immutable copy of the order pricing
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (NOT (trial OR complimentary) OR approved_by IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS subscriptions_customer ON subscriptions(customer_id);

-- Activation codes are random 160-bit values shown once; only the SHA-256 is stored.
CREATE TABLE IF NOT EXISTS activation_codes (
  code_hash       text PRIMARY KEY,
  subscription_id text NOT NULL REFERENCES subscriptions(id),
  revoked         boolean NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS activations (
  id               text PRIMARY KEY,
  subscription_id  text NOT NULL REFERENCES subscriptions(id),
  device_fp        text NOT NULL CHECK (device_fp ~ '^[0-9a-f]{64}$'),
  device_pub       bytea NOT NULL,
  device_name      text NOT NULL DEFAULT '',
  app_version      text NOT NULL DEFAULT '',
  os_version       text NOT NULL DEFAULT '',
  state            text NOT NULL CHECK (state IN ('active','released','transferred','revoked')),
  offline          boolean NOT NULL DEFAULT false,
  activated_at     timestamptz NOT NULL DEFAULT now(),
  ended_at         timestamptz,
  end_reason       text,
  last_refresh_at  timestamptz,
  last_request_ts  timestamptz      -- monotonic per device: replay protection for refresh
);
-- one active seat per device per subscription; the seat count is enforced
-- under a row lock on the subscription (see store.go activate()).
CREATE UNIQUE INDEX IF NOT EXISTS activations_one_active ON activations(subscription_id, device_fp) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS activations_sub_state ON activations(subscription_id, state);

CREATE TABLE IF NOT EXISTS audit_log (
  id        bigserial PRIMARY KEY,
  ts        timestamptz NOT NULL DEFAULT now(),
  actor     text NOT NULL,
  action    text NOT NULL,
  entity    text NOT NULL,
  entity_id text NOT NULL,
  detail    jsonb
);
-- audit_log is append-only for the application role:
--   REVOKE UPDATE, DELETE ON audit_log FROM enforix_app;  (see deployment/)

INSERT INTO schema_migrations(version) VALUES (1) ON CONFLICT DO NOTHING;

-- Migration 0002: portal trials. Each customer has at most one trial
-- subscription; every PC gets trial.days from its own first activation,
-- once per hardware ID across all customers (reinstall does not reset it).
CREATE TABLE IF NOT EXISTS settings (
  key        text PRIMARY KEY,
  value      jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO settings(key, value) VALUES ('trial', '{"days": 3, "seats": 10}') ON CONFLICT DO NOTHING;
INSERT INTO settings(key, value) VALUES ('smtp', '{"host": "smtp.gmail.com", "port": 587, "username": "do-notreply@enforix.in", "from": "do-notreply@enforix.in", "from_name": "ENFORIX"}') ON CONFLICT DO NOTHING;
ALTER TABLE activations ADD COLUMN IF NOT EXISTS valid_until timestamptz;  -- per-device end (trials)
ALTER TABLE activations ADD COLUMN IF NOT EXISTS hardware_id text;
CREATE TABLE IF NOT EXISTS trials (
  hardware_id text PRIMARY KEY CHECK (hardware_id ~ '^[0-9a-f]{64}$'),
  customer_id text NOT NULL REFERENCES customers(id),
  device_fp   text NOT NULL,
  started_at  timestamptz NOT NULL,
  ends_at     timestamptz NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_one_trial ON subscriptions(customer_id) WHERE trial;
-- one customer account per legal entity (GSTIN), so a second account cannot claim a second trial
CREATE UNIQUE INDEX IF NOT EXISTS customers_gstin_unique ON customers(gstin) WHERE gstin IS NOT NULL;
INSERT INTO schema_migrations(version) VALUES (2) ON CONFLICT DO NOTHING;
-- plan, signed into every licence. One edition since 2026-12-10: every
-- subscription is 'standard'. The constraint still accepts the old values so
-- an older Licence Manager binary can start on this database (rollback).
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS plan text NOT NULL DEFAULT 'standard';
ALTER TABLE subscriptions ALTER COLUMN plan SET DEFAULT 'standard';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='subscriptions_plan_check' AND pg_get_constraintdef(oid) LIKE '%standard%') THEN
    ALTER TABLE subscriptions DROP CONSTRAINT IF EXISTS subscriptions_plan_check;
    ALTER TABLE subscriptions ADD CONSTRAINT subscriptions_plan_check CHECK (plan IN ('','starter','business','enterprise','standard'));
  END IF;
END $$;
UPDATE subscriptions SET plan='standard' WHERE plan<>'standard';

-- Fixed-window rate limits, shared by every Licence Manager instance.
CREATE UNLOGGED TABLE IF NOT EXISTS rate_limits (
  k text PRIMARY KEY,
  window_start timestamptz NOT NULL,
  n int NOT NULL
);
-- Tamper-evident audit trail (like SmartEPT's "Verify audit trail"): every new
-- row stores the hash of the row before it and its own hash, so a changed,
-- removed or inserted row breaks the chain. Central > Audit log > Verify.
-- Rows written before this migration have no hash; the chain starts after them.
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash text;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS hash text;
CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS trigger AS $$
BEGIN
  -- the row lock on the tip makes writers take turns, so the chain never forks
  SELECT coalesce(value->>'hash', '') INTO NEW.prev_hash FROM settings WHERE key = 'audit_tip' FOR UPDATE;
  NEW.hash := encode(sha256(convert_to(concat_ws(chr(31), NEW.prev_hash, NEW.id::text,
    ((extract(epoch FROM NEW.ts) * 1000000)::bigint)::text, NEW.actor, NEW.action, NEW.entity, NEW.entity_id, coalesce(NEW.detail::text, '')), 'UTF8')), 'hex');
  UPDATE settings SET value = jsonb_build_object('hash', NEW.hash, 'id', NEW.id), updated_at = now() WHERE key = 'audit_tip';
  RETURN NEW;
END $$ LANGUAGE plpgsql;
INSERT INTO settings(key, value) VALUES ('audit_tip', '{"hash": ""}') ON CONFLICT DO NOTHING;
CREATE OR REPLACE TRIGGER audit_log_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_chain();
-- Central "Delete customer" (2026-12-12) is a soft delete: status 'deleted'.
ALTER TABLE customers DROP CONSTRAINT IF EXISTS customers_status_check;
ALTER TABLE customers ADD CONSTRAINT customers_status_check CHECK (status IN ('active','suspended','closed','deleted'));
