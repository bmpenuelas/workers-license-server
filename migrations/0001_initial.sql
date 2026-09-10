PRAGMA foreign_keys = ON;

CREATE TABLE products (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'archived')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE plans (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL REFERENCES products(id),
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  duration_days INTEGER,
  activation_limit INTEGER,
  offline_grace_days INTEGER NOT NULL DEFAULT 30,
  revalidation_days INTEGER NOT NULL DEFAULT 14,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'archived')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(product_id, slug),
  CHECK(duration_days IS NULL OR duration_days > 0),
  CHECK(activation_limit IS NULL OR activation_limit > 0),
  CHECK(offline_grace_days >= 0),
  CHECK(revalidation_days >= 0)
);

CREATE TABLE entitlements (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL REFERENCES products(id),
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(product_id, code)
);

CREATE TABLE plan_entitlements (
  plan_id TEXT NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
  entitlement_id TEXT NOT NULL REFERENCES entitlements(id) ON DELETE CASCADE,
  PRIMARY KEY(plan_id, entitlement_id)
);

CREATE TABLE customers (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE,
  display_name TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  anonymized_at TEXT
);

CREATE TABLE licenses (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL REFERENCES products(id),
  plan_id TEXT NOT NULL REFERENCES plans(id),
  customer_id TEXT REFERENCES customers(id),
  license_key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'revoked')),
  issued_at TEXT NOT NULL,
  expires_at TEXT,
  suspended_at TEXT,
  revoked_at TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX licenses_product_key_idx ON licenses(product_id, license_key_hash);
CREATE INDEX licenses_customer_idx ON licenses(customer_id);

CREATE TABLE activations (
  id TEXT PRIMARY KEY,
  license_id TEXT NOT NULL REFERENCES licenses(id),
  device_hash TEXT NOT NULL,
  device_name TEXT,
  platform TEXT,
  app_version TEXT,
  activated_at TEXT NOT NULL,
  last_validated_at TEXT NOT NULL,
  deactivated_at TEXT,
  revoked_at TEXT,
  UNIQUE(license_id, device_hash)
);
CREATE INDEX activations_license_active_idx ON activations(license_id, deactivated_at, revoked_at);

CREATE TABLE provider_mappings (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  external_product_ref TEXT NOT NULL,
  external_plan_ref TEXT NOT NULL,
  product_id TEXT NOT NULL REFERENCES products(id),
  plan_id TEXT NOT NULL REFERENCES plans(id),
  created_at TEXT NOT NULL,
  UNIQUE(provider, external_product_ref, external_plan_ref)
);

CREATE TABLE transactions (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  provider_event_id TEXT NOT NULL,
  provider_transaction_id TEXT,
  customer_id TEXT REFERENCES customers(id),
  product_id TEXT REFERENCES products(id),
  plan_id TEXT REFERENCES plans(id),
  amount INTEGER,
  currency TEXT,
  status TEXT NOT NULL,
  raw_metadata TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE(provider, provider_event_id)
);

CREATE TABLE audit_events (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  license_id TEXT REFERENCES licenses(id),
  activation_id TEXT REFERENCES activations(id),
  actor_type TEXT NOT NULL CHECK(actor_type IN ('admin', 'client', 'provider', 'system')),
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX audit_events_created_idx ON audit_events(created_at DESC);
CREATE INDEX audit_events_license_idx ON audit_events(license_id, created_at DESC);

CREATE TABLE rate_limits (
  bucket TEXT PRIMARY KEY,
  window_started_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL
);

-- The trigger makes the final activation slot atomic in D1/SQLite. NULL means unlimited.
CREATE TRIGGER enforce_activation_limit
BEFORE INSERT ON activations
WHEN NEW.deactivated_at IS NULL AND NEW.revoked_at IS NULL
BEGIN
  SELECT CASE WHEN (
    SELECT p.activation_limit
    FROM licenses l JOIN plans p ON p.id = l.plan_id
    WHERE l.id = NEW.license_id
  ) IS NOT NULL AND (
    SELECT COUNT(*) FROM activations a
    WHERE a.license_id = NEW.license_id AND a.deactivated_at IS NULL AND a.revoked_at IS NULL
  ) >= (
    SELECT p.activation_limit
    FROM licenses l JOIN plans p ON p.id = l.plan_id
    WHERE l.id = NEW.license_id
  ) THEN RAISE(ABORT, 'activation_limit_reached') END;
END;
