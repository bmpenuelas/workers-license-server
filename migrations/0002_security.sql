-- Prevent UPDATE/reactivation from bypassing the INSERT activation-slot guard.
ALTER TABLE activations ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1;
CREATE TRIGGER enforce_reactivation_limit
BEFORE UPDATE OF deactivated_at, revoked_at ON activations
WHEN NEW.deactivated_at IS NULL AND NEW.revoked_at IS NULL
  AND (OLD.deactivated_at IS NOT NULL OR OLD.revoked_at IS NOT NULL)
BEGIN
  SELECT CASE WHEN (
    SELECT COUNT(*) FROM activations a
    WHERE a.license_id = NEW.license_id AND a.id != NEW.id
      AND a.deactivated_at IS NULL AND a.revoked_at IS NULL
  ) >= (
    SELECT p.activation_limit FROM licenses l JOIN plans p ON p.id = l.plan_id
    WHERE l.id = NEW.license_id
  ) THEN RAISE(ABORT, 'activation_limit_reached') END;
END;

-- Stable, bounded limiter buckets replace the old ever-growing minute keys.
DELETE FROM rate_limits;

-- Production fulfillment fails closed until each mapping pins its price floor.
ALTER TABLE provider_mappings ADD COLUMN minimum_amount INTEGER CHECK(minimum_amount > 0);
ALTER TABLE provider_mappings ADD COLUMN currency TEXT CHECK(length(currency) = 3);

-- One settlement per provider payment, regardless of webhook delivery/event ID.
CREATE TABLE payment_settlements (
  provider TEXT NOT NULL,
  payment_id TEXT NOT NULL,
  license_id TEXT REFERENCES licenses(id),
  status TEXT NOT NULL CHECK(status IN ('paid', 'revoked')),
  PRIMARY KEY(provider, payment_id)
);
-- Preserve previously issued payment associations without issuing new licenses.
INSERT OR IGNORE INTO payment_settlements (provider, payment_id, license_id, status)
SELECT json_extract(metadata, '$.provider'), json_extract(metadata, '$.transactionId'), id,
  CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'paid' END
FROM licenses WHERE json_valid(metadata)
  AND json_extract(metadata, '$.provider') IS NOT NULL
  AND json_extract(metadata, '$.transactionId') IS NOT NULL;
