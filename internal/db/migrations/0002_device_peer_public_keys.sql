ALTER TABLE devices ADD COLUMN peer_public_key TEXT NULL;
ALTER TABLE devices ADD COLUMN peer_cert_fingerprint TEXT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_active_peer_public_key
    ON devices(peer_public_key)
    WHERE peer_public_key IS NOT NULL AND peer_public_key != '' AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS revocation_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO revocation_state (id, epoch) VALUES (1, 0);
