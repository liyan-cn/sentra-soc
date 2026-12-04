ALTER TABLE vpn_sessions ADD COLUMN device_id TEXT;
CREATE INDEX idx_vpn_session_device_user ON vpn_sessions(device_id, username, status);
