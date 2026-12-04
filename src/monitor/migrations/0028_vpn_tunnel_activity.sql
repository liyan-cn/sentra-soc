CREATE TABLE vpn_tunnel_activity (
    device_id TEXT NOT NULL,
    virtual_ip TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (device_id, virtual_ip)
);
CREATE INDEX idx_vpn_tunnel_activity_seen ON vpn_tunnel_activity(last_seen_at);
CREATE INDEX idx_vpn_sessions_virtual_ip ON vpn_sessions(virtual_ip);
