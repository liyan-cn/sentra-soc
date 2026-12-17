CREATE TABLE IF NOT EXISTS syslog_audit_hourly(
  hour TEXT NOT NULL, device_id TEXT NOT NULL, kind TEXT NOT NULL,
  lines INTEGER NOT NULL, last_seen_at TEXT NOT NULL,
  PRIMARY KEY(hour,device_id,kind)
);
CREATE INDEX IF NOT EXISTS idx_syslog_audit_device ON syslog_audit_hourly(device_id,hour);
