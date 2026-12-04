CREATE TABLE host_offline_reminder_rules (
    asset_id TEXT PRIMARY KEY REFERENCES soc_assets(id) ON DELETE CASCADE,
    delay_hours INTEGER NOT NULL CHECK (delay_hours BETWEEN 1 AND 720),
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
