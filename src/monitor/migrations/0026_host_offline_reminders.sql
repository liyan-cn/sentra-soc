CREATE TABLE host_offline_reminders (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES soc_assets(id) ON DELETE CASCADE,
    due_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_offline_reminders_due ON host_offline_reminders(due_at) WHERE status='pending';
CREATE INDEX idx_offline_reminders_asset ON host_offline_reminders(asset_id, due_at DESC);
