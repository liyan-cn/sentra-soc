CREATE INDEX IF NOT EXISTS idx_execution_evidence ON playbook_executions(event_id);
CREATE INDEX IF NOT EXISTS idx_review_evidence ON review_cases(event_id);
CREATE INDEX IF NOT EXISTS idx_notice_window ON notification_logs(created_at,status);
