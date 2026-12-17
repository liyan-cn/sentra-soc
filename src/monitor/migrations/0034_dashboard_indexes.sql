CREATE INDEX IF NOT EXISTS idx_alert_window_coverage ON soc_alerts(occurred_at DESC,src_ip,event_id,title);
CREATE INDEX IF NOT EXISTS idx_decision_location ON policy_decisions(event_id,created_at DESC,location) WHERE decision<>'IGNORE';
CREATE INDEX IF NOT EXISTS idx_block_execution_window ON playbook_executions(action_type,created_at,status);
