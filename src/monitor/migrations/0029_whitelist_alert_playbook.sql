INSERT OR IGNORE INTO managed_playbooks
  (id,name,enabled,priority,definition_json,created_by,updated_by,created_at,updated_at)
VALUES
  ('close-whitelisted-source-alert','白名单源 IP 自动关闭告警',1,100,
   '{"id":"close-whitelisted-source-alert","name":"白名单源 IP 自动关闭告警","enabled":true,"priority":100,"trigger":"whitelist_alert_created","match":{},"actions":[{"type":"close_alert","reason":"事件源 IP 命中有效白名单"}]}',
   'system','system',strftime('%Y-%m-%dT%H:%M:%f+00:00','now'),strftime('%Y-%m-%dT%H:%M:%f+00:00','now'));
