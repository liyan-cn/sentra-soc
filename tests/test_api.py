from pathlib import Path

from monitor.api.app import create_app, run_server
from monitor.infrastructure.database import Database
from monitor.domain.models import utc_now
from datetime import timedelta


class FakeSettings:
    admin_token = "test-secret"
    config_path = Path(__file__).parents[1] / "config" / "base.yaml"
    def section(self, name):
        return {"rules_file": "./config/rules.yaml"} if name == "policy" else {}


def test_threat_correlations_are_workspace_scoped_and_read_only(tmp_path):
    db = Database(tmp_path / "correlations.db")
    db.initialize()
    stamp = (utc_now() - timedelta(minutes=12)).isoformat()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO workspaces(id,name,created_by,created_at,updated_at)
            VALUES('other','Other','test',?,?)""", (stamp, stamp))
        for index in range(12):
            conn.execute("""INSERT INTO soc_alerts(id,workspace_id,title,source,src_ip,dst_ip,severity,status,occurred_at,updated_at)
                VALUES(?,?, 'test',?,'192.0.2.100',?,'high',?,?,?)""",
                         (str(index), "default" if index < 11 else "other", "IPS" if index % 2 else "WAF",
                          "192.0.2." + str(max(1, index-2)), "suppressed" if index == 10 else "open", stamp, stamp))
    client = create_app(FakeSettings(), db).test_client()
    path = "/api/v1/threat-models/correlations"
    assert client.get(path).status_code == 401
    headers = {"Authorization": "Bearer test-secret"}
    data = client.get(path, headers=headers).json["data"]
    matches = {row["model"]:row["evidence_count"] for row in data["matches"]}
    assert matches == {"target_fanout": 7, "multi_sensor": 2}
    assert data["sample_size"] == 10
    assert client.get(path, headers={**headers, "X-Workspace-ID":"other"}).json["data"]["matches"] == []
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0


def test_manual_vmware_recovery_and_readonly_config_test(tmp_path, monkeypatch):
    import json
    from monitor.services.vmware_recovery import recovery_command

    db = Database(tmp_path / "vmware-manual.db")
    db.initialize()
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,source,created_at,updated_at)
            VALUES('vm','default','test VM','virtual','192.0.2.8','host-monitor',?,?)""", (stamp, stamp))
        conn.execute("""INSERT INTO hosts(ip,status,last_checked_at,last_changed_at,last_probe_json)
            VALUES('192.0.2.8','offline',?,?,'{"online":false}')""", (stamp, stamp))
    target = {"web_revision": stamp}
    monkeypatch.setattr("monitor.api.soc_features.recovery_target", lambda *_: target)
    monkeypatch.setattr("monitor.api.soc_features.prepared", lambda _: True)
    monkeypatch.setattr("monitor.services.vmware_recovery.recovery_target", lambda *_: target)
    monkeypatch.setattr("monitor.services.vmware_recovery.prepared", lambda _: True)
    calls = []
    monkeypatch.setattr("monitor.api.soc_features.execute_vmware",
                        lambda target, *, verify_only: calls.append(verify_only))
    settings = FakeSettings()
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    endpoint = "/api/v1/assets/vm/vmware-recovery"
    for _ in range(2):
        assert client.post(endpoint + "/config/test", headers=headers).json["data"]["status"] == "verified"
    assert calls == [True, True]
    assert client.post(endpoint + "/restart", headers=headers,
                       json={"reason": "blue screen", "hard_reset": "true"}).status_code == 400
    for code in (202, 409):
        assert client.post(endpoint + "/restart", headers=headers,
                           json={"reason": "blue screen", "hard_reset": True}).status_code == code
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox WHERE action_type='NOTIFY'").fetchone()[0] == 1
        rows = conn.execute("SELECT payload_json FROM action_outbox WHERE action_type='VMWARE_RESTART'").fetchall()
    assert len(rows) == 1
    payload = json.loads(rows[0][0])
    assert payload["hard_reset"] is True
    assert recovery_command(db, settings, payload) == target
    with db.transaction() as conn:
        conn.execute("UPDATE hosts SET status='online' WHERE ip='192.0.2.8'")
    assert recovery_command(db, settings, payload) is None


def test_notification_template_preview_save_reset_and_delivery(tmp_path):
    from monitor.services import notification_templates

    db = Database(tmp_path / "templates.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    admin = {"Authorization": "Bearer test-secret"}
    base = "/api/v1/notification-templates"
    response = client.get(base, headers=admin)
    assert len(response.json["data"]) == 12
    for item in response.json["data"]:
        preview = client.post(base + "/" + item["kind"] + "/preview", headers=admin,
                              json={"text": item["default"]}).json["data"]["content"]
        assert preview.startswith("Monitor 3.0｜")
        assert "{{" not in preview and "（北京时间）" in preview
    assert client.get(base).status_code == 401
    path = base + "/security_event"
    original = notification_templates.payload("security_event", {
        "src_ip":"203.0.113.8", "source":"TOPSEC_WAF", "occurred_at":"2026-12-04 03:55:57",
        "severity": "high", "decision": "BLOCK", "location": "中国/四川/成都",
    })
    assert "【日志来源】TOPSEC_WAF" in original["content"]
    assert "【事件级别】高危" in original["content"]
    assert "【策略判定】封禁判定" in original["content"]
    assert "【源IP归属地】中国/四川/成都" in original["content"]
    assert client.put(path, headers=admin, json={"text":"{{webhook}}"}).status_code == 400
    text = "{{source}}\n时间：{{occurred_at}}"
    assert client.post(path + "/preview", headers=admin, json={"text":text}).json["data"]["content"] == (
        "TOPSEC_WAF\n时间：2026-12-04 03:55:57")
    assert notification_templates.render_delivery(db, original) == original["content"]
    assert client.put(path, headers=admin, json={"text":text}).json["data"]["custom"]
    assert notification_templates.render_delivery(db, original) == "TOPSEC_WAF\n时间：2026-12-04 03:55:57"
    assert notification_templates.render_delivery(db, {"content":"existing queued message"}) == "existing queued message"
    assert not client.delete(path, headers=admin).json["data"]["custom"]
    assert notification_templates.render_delivery(db, original) == original["content"]
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE target_type='notification_template'").fetchone()[0] == 2


def test_database_lock_returns_retryable_response(tmp_path):
    import sqlite3
    db=Database(tmp_path/'busy.db'); db.initialize()
    app=create_app(FakeSettings(), db)
    @app.get('/test-busy')
    def busy():
        raise sqlite3.OperationalError('database is locked')
    response=app.test_client().get('/test-busy')
    assert response.status_code==503
    assert response.json['error']['code']=='DATABASE_BUSY'
    assert response.headers['Retry-After']=='3'


def test_device_list_web_crud_requires_opt_in_and_verifies_each_operation(tmp_path, monkeypatch):
    from monitor.common.config import Settings
    from monitor.common.errors import ExternalServiceError

    db = Database(tmp_path / "device-lists.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}, "firewall": {
        "mode": "disabled", "host": "192.0.2.1", "username": "fixture"}}, tmp_path / "config/base.yaml")

    device = {"blacklist": {}, "whitelist": {}}
    written = []

    class FixtureFirewall:
        def __init__(self, target, password):
            assert target["host"] == "192.0.2.1"

        def verified_items(self, list_type):
            return list(device[list_type].values())

        def write_list_item(self, list_type, ip, *, direction="src", remove=False, minutes=None, description=""):
            written.append((list_type, ip, remove))
            rows = device[list_type]
            key = (ip, direction)
            if remove:
                del rows[key]
            else:
                rows[key] = {"ip": ip, "list_type": list_type, "reason": "Manual", "direction": direction,
                            "protocol": "any", "inserted_at": utc_now().isoformat(), "description": description,
                            "age_time": "Permanent" if minutes is None else str(minutes),
                            "permanent": minutes is None, "hit_count": 178457, "expires_at": None}
            return self.verified_items(list_type)

    monkeypatch.setattr("monitor.api.app.HuaweiFirewallClient", FixtureFirewall)
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    base = "/api/v1/firewall-lists"
    black = base + "/blacklist"
    target = {"target_id": "default"}
    payload = {**target, "ip": "192.0.2.10", "reason": "fixture"}
    assert client.post(black, headers=headers, json=payload).status_code == 409
    assert written == []
    assert client.put(base + "/settings", headers=headers, json={**target, "enabled": True}).status_code == 200
    for list_type in ("blacklist", "whitelist"):
        path = base + "/" + list_type
        assert client.post(path, headers=headers, json={**payload, "target_id": "wrong"}).status_code == 409
        created = client.post(path, headers=headers, json=payload)
        assert created.json["data"]["outcome"] == "verified"
        assert created.json["data"]["published"] is True
        endpoint = "/api/v1/" + list_type
        main = client.get(endpoint, headers=headers).json["data"][0]
        assert main["device_editable"] and main["hit_count"] == 178457
        opposite = "whitelist" if list_type == "blacklist" else "blacklist"
        assert client.post(base + "/" + opposite, headers=headers, json=payload).status_code == 409
        assert client.post(path, headers=headers, json=payload).status_code == 409
        row = client.get(path + "?target_id=default&refresh=1", headers=headers).json["data"]["rows"][0]
        update = {**payload, "ip": "192.0.2.11", "original_ip": row["ip"], "revision": row["revision"]}
        assert client.put(path, headers=headers, json={**update, "revision": "old"}).status_code == 409
        modified = client.put(path, headers=headers, json=update).json["data"]["rows"][0]
        assert modified["ip"] == "192.0.2.11"
        deleted = client.delete(path, headers=headers, json={**target, "reason": "cleanup",
                                "original_ip": modified["ip"], "revision": modified["revision"]})
        assert deleted.json["data"]["rows"] == []
        assert deleted.json["data"]["published"] is True
        assert not client.get(endpoint, headers=headers).json["data"]
    assert len(written) == 8
    assert client.get("/api/v1/blacklist/sync-target", headers=headers).json["data"]["enforcement"]["mode"] == "disabled"
    with db.connect() as conn:
        import json
        actions = conn.execute("SELECT action_type,payload_json FROM action_outbox").fetchall()
        assert len(actions) == 1 and actions[0]["action_type"] == "NOTIFY"
        notice = json.loads(actions[0]["payload_json"])
        assert "封禁成功（已回读确认）" in notice["content"]
        assert "192.0.2.10" in notice["content"]
        assert "人工封禁 · 192.0.2.1" in notice["content"]
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='device_list_verified'").fetchone()[0] == 6

    with db.transaction() as conn:
        conn.execute("INSERT INTO whitelist_entries(network,reason,created_at) VALUES(?,?,?)",
                     ("192.0.2.0/24", "fixture", utc_now().isoformat()))
    assert client.post(black, headers=headers, json=payload).status_code == 409
    assert len(written) == 8
    with db.transaction() as conn:
        conn.execute("DELETE FROM whitelist_entries WHERE network='192.0.2.0/24'")

    # A matching local block follows a manual extension and a verified device removal.
    assert client.post(black, headers=headers, json=payload).status_code == 200
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO blacklist_entries(id,ip,desired_state,actual_state,first_seen_at,last_seen_at,
            desired_expires_at,hit_count,category,source,location,actual_firewall_target)
            VALUES('test',?,'blocked','blocked',?,?,?,1,'MANUAL','MANUAL','UNKNOWN','default')""",
            (payload['ip'],stamp,stamp,stamp))
    change = {**payload, "original_ip": payload["ip"], "minutes": 30}
    change["revision"] = client.get(black+"?target_id=default", headers=headers).json["data"]["rows"][0]["revision"]
    response = client.put(black, headers=headers, json=change)
    assert response.json["data"]["published"]
    change["revision"] = response.json["data"]["rows"][0]["revision"]
    with db.connect() as conn:
        assert conn.execute("SELECT desired_expires_at FROM blacklist_entries").fetchone()[0] > stamp
    # The same IP may already be present in both directions on the device.
    ip = payload["ip"]
    both = device["blacklist"]
    both[ip, "dst"] = dict(both[ip, "src"], direction="dst")
    rows = client.get(black+"?target_id=default&refresh=1", headers=headers).json["data"]["rows"]
    dst = next(r for r in rows if r["direction"] == "dst")
    assert dst["editable"]
    request_data = dict(change, direction="dst", revision=dst["revision"])
    assert client.delete(black, headers=headers, json=dict(request_data,direction="bogus")).status_code == 400
    assert client.delete(black, headers=headers, json=dict(request_data,direction="src")).status_code == 409
    assert len(written) == 10
    response = client.put(black, headers=headers, json=dict(request_data, minutes=90))
    assert response.json["data"]["published"]
    assert both[ip, "src"]["age_time"] == "30" and both[ip, "dst"]["age_time"] == "90"
    request_data["revision"] = next(r["revision"] for r in response.json["data"]["rows"] if r["direction"] == "dst")
    assert client.delete(black, headers=headers, json=request_data).json["data"]["published"]
    assert list(both) == [(ip, "src")]
    with db.connect() as conn:
        assert conn.execute("SELECT actual_state FROM blacklist_entries").fetchone()[0] == "blocked"
    assert client.delete(black, headers=headers, json=change).json["data"]["published"]
    assert client.get("/api/v1/blacklist",headers=headers).json["data"][0]["status_label"] == "已解封"

    def unverified(*args, **kwargs):
        raise ExternalServiceError("fixture readback failed")

    monkeypatch.setattr(FixtureFirewall, "write_list_item", unverified)
    response = client.post(black, headers=headers, json=payload)
    assert response.status_code == 502
    assert response.json["error"]["code"] == "DEVICE_RESULT_UNKNOWN"
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 2

    monkeypatch.setattr(FixtureFirewall, "verified_items", unverified)
    response = client.post(black, headers=headers, json=payload)
    assert response.status_code == 502
    assert response.json["error"]["code"] == "DEVICE_PRECHECK_FAILED"
    assert "未写入" in response.json["error"]["message"]
    assert len(written) == 13


def test_web_automatic_enforcement_only_claims_new_tasks_and_can_be_disabled(tmp_path):
    from monitor.common.config import Settings
    from monitor.workers.action_worker import claim, recheck_enforcement

    db = Database(tmp_path / "automatic-firewall.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}, "firewall": {
        "mode": "disabled", "host": "192.0.2.1"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    admin = {"Authorization": "Bearer test-secret"}
    switch = "/api/v1/blacklist/automatic-enforcement"
    target = {"enabled": True, "target_id": "default", "target_host": "192.0.2.1", "target_port": 22}

    def add(ip):
        response = client.post("/api/v1/blacklist", headers=admin, json={"ip": ip, "reason": "fixture"})
        assert response.status_code == 201
        return response.json["data"]["id"]

    historical = add("192.0.2.10")
    assert client.put(switch, headers=admin, json=target, base_url="http://192.0.2.1").status_code == 403
    assert client.put(switch, headers=admin, json={**target, "target_port": 2222}).status_code == 409
    enabled = client.put(switch, headers=admin, json=target).json["data"]
    cutoff = enabled["enabled_at"]
    assert client.put(switch, headers=admin, json=target).json["data"]["enabled_at"] == cutoff
    status = client.get("/api/v1/blacklist/sync-target", headers=admin).json["data"]
    assert status["backlog"]["block_jobs"] == status["backlog"]["entries"] == 1
    assert status["enforcement"]["mode"] == "live" and not status["enforcement"]["worker_ready"]
    assert claim(db, "fixture", 60, "live", "default", cutoff) is None
    fresh = add("192.0.2.11")
    job = claim(db, "fixture", 60, "live", "default", cutoff)
    assert job["aggregate_id"] == fresh
    assert recheck_enforcement(db, settings, job, {"ip": "192.0.2.11", "minutes": 1440}, "default", "live", cutoff)
    assert client.put(switch, headers=admin, json={"enabled": False}).json["data"]["enabled"] is False
    assert not recheck_enforcement(db, settings, job, {"ip": "192.0.2.11", "minutes": 1440}, "default", "live", cutoff)
    with db.connect() as conn:
        rows = dict(conn.execute("SELECT aggregate_id,status FROM action_outbox").fetchall())
    assert rows == {historical: "pending", fresh: "cancelled"}


def test_web_local_list_deletion_cancels_only_unattempted_blacklist_actions(tmp_path):
    db = Database(tmp_path / "lists.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}

    def add_black(ip):
        result = client.post("/api/v1/blacklist", headers=headers,
                             json={"ip": ip, "reason": "fixture"})
        assert result.status_code == 201
        return result.json["data"]["id"]

    local = add_black("192.0.2.10")
    mirrored = add_black("192.0.2.11")
    running = add_black("192.0.2.12")
    with db.transaction() as conn:
        conn.execute("""INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at)
            VALUES('device-entry','blacklist','src','192.0.2.11',?)""", (utc_now().isoformat(),))
        conn.execute("UPDATE action_outbox SET status='running' WHERE aggregate_id=?", (running,))

    rows = {row["id"]:row for row in client.get("/api/v1/blacklist", headers=headers).json["data"]}
    assert rows[local]["can_delete_local"] is True
    assert rows[running]["can_delete_local"] is False
    for entry in (mirrored, running):
        response = client.delete(f"/api/v1/blacklist/{entry}/local", headers=headers, json={"reason": "test"})
        assert response.status_code == 409
    response = client.delete(f"/api/v1/blacklist/{local}/local", headers=headers, json={"reason": "test"})
    assert response.json["data"]["cancelled_actions"] == 1
    with db.connect() as conn:
        assert conn.execute("SELECT status FROM action_outbox WHERE aggregate_id=?", (local,)).fetchone()[0] == "cancelled"
        assert conn.execute("SELECT id FROM blacklist_entries WHERE id=?", (local,)).fetchone() is None
        assert conn.execute("SELECT COUNT(*) FROM firewall_list_entries").fetchone()[0] == 1
    assert add_black("192.0.2.10") != local


def test_web_white_list_delete_preserves_device_mirror_and_allows_readding(tmp_path):
    db = Database(tmp_path / "allowlist.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    payload = {"network": "192.0.2.15", "reason": "fixture"}
    result = client.post("/api/v1/whitelist", headers=headers, json=payload)
    assert result.status_code == 201
    entry = result.json["data"]["id"]
    with db.transaction() as conn:
        conn.execute("""INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at)
            VALUES('device-allow','whitelist','src','192.0.2.15',?)""", (utc_now().isoformat(),))
    result = client.delete(f"/api/v1/whitelist/{entry}/local", headers=headers, json={"reason": "test"})
    assert result.json["data"]["status"] == "deleted"
    rows = client.get("/api/v1/whitelist", headers=headers).json["data"]
    assert [(row["id"], row["origin"]) for row in rows] == [("device-allow", "firewall")]
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='delete_local' AND target_type='whitelist'").fetchone()[0] == 1
    assert client.post("/api/v1/whitelist", headers=headers, json=payload).status_code == 201


def test_async_discovery_is_scoped_and_saves_results(tmp_path,monkeypatch):
    import time
    monkeypatch.setattr('monitor.api.soc_features.ping',lambda *a,**kw:(True,0.0,1.0,'ttl=254'))
    monkeypatch.setattr('monitor.api.soc_features.tcp_connect',lambda *a,**kw:(False,'simulated'))
    db=Database(tmp_path/'async.db');db.initialize()
    app=create_app(FakeSettings(),db);client=app.test_client()
    headers={'Authorization':'Bearer test-secret'}
    response=client.post('/api/v1/assets/discover',headers=headers,json={'async':True,'network':'10.40.20.0/30'})
    assert response.status_code==202
    job_id=response.json['data']['id']
    for i in range(200):
        state=client.get('/api/v1/assets/discovery-jobs/'+job_id,headers=headers).json['data']
        if state['status'] not in ('queued','running'):break
        time.sleep(.01)
    assert state['status']=='completed',state
    assert state['result']['created']==2
    assert all(a['asset_type']=='network' and a['ttl']==254 for a in state['result']['assets'])
    assert client.get('/api/v1/assets/discovery-jobs/'+job_id,headers={**headers,'X-Workspace-ID':'other'}).status_code==404
    app.extensions['discovery_jobs'].executor.shutdown(wait=True)


class FakeAiSettings(FakeSettings):
    def section(self, name):
        if name == "ai":
            return {"enabled": True, "provider": "openai", "base_url": "https://api.openai.com/v1",
                    "api_mode": "responses", "model": "gpt-5.6-terra", "reasoning_effort": "medium"}
        return super().section(name)


def test_windows_server_uses_waitress(monkeypatch):
    import sys
    from types import SimpleNamespace
    calls = []
    monkeypatch.setattr("monitor.api.app.platform.system", lambda: "Windows")
    monkeypatch.setitem(sys.modules,"waitress",SimpleNamespace(
        serve=lambda app, **options: calls.append((app, options))))
    monkeypatch.setenv("MONITOR_API_THREADS", "12")
    application = object()

    run_server(application, "127.0.0.1", 5001)

    assert calls == [(application, {"host": "127.0.0.1", "port": 5001, "threads": 12})]


def test_health_overview_and_auth(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 200
    assert client.get("/api/v1/overview").status_code == 401
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert b"monitor3_events_total" in metrics.data
    assert b"monitor3_actions_oldest_age_seconds" in metrics.data
    assert b"monitor3_service_heartbeat_age_seconds" in metrics.data
    assert client.delete("/api/v1/blacklist/missing").status_code == 401
    response = client.get("/api/v1/overview", headers={"Authorization": "Bearer test-secret"})
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    brain = client.get("/api/v1/soc/brain", headers={"Authorization": "Bearer test-secret"})
    assert brain.status_code == 200
    payload = brain.get_json()["data"]
    assert set(payload) == {
        "totals", "sources", "categories", "risks", "services", "hourly",
        "geography", "hosts", "vpn_sessions", "vpn_status", "vpn_traffic", "generated_at",
    }
    assert payload["totals"]["events_24h"] == 0


def test_soc_workspace_assets_reports_and_ai_safety(tmp_path):
    db = Database(tmp_path / "soc.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}

    summary = client.get("/api/v1/workspaces/default/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.get_json()["data"]["enabled_models"] == 4

    asset = client.post("/api/v1/assets", headers=headers, json={
        "name": "核心业务主机", "asset_type": "physical", "ip": "192.0.2.10",
        "criticality": "critical", "reason": "测试资产纳管",
    })
    assert asset.status_code == 200
    assert len(client.get("/api/v1/assets", headers=headers).get_json()["data"]) == 1

    report = client.post("/api/v1/reports/generate", headers=headers,
                         json={"report_type": "daily", "reason": "测试日报"})
    assert report.status_code == 200
    assert "期间汇聚" in report.get_json()["data"]["summary"]

    ai_status = client.get("/api/v1/ai/status", headers=headers).get_json()["data"]
    assert ai_status["enabled"] is False
    assert client.post("/api/v1/ai/analyze", headers=headers, json={"hours": 24}).status_code == 200

    exported = client.get("/api/v1/data/export/events.csv", headers=headers)
    assert exported.status_code == 200
    assert exported.mimetype == "text/csv"


def test_private_subnet_discovery_adds_online_assets_and_guesses_os(tmp_path, monkeypatch):
    db = Database(tmp_path / "discovery.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    monkeypatch.setattr("monitor.api.soc_features.ping",
                        lambda ip, **kwargs: (ip.endswith(".1"), 0.0, 1.2, "ok"))
    monkeypatch.setattr("monitor.api.soc_features.tcp_connect",
                        lambda ip, port, timeout: (ip.endswith(".2") and port == 22, f"TCP/{port}"))
    response = client.post("/api/v1/assets/discover", headers=headers, json={
        "network": "192.168.50.0/30", "ping": True, "ssh": True, "rdp": True,
        "site": "测试机房", "reason": "测试网段探测",
    })
    assert response.status_code == 200
    payload = response.get_json()["data"]
    assert payload["scanned"] == 2 and payload["online"] == 2 and payload["created"] == 2
    assert {item["os_guess"] for item in payload["assets"]} == {"Linux", "未知"}
    rows = client.get("/api/v1/assets?page_size=10", headers=headers).get_json()["data"]
    assert {row["ip"] for row in rows} == {"192.168.50.1", "192.168.50.2"}


def test_network_inventory_updates_mac_and_physical_host_mapping(tmp_path):
    import json

    db = Database(tmp_path / "network-inventory.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    created = client.post("/api/v1/assets", headers=headers, json={
        "name": "示例虚拟机", "asset_type": "virtual", "ip": "10.40.21.134",
        "criticality": "medium", "reason": "测试资产",
    })
    assert created.status_code == 200
    response = client.post("/api/v1/assets/network-inventory", headers=headers, json={
        "source": "核心交换机 ARP + 示例机房资产表", "rows": [{
            "ip": "10.40.21.134", "mac_address": "0200-0000-0001",
            "physical_host_ip": "10.40.21.19", "vlan": "21", "interface": "Eth-Trunk2",
        }],
    })
    assert response.status_code == 200
    assert response.get_json()["data"]["matched_assets"] == 1
    with db.connect() as conn:
        row = conn.execute("SELECT attributes_json FROM soc_assets WHERE ip='10.40.21.134'").fetchone()
        inventory = conn.execute("SELECT * FROM asset_network_inventory WHERE ip='10.40.21.134'").fetchone()
    attrs = json.loads(row["attributes_json"])
    assert attrs["mac_address"] == "02:00:00:00:00:01"
    assert attrs["physical_host_ip"] == "10.40.21.19"
    assert inventory["vlan"] == "21" and inventory["interface"] == "Eth-Trunk2"


def test_notification_channel_secrets_are_encrypted_and_masked(tmp_path):
    db = Database(tmp_path / "notifications.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    response = client.put("/api/v1/notification-channels/wechat", headers=headers, json={
        "name": "SOC 企业微信", "enabled": True,
        "webhook": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-secret",
        "config": {"timeout_seconds": 5}, "reason": "测试配置",
    })
    assert response.status_code == 200
    rows = client.get("/api/v1/notification-channels", headers=headers).get_json()["data"]
    assert rows[0]["has_secret"] == 1 and "webhook" not in rows[0]["config"]
    with db.connect() as conn:
        stored = conn.execute("SELECT secret_encrypted FROM notification_channels").fetchone()[0]
    assert "qyapi.weixin.qq.com" not in stored


def test_notification_channel_reports_save_and_provider_acceptance(tmp_path, monkeypatch):
    from monitor.infrastructure.notifier import WeChatNotifier

    db = Database(tmp_path / "notification-test.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    path = "/api/v1/notification-channels/wechat"
    sent = []
    monkeypatch.setattr(WeChatNotifier, "send", lambda self, content: sent.append(content))
    assert client.post(path + "/test").status_code == 401
    assert client.post(path + "/test", headers=headers).status_code == 409
    saved = client.put(path, headers=headers, json={
        "enabled": True, "webhook": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=mock",
    })
    assert saved.get_json()["data"]["updated_at"]
    assert not sent
    assert client.post(path + "/test", headers=headers).get_json()["data"]["status"] == "accepted"
    assert len(sent) == 1
    assert client.post(path + "/test", headers=headers).status_code == 429
    assert len(sent) == 1
    with db.transaction() as conn:
        conn.execute("UPDATE audit_logs SET created_at='2000-01-01' WHERE action='test_send'")

    def provider_failed(self, content):
        raise RuntimeError(self.webhook)

    monkeypatch.setattr(WeChatNotifier, "send", provider_failed)
    failed = client.post(path + "/test", headers=headers)
    assert failed.status_code == 502
    assert "key=mock" not in failed.get_data(as_text=True)


def test_ai_analysis_uses_aggregate_responses_payload(tmp_path, monkeypatch):
    db = Database(tmp_path / "ai.db"); db.initialize()
    client = create_app(FakeAiSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    monkeypatch.setenv("MONITOR_AI_API_KEY", "test-key")
    captured = {}

    class StubResponse:
        def raise_for_status(self):
            return None
        def json(self):
            return {"output": [{"content": [{"type": "output_text", "text": "总体风险平稳。"}]}]}

    def fake_post(url, **kwargs):
        captured.update(url=url, **kwargs)
        return StubResponse()

    monkeypatch.setattr("monitor.api.soc_features.requests.post", fake_post)
    response = client.post("/api/v1/ai/analyze", headers=headers,
                           json={"hours": 24, "analysis_type": "trend", "reason": "测试聚合研判"})
    assert response.status_code == 200
    assert captured["url"].endswith("/responses")
    assert captured["json"]["model"] == "gpt-5.6-terra"
    assert "raw_line" not in captured["json"]["input"]
    assert response.get_json()["data"]["analysis"] == "总体风险平稳。"


def test_dashboard_assets_are_packaged_and_csp_compatible(tmp_path):
    db = Database(tmp_path / "dashboard.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    page = client.get("/")
    css = client.get("/dashboard.css")
    script = client.get("/dashboard.js")
    batch_css = client.get("/dashboard-batch.css")
    batch_script = client.get("/dashboard-batch.js")
    automation_css = client.get("/automation.css")
    automation_script = client.get("/automation.js")
    soc_css = client.get("/soc-features.css")
    soc_script = client.get("/soc-features.js")
    assert page.status_code == css.status_code == script.status_code == 200
    assert batch_css.status_code == batch_script.status_code == 200
    assert automation_css.status_code == automation_script.status_code == 200
    assert soc_css.status_code == soc_script.status_code == 200
    assert "云枢安全运营平台" in page.get_data(as_text=True)
    assert '<script src="/dashboard.js?v=direction1228" defer></script>' in page.get_data(as_text=True)
    assert '<script src="/firewall-lists.js?v=direction1228" defer></script>' in page.get_data(as_text=True)
    assert '<link rel="stylesheet" href="/dashboard.css?v=lists1227">' in page.get_data(as_text=True)
    assert client.get('/dashboard.js?v=direction1228').status_code == 200
    assert '<script src="/dashboard-batch.js?v=review1228" defer></script>' in page.get_data(as_text=True)
    assert '<script src="/automation.js?v=yunshu71" defer></script>' in page.get_data(as_text=True)
    assert '<script src="/soc-features.js?v=alert-status1229" defer></script>' in page.get_data(as_text=True)
    assert 'vmwareFallbackToggle' in soc_script.get_data(as_text=True)
    assert '<link rel="stylesheet" href="/soc-features.css?v=lists1228b">' in page.get_data(as_text=True)
    assert "reviewSelectAll" in page.get_data(as_text=True)
    assert "data-batch-review" in page.get_data(as_text=True)
    assert "<script>" not in page.get_data(as_text=True)
    assert css.mimetype == "text/css"
    assert script.mimetype == "application/javascript"
    assert "public" in css.headers["Cache-Control"]
    assert "max-age=3600" in script.headers["Cache-Control"]
    assert page.headers["Cache-Control"] == "no-cache"
    assert batch_script.mimetype == "application/javascript"
    assert "batchReview" in batch_script.get_data(as_text=True)
    assert "设备接入" in automation_script.get_data(as_text=True)
    assert "自动化剧本" in automation_script.get_data(as_text=True)
    assert "sessionStorage" in script.get_data(as_text=True)
    display = client.get("/display")
    screen = client.get("/screen")
    display_css = client.get("/display.css")
    display_js = client.get("/display.js")
    display_ui_fix = client.get("/display-ui-fix.js")
    assert display.status_code == screen.status_code == display_css.status_code == display_js.status_code == 200
    assert display_ui_fix.status_code == 200
    assert '<script src="/display.js?v=69" defer></script>' in display.get_data(as_text=True)
    assert '<script src="/display-ui-fix.js" defer></script>' not in display.get_data(as_text=True)
    assert 'class="trend-line"' in display_js.get_data(as_text=True)
    assert 'style=' not in display_js.get_data(as_text=True)
    assert "trend-height-" in display_ui_fix.get_data(as_text=True)
    assert "实时安全态势感知" in display.get_data(as_text=True)
    assert "client_ip" not in display_js.get_data(as_text=True)


def test_attack_statistics_exclude_ignored_whitelist_events(tmp_path):
    db = Database(tmp_path / "attack-stats.db"); db.initialize()
    now = utc_now().isoformat()
    with db.transaction() as conn:
        for event_id, raw_hash, ip in (("external", "hash-external", "203.0.113.8"),
                                       ("internal", "hash-internal", "10.40.90.8")):
            conn.execute(
                """INSERT INTO security_events(
                    id,raw_hash,source,device_id,occurred_at,received_at,event_type,src_ip,
                    dst_ip,category,vendor_category,severity,attributes_json)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event_id, raw_hash, "DPTECH_IPS", "device", now, now, "attack", ip,
                 None, "URL_SCAN", "URL_SCAN", "high", "{}"),
            )
        conn.execute(
            """INSERT INTO policy_decisions(
                id,event_id,decision,rule_id,rule_version,reason,window_count,location,created_at)
                VALUES('decision-external','external','OBSERVE','rule',1,'external',1,'北京',?)""", (now,)
        )
        conn.execute(
            """INSERT INTO policy_decisions(
                id,event_id,decision,rule_id,rule_version,reason,window_count,location,created_at)
                VALUES('decision-internal','internal','IGNORE','whitelist:1',1,'internal whitelist',1,'INTERNAL',?)""", (now,)
        )
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    brain = client.get("/api/v1/soc/brain", headers=headers).get_json()["data"]
    wall = client.get("/api/v1/display/overview", headers=headers).get_json()["data"]
    trend = client.get("/api/v1/stats/trend", headers=headers).get_json()["data"]
    assert brain["totals"]["events_24h"] == 1
    assert brain["totals"]["unique_sources_24h"] == 1
    assert wall["totals"]["events"] == 1
    assert wall["totals"]["sources"] == 1
    assert sum(row["events"] for row in trend) == 1
    assert all(row["location"] != "INTERNAL" for row in brain["geography"])


def test_pagination_metadata_validation_and_request_id(tmp_path):
    db = Database(tmp_path / "pagination.db"); db.initialize()
    with db.transaction() as conn:
        for index in range(3):
            conn.execute("INSERT INTO whitelist_entries(network,reason,created_at) VALUES(?,?,?)",
                         (f"192.0.2.{index}/32", "test", utc_now().isoformat()))
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Request-ID": "soc-console-123"}
    first = client.get("/api/v1/whitelist?page=1&page_size=2", headers=headers)
    assert first.status_code == 200
    assert len(first.get_json()["data"]) == 2
    assert first.get_json()["meta"] == {
        "request_id": "soc-console-123", "page": 1, "page_size": 2, "has_more": True, "total": 3,
    }
    assert first.headers["X-Request-ID"] == "soc-console-123"
    second = client.get("/api/v1/whitelist?page=2&page_size=2", headers=headers)
    assert len(second.get_json()["data"]) == 1
    assert second.get_json()["meta"]["has_more"] is False
    invalid = client.get("/api/v1/whitelist?page=nope", headers=headers)
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["code"] == "VALIDATION_ERROR"
    missing = client.get("/api/v1/does-not-exist", headers=headers)
    assert missing.status_code == 404
    assert missing.get_json()["error"]["code"] == "NOT_FOUND"


def test_unhandled_errors_are_json_and_do_not_leak_details(tmp_path):
    db = Database(tmp_path / "errors.db"); db.initialize()
    app = create_app(FakeSettings(), db)

    @app.get("/test-only-boom")
    def boom():
        raise RuntimeError("secret database path and credentials")

    client = app.test_client()
    response = client.get("/test-only-boom", headers={"X-Request-ID": "failure-123"})
    assert response.status_code == 500
    assert response.mimetype == "application/json"
    assert response.get_json() == {
        "error": {"code": "INTERNAL_ERROR", "message": "internal server error"},
        "meta": {"request_id": "failure-123"},
    }
    assert "secret" not in response.get_data(as_text=True)
    assert response.headers["X-Request-ID"] == "failure-123"


def test_readiness_requires_fresh_worker_heartbeats(tmp_path):
    class ProductionSettings(FakeSettings):
        def section(self, name):
            if name == "health":
                return {"required_services": ["action-worker"], "heartbeat_max_age_seconds": 60}
            return super().section(name)

    db = Database(tmp_path / "ready.db"); db.initialize()
    client = create_app(ProductionSettings(), db).test_client()
    assert client.get("/health/ready").status_code == 503
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO service_heartbeats(service,instance_id,status,updated_at) VALUES(?,?,?,?)",
            ("action-worker", "test", "ok", (utc_now() - timedelta(seconds=120)).isoformat()),
        )
    assert client.get("/health/ready").status_code == 503
    with db.transaction() as conn:
        conn.execute("UPDATE service_heartbeats SET updated_at=? WHERE service='action-worker'", (utc_now().isoformat(),))
    assert client.get("/health/ready").status_code == 200


def test_readiness_uses_service_specific_heartbeat_cadence(tmp_path):
    class CadenceSettings(FakeSettings):
        def section(self, name):
            if name == "health":
                return {
                    "required_services": ["host-worker"],
                    "heartbeat_max_age_seconds": 60,
                    "service_max_age_seconds": {"host-worker": 900},
                }
            return super().section(name)

    db = Database(tmp_path / "cadence.db"); db.initialize()
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO service_heartbeats(service,instance_id,status,updated_at) VALUES(?,?,?,?)",
            ("host-worker", "test", "ok", (utc_now() - timedelta(seconds=300)).isoformat()),
        )
    client = create_app(CadenceSettings(), db).test_client()

    assert client.get("/health/ready").status_code == 200


def test_whitelist_management_uses_authenticated_actor(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    created = client.post("/api/v1/whitelist", headers=headers,
                          json={"network": "10.20.30.40", "reason": "approved scanner"})
    assert created.status_code == 201
    entry_id = created.get_json()["data"]["id"]
    assert client.get("/api/v1/whitelist", headers=headers).status_code == 200
    disabled = client.delete(f"/api/v1/whitelist/{entry_id}", headers=headers,
                             json={"reason": "retired"})
    assert disabled.status_code == 200
    with db.connect() as conn:
        actors = {row[0] for row in conn.execute("SELECT actor FROM audit_logs")}
    assert actors == {"bootstrap-admin"}


def test_discovered_device_confirmation_and_quality_gate(tmp_path):
    db = Database(tmp_path / "devices.db"); db.initialize()
    now = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO discovered_devices
            (id,source_ip,status,log_glob,first_seen_at,last_seen_at,config_json,
             parsed_count,parse_success_rate,field_completeness)
            VALUES('d1','203.0.113.8','pending','/logs/*.log',?,?, '{}',20,.95,.9)""", (now, now))
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    assert client.get("/api/v1/discovered-devices", headers=headers).json["data"] == []
    candidates = "/api/v1/discovered-devices/candidates"
    assert client.get(candidates).status_code == 401
    assert client.get(candidates, headers=headers).json["data"][0]["id"] == "d1"
    confirmed = client.post("/api/v1/discovered-devices/d1/confirm", headers=headers,
                            json={"parser": "huawei_ips", "device_name": "40.1 华为 WAF",
                                  "reason": "confirmed from sample"})
    assert confirmed.status_code == 200
    assert client.get(candidates, headers=headers).json["data"] == []
    assert client.get("/api/v1/discovered-devices", headers=headers).json["data"][0]["status"] == "observing"
    promoted = client.post("/api/v1/discovered-devices/d1/promote", headers=headers,
                           json={"reason": "observation quality accepted"})
    assert promoted.status_code == 200
    with db.connect() as conn:
        row = conn.execute("SELECT status,parser,source,name FROM discovered_devices WHERE id='d1'").fetchone()
    assert tuple(row) == ("active", "huawei_ips", "HUAWEI_IPS", "40.1 华为 WAF")


def test_device_confirmation_ui_uses_select_with_manual_fallback():
    source = (Path(__file__).parents[1] / "src" / "monitor" / "resources" / "automation.js").read_text("utf-8")
    assert 'id="deviceParserSelect"' in source
    assert 'value="__other__"' in source
    assert "deviceCustomTypeField" in source
    assert "请选择解析器" not in source


def test_asset_can_enable_tcp_monitor_after_connectivity_validation(tmp_path, monkeypatch):
    monkeypatch.setattr("monitor.api.soc_features.tcp_connect",
                        lambda ip, port, timeout: (True, f"TCP/{port} connected"))
    db = Database(tmp_path / "assets.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    response = client.post("/api/v1/assets", headers=headers, json={
        "name": "示例A VPN 出口", "ip": "192.0.2.42", "asset_type": "site", "site": "示例A机房",
        "tags": ["公网出口", "VPN"], "monitor_enabled": True,
        "probe": {"methods": ["tcp"], "ports": [443], "success_policy": "any"},
    })
    assert response.status_code == 200
    with db.connect() as conn:
        asset = conn.execute("SELECT source,attributes_json FROM soc_assets WHERE ip=?",
                             ("192.0.2.42",)).fetchone()
        host = conn.execute("SELECT kind,site FROM hosts WHERE ip=?", ("192.0.2.42",)).fetchone()
    assert asset["source"] == "host-monitor"
    assert "公网出口" in asset["attributes_json"]
    assert tuple(host) == ("site", "示例A机房")


def test_existing_asset_persists_tcp_probe_and_updates_online_status(tmp_path, monkeypatch):
    monkeypatch.setattr("monitor.api.soc_features.tcp_connect",
                        lambda ip, port, timeout: (port == 64443, f"TCP/{port} connected"))
    db = Database(tmp_path / "asset-update.db"); db.initialize()
    timestamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,site,criticality,status,source,
               attributes_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("example-site-b", "default", "示例B机房公网", "site", "198.51.100.254", "示例B机房",
             "critical", "offline", "host-monitor", "{}", timestamp, timestamp),
        )
        conn.execute(
            """INSERT INTO hosts(ip,name,kind,site,status,consecutive_failures,last_checked_at,last_changed_at)
               VALUES(?,?,?,?, 'offline',4,?,?)""",
            ("198.51.100.254", "示例B机房公网", "site", "示例B机房", timestamp, timestamp),
        )
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    response = client.put("/api/v1/assets/example-site-b", headers=headers, json={
        "name": "示例B机房公网", "asset_type": "site", "site": "示例B机房",
        "criticality": "critical", "monitor_enabled": True,
        "probe": {"methods": ["tcp"], "ports": [64443], "success_policy": "any"},
        "reason": "切换为 TCP 探测",
    })
    assert response.status_code == 200
    assert response.get_json()["data"]["probe"]["online"] is True
    with db.connect() as conn:
        asset = conn.execute("SELECT status,source,attributes_json FROM soc_assets WHERE id='example-site-b'").fetchone()
        host = conn.execute("SELECT status,consecutive_failures FROM hosts WHERE ip='198.51.100.254'").fetchone()
    attributes = __import__("json").loads(asset["attributes_json"])
    assert tuple(asset[:2]) == ("online", "host-monitor")
    assert attributes["monitor_enabled"] is True
    assert attributes["probe"]["methods"] == ["tcp"]
    assert attributes["probe"]["ports"] == [64443]
    assert tuple(host) == ("online", 0)


def test_alert_status_filter_includes_nonclosed_before_pagination(tmp_path):
    db = Database(tmp_path / "alert-status.db")
    db.initialize()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    client = create_app(FakeSettings(), db).test_client()
    with db.transaction() as conn:
        for i, status in enumerate(("open", "investigating", "suppressed", "closed")):
            stamp = f"2026-12-29T03:47:0{i}+00:00"
            conn.execute("""INSERT INTO soc_alerts(id,workspace_id,title,source,src_ip,severity,status,
                occurred_at,updated_at) VALUES(?, 'default', 'webattack', 'WAF', ?, 'high', ?, ?, ?)""",
                (status, f"192.0.2.{i}", status, stamp, stamp))

    def alerts(query):
        result = client.get("/api/v1/alerts?" + query, headers=headers)
        assert result.status_code == 200
        return result.json

    page = alerts("status=not_closed&q=192.0.2.&page_size=2")
    assert page["meta"]["total"] == 3 and page["meta"]["has_more"]
    assert [r["status"] for r in page["data"]] == ["suppressed", "investigating"]
    assert [r["status"] for r in alerts("status=not_closed&page_size=2&page=2")["data"]] == ["open"]
    assert alerts("status=not_closed&src_ip=192.0.2.3")["meta"]["total"] == 0
    assert alerts("status=all")["meta"]["total"] == alerts("")["meta"]["total"] == 4
    with db.transaction() as conn:
        for status, stamp in (("open", "2026-12-28T16:00:00+00:00"),
                              ("closed", "2026-12-28T15:59:59+00:00"),
                              ("suppressed", "2026-12-29T16:00:00+00:00"),
                              ("investigating", "2026-12-29T15:59:59.999999+00:00")):
            conn.execute("UPDATE soc_alerts SET occurred_at=? WHERE status=?", (stamp, status))
    day = "date_from=2026-12-29&date_to=2026-12-29"
    assert [r["status"] for r in alerts(day + "&status=not_closed")["data"]] == ["investigating", "open"]
    assert alerts(day + "&status=all")["meta"]["total"] == 2
    assert client.get("/api/v1/alerts?date_from=2026-02-30", headers=headers).status_code == 400
    for status in ("open", "investigating", "suppressed", "closed"):
        assert [r["status"] for r in alerts("status=" + status)["data"]] == [status]


def test_alerts_include_location_destination_and_support_batch_status(tmp_path):
    db = Database(tmp_path / "alert-fields.db"); db.initialize()
    timestamp = utc_now().isoformat()
    with db.transaction() as conn:
        for index in range(2):
            event_id = f"event-{index}"
            conn.execute(
                """INSERT INTO security_events(id,raw_hash,source,device_id,occurred_at,received_at,event_type,
                   src_ip,dst_ip,category,vendor_category,severity,attributes_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event_id, f"hash-{index}", "TOPSEC_WAF", "waf-1", timestamp, timestamp, "attack",
                 "8.8.8.8", "192.0.2.20", "WEB_ATTACK", "SQL", "high", '{"source_location":"UNKNOWN"}'),
            )
            conn.execute(
                """INSERT INTO policy_decisions(id,event_id,decision,rule_id,reason,window_count,location,created_at)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (f"decision-{index}", event_id, "OBSERVE", "rule", "detected", 1, "中国/四川/成都", timestamp),
            )
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret", "X-Workspace-ID": "default"}
    alerts = client.get("/api/v1/alerts?page_size=10", headers=headers).get_json()["data"]
    assert len(alerts) == 2
    assert alerts[0]["source_location"] == "中国/四川/成都"
    events = client.get("/api/v1/events?page_size=10", headers=headers).get_json()["data"]
    assert all(event["source_location"] == "中国/四川/成都" for event in events)
    assert alerts[0]["dst_ip"] == "192.0.2.20"
    updated = client.post("/api/v1/alerts/batch-status", headers=headers, json={
        "ids": [row["id"] for row in alerts], "status": "closed", "reason": "批量确认为已处置",
    })
    assert updated.status_code == 200
    assert updated.get_json()["data"]["updated"] == 2
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM soc_alerts WHERE status='closed'").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE target_type='alert'").fetchone()[0] == 2

    alert_id = alerts[0]["id"]
    investigation = f"/api/v1/alerts/{alert_id}/investigation"
    assert client.get(investigation).status_code == 401
    other = {**headers, "X-Workspace-ID": "another-workspace"}
    assert client.get(investigation, headers=other).status_code == 404
    assert client.post(investigation + "/notes", headers=other, json={"note": "blocked"}).status_code == 404
    assert client.post(investigation + "/notes", headers=headers, json={"note": " "}).status_code == 400
    assert client.post(investigation + "/notes", headers=headers, json={"note": "x" * 1001}).status_code == 400
    response = client.post(investigation + "/notes", headers=headers, json={"note": "  已核对业务记录  "})
    assert response.status_code == 200
    result = client.get(investigation, headers=headers).get_json()["data"]
    assert result["alert"]["status"] == "closed"
    assert result["event"]["device_id"] == "waf-1"
    assert result["decisions"][0]["reason"] == "detected"
    assert [row["id"] for row in result["related_alerts"]] == [alerts[1]["id"]]
    assert [row["action"] for row in result["history"]] == ["investigation_note", "status"]
    assert result["history"][0]["reason"] == "已核对业务记录"
    assert result["history"][1]["status"] == "closed"


def test_brain_includes_observing_discovered_device_without_events(tmp_path):
    db = Database(tmp_path / "brain-discovery.db"); db.initialize()
    timestamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO discovered_devices(id,source_ip,name,status,parser,source,parsed_count,
               parse_success_rate,field_completeness,log_glob,first_seen_at,last_seen_at,confirmed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("device-h3c", "192.0.2.21", "华三安全设备", "observing", "h3c_security",
             "H3C_SECURITY", 300, 1.0, .75, "/home/syslog/192.0.2.21/*.log", timestamp, timestamp, timestamp),
        )
    client = create_app(FakeSettings(), db).test_client()
    data = client.get("/api/v1/soc/brain", headers={"Authorization": "Bearer test-secret"}).get_json()["data"]
    row = next(item for item in data["sources"] if item["device_ip"] == "192.0.2.21")
    assert row["display_name"] == "192.0.2.21 · 华三安全设备"
    assert row["lifecycle"] == "observing"
    assert row["sample_events"] == 300


def test_managed_playbook_can_be_saved_and_replayed_safely(tmp_path):
    db = Database(tmp_path / "playbooks.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    definition = {"id": "close-health", "name": "health", "enabled": False, "priority": 10,
                  "trigger": "review_created",
                  "match": {"decision": "MANUAL_REVIEW", "source": "DPTECH_WAF", "category": "health"},
                  "actions": [{"type": "close_review", "reason": "known health check"}]}
    saved = client.put("/api/v1/playbooks/close-health", headers=headers,
                       json={"definition": definition, "reason": "initial draft"})
    assert saved.status_code == 200
    listed = client.get("/api/v1/playbooks", headers=headers).get_json()["data"]
    assert next(row for row in listed if row["definition"]["id"] == "close-health")
    replayed = client.post("/api/v1/playbooks/replay", headers=headers,
                           json={"id": "close-health", "limit": 100})
    assert replayed.status_code == 200
    assert replayed.get_json()["data"] == {
        "analysis_only": True, "scanned": 0, "matched": 0, "match_rate": 0, "samples": []}


def test_manual_blacklist_is_audited_and_rejects_whitelist_conflict(tmp_path, monkeypatch):
    db = Database(tmp_path / "blacklist.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    created = client.post("/api/v1/blacklist", headers=headers,
                          json={"ip": "203.0.113.8", "minutes": 60, "reason": "confirmed scanner"})
    assert created.status_code == 201
    with db.connect() as conn:
        row = conn.execute("SELECT desired_state,source,category FROM blacklist_entries WHERE ip=?",
                           ("203.0.113.8",)).fetchone()
        action = conn.execute("SELECT action_type FROM action_outbox WHERE aggregate_type='blacklist'").fetchone()
        audit_row = conn.execute("SELECT actor,action,reason FROM audit_logs WHERE target_type='blacklist'").fetchone()
    assert tuple(row) == ("pending_block", "MANUAL", "MANUAL")
    assert action[0] == "BLOCK"
    assert tuple(audit_row) == ("bootstrap-admin", "create", "confirmed scanner")

    client.post("/api/v1/whitelist", headers=headers,
                json={"network": "198.51.100.0/24", "reason": "trusted partner"})
    conflict = client.post("/api/v1/blacklist", headers=headers,
                           json={"ip": "198.51.100.9", "minutes": 60, "reason": "test"})
    assert conflict.status_code == 409
    assert conflict.get_json()["error"]["code"] == "WHITELIST_CONFLICT"
    result = client.get("/api/v1/blacklist", headers=headers).json["data"]
    assert result[0]["location"] == "INTERNAL"

    from monitor.infrastructure.geolocation import GeoLocationService
    monkeypatch.setattr(GeoLocationService, "lookup", lambda self, ip: "示例国家/示例城市")
    assert client.post("/api/v1/blacklist", headers=headers,
                       json={"ip": "8.8.4.4", "minutes": 60, "reason": "test location"}).status_code == 201
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at) VALUES(?,?,?,?,?)",
                     ("mirror", "blacklist", "src", "8.8.4.4", stamp))
    result = client.get("/api/v1/blacklist?q=示例城市", headers=headers).json["data"]
    assert len(result) == 1 and result[0]["origin"] == "firewall"
    assert result[0]["location"] == "示例国家/示例城市"


def test_blacklist_sync_config_can_be_moved_without_secrets(tmp_path):
    import yaml
    from monitor.common.config import Settings

    db = Database(tmp_path / "firewall-config.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}, "firewall": {
        "host": "192.0.2.14", "port": 2200, "username": "reader", "password": "secret-placeholder",
        "known_hosts": "/srv/private/known_hosts", "mode": "live",
    }}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    endpoint = "/api/v1/blacklist/sync-config"
    assert client.get(endpoint).status_code == 401
    document = client.get(endpoint, headers={"Authorization": "Bearer test-secret"}).json["data"]["configuration"]
    result = yaml.safe_load(document)["firewall"]
    assert result["host"] == "192.0.2.14" and result["port"] == 2200
    assert result["mode"] == "disabled"
    assert result["known_hosts"] == "./config/known_hosts"
    assert "secret-placeholder" not in document


def test_blacklist_sync_target_switch_discards_stale_snapshot_and_keeps_writes_disabled(tmp_path):
    from monitor.common.config import Settings
    from monitor.workers.firewall_sync_worker import sync_once

    db = Database(tmp_path / "firewall-targets.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}, "firewall": {
        "host": "192.0.2.14", "username": "reader", "mode": "disabled",
        "sync_targets": [
            {"id": "branch", "host": "192.0.2.16", "username": "reader", "known_hosts": "/keys/branch",
             "password": "never-export-this", "allow_enforcement": True},
            {"id": "mirror", "host": "192.0.2.17", "username": "reader", "known_hosts": "/keys/mirror"},
        ],
    }}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    endpoint = "/api/v1/blacklist/sync-target"
    headers = {"Authorization": "Bearer test-secret"}
    baseline = client.get(endpoint, headers=headers).json["data"]
    assert baseline["target"]["host"] == "192.0.2.14"
    assert {item["id"] for item in baseline["enforcement_targets"]} == {"default", "branch"}
    assert "never-export-this" not in str(baseline)
    assert client.put(endpoint, json={"target_id": "branch"}).status_code == 401
    assert client.put(endpoint, headers=headers, json={"enforcement_target_id": "mirror"}).status_code == 400
    assert client.put(endpoint, headers=headers, json={"target_id": "unconfigured"}).status_code == 400
    with db.transaction() as conn:
        conn.execute("""INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at)
            VALUES('old-firewall','blacklist','src','192.0.2.3',?)""", (utc_now().isoformat(),))

    class OldFirewall:
        def list_items(self, kind):
            if kind == "blacklist":
                result = client.put(endpoint, headers=headers, json={
                    "target_id": "branch", "enforcement_target_id": "branch"})
                assert result.status_code == 200
            return []

    assert sync_once(db, OldFirewall(), "default") is None
    assert client.get("/api/v1/blacklist", headers=headers).json["data"] == []
    current = client.get(endpoint, headers=headers).json["data"]
    assert current["target"]["host"] == current["enforcement"]["host"] == "192.0.2.16"
    assert current["synchronization"]["status"] == "waiting"
    assert current["enforcement"]["mode"] == "disabled"
    settings.raw["firewall"]["mode"] = "live"
    assert client.put(endpoint, headers=headers, json={"enforcement_target_id": "default"}).status_code == 409


def test_web_firewall_devices_are_selectable_and_keep_credentials_private(tmp_path):
    from paramiko import RSAKey
    from monitor.common.config import Settings
    from monitor.common.firewall_sync import enforcement_config, sync_password

    db = Database(tmp_path / "web-device.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}, "firewall": {"mode": "disabled"}},
                       tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    endpoint = "/api/v1/blacklist/firewall-devices"
    headers = {"Authorization": "Bearer test-secret"}
    key = RSAKey.generate(2048)
    profile = {"name": "Portable Huawei", "host": "192.0.2.51", "port": 2222, "username": "reader",
               "host_key": f"{key.get_name()} {key.get_base64()}", "password": "fixture-secret",
               "allow_enforcement": True}
    assert client.post(endpoint, headers=headers, json=profile, base_url="http://monitor.example",
                       environ_overrides={"REMOTE_ADDR": "192.0.2.9"}).status_code == 403
    assert client.post(endpoint, headers=headers, json={**profile, "host_key": "ssh-unknown AAAA"}).status_code == 400
    created = client.post(endpoint, headers=headers, json=profile)
    assert created.status_code == 200
    device_id = created.json["data"]["id"]
    assert b"fixture-secret" not in client.get(endpoint, headers=headers).data
    assert client.put(endpoint + "/" + device_id, headers=headers, json={**profile, "host": "192.0.2.52"}).status_code == 400
    target = "/api/v1/blacklist/sync-target"
    assert client.put(target, headers=headers, json={"target_id": device_id, "enforcement_target_id": device_id}).status_code == 200
    assert client.delete(endpoint + "/" + device_id, headers=headers).status_code == 409
    with db.connect() as conn:
        config = enforcement_config(settings, device_id, conn)
        assert config["host"] == "192.0.2.51" and config["host_key"] == profile["host_key"]
        assert sync_password(settings, config) == "fixture-secret"
        assert "fixture-secret" not in conn.execute(
            "SELECT value_json FROM runtime_settings WHERE name='firewall_web_profiles'").fetchone()[0]
    assert client.get(target, headers=headers).json["data"]["enforcement"]["mode"] == "disabled"


def test_display_overview_is_authenticated_and_sanitized(tmp_path):
    db = Database(tmp_path / "display.db"); db.initialize()
    timestamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO discovered_devices(id,source_ip,name,status,parser,source,parsed_count,
               parse_success_rate,field_completeness,log_glob,first_seen_at,last_seen_at,confirmed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("display-h3c", "192.0.2.21", "华三安全设备", "observing", "h3c_security",
             "H3C_SECURITY", 300, 1.0, .75, "/home/syslog/192.0.2.21/*.log", timestamp, timestamp, timestamp),
        )
    client = create_app(FakeSettings(), db).test_client()
    assert client.get("/api/v1/display/overview").status_code == 401
    assert client.get("/api/v1/screen/overview").status_code == 401
    response = client.get("/api/v1/display/overview",
                          headers={"Authorization": "Bearer test-secret"})
    assert response.status_code == 200
    assert client.get("/api/v1/screen/overview",
                      headers={"Authorization": "Bearer test-secret"}).status_code == 200
    data = response.get_json()["data"]
    assert set(data) == {"totals", "hourly", "sources", "categories", "geography",
                         "risks", "sites", "generated_at", "soc_center", "can_set_center"}
    wall_url = "/api/v1/display/overview?view=wall"
    assert client.get(wall_url).status_code == 401
    wall = client.get(wall_url, headers={"Authorization": "Bearer test-secret"}).get_json()["data"]
    assert set(wall) == {"hourly", "geography", "totals", "soc_center", "can_set_center", "generated_at"}
    for field in ("hourly", "geography", "soc_center", "can_set_center"):
        assert wall[field] == data[field]
    assert wall["totals"] == {k: data["totals"][k] for k in ("asset_groups", "unlocated_events")}
    discovered = next(item for item in data["sources"] if item["device_ip"] == "192.0.2.21")
    assert discovered["display_name"] == "192.0.2.21 · 华三安全设备"
    assert discovered["sample_events"] == 300
    assert "hosts" not in data and "vpn_sessions" not in data


def test_authenticated_policy_status_and_simulation(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    status = client.get("/api/v1/policies/status", headers=headers)
    assert status.status_code == 200
    simulated = client.post("/api/v1/policies/simulate", headers=headers, json={
        "source": "DPTECH_WAF", "category": "SQL", "src_ip": "8.8.8.8", "count": 100,
        "location": "UNKNOWN"
    })
    assert simulated.status_code == 200
    assert simulated.get_json()["data"]["analysis_only"] is True


def test_dead_action_retry_is_authorized_and_audited(tmp_path):
    db = Database(tmp_path / "retry.db"); db.initialize()
    now = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO action_outbox(id,action_type,aggregate_type,aggregate_id,payload_json,
               idempotency_key,status,available_at,created_at,updated_at,last_error,attempts)
               VALUES('a1','NOTIFY','notification','n1','{}','retry-test','dead',?,?,?,'network',8)""",
            (now, now, now),
        )
        conn.execute("""INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,source,created_at,updated_at)
            VALUES('vm','default','VM','virtual','192.0.2.8','host-monitor',?,?)""", (now, now))
        conn.execute("""INSERT INTO hosts(ip,status,last_checked_at,last_changed_at)
            VALUES('192.0.2.8','online',?,?)""", (now, now))
        conn.execute("""INSERT INTO action_outbox(id,action_type,aggregate_type,aggregate_id,payload_json,
            idempotency_key,status,available_at,created_at,updated_at)
            VALUES('v1','VMWARE_RESTART','vmware_recovery','vm','{"ip":"192.0.2.8"}','vm-retry','dead',?,?,?)""",
                     (now, now, now))
    client = create_app(FakeSettings(), db).test_client()
    assert client.get("/api/v1/actions").status_code == 401
    headers = {"Authorization": "Bearer test-secret"}
    dead = client.get("/api/v1/actions?status=dead", headers=headers)
    assert dead.status_code == 200
    assert any(r["task_ip"] == "192.0.2.8" and r["updated_at"] for r in dead.json["data"])
    assert {row["id"]: row["asset_probe_status"] for row in dead.json["data"]} == {"a1": None, "v1": "online"}
    assert client.post("/api/v1/actions/v1/retry", headers=headers, json={"reason": "fixture"}).status_code == 409
    with db.transaction() as conn:
        conn.execute("UPDATE hosts SET last_checked_at=?", ((utc_now() - timedelta(minutes=11)).isoformat(),))
    old = client.get("/api/v1/actions?action_type=VMWARE_RESTART", headers=headers)
    assert old.json["data"][0]["asset_probe_status"] is None
    assert client.post("/api/v1/actions/a1/retry", headers=headers, json={}).status_code == 400
    retried = client.post("/api/v1/actions/a1/retry", headers=headers, json={"reason": "provider recovered"})
    assert retried.status_code == 200
    with db.connect() as conn:
        action = conn.execute("SELECT status,attempts,last_error FROM action_outbox WHERE id='a1'").fetchone()
        audit = conn.execute("SELECT actor,action,reason FROM audit_logs WHERE target_id='a1'").fetchone()
    assert tuple(action) == ("pending", 0, None)
    assert tuple(audit) == ("bootstrap-admin", "retry", "provider recovered")


def test_authenticated_endpoint_rate_limit(tmp_path):
    class LimitedSettings(FakeSettings):
        def section(self, name):
            if name == "api":
                return {"auth_rate_limit_per_minute": 2}
            return super().section(name)

    db = Database(tmp_path / "limited.db"); db.initialize()
    client = create_app(LimitedSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    assert client.get("/api/v1/whitelist", headers=headers).status_code == 200
    assert client.get("/api/v1/whitelist", headers=headers).status_code == 200
    limited = client.get("/api/v1/whitelist", headers=headers)
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "60"

def test_active_syslog_edit(tmp_path):
    db = Database(tmp_path / "active.db")
    db.initialize()
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO discovered_devices(id,source_ip,status,parser,source,log_glob,
                     first_seen_at,last_seen_at,confirmed_at) VALUES('demo','192.0.2.21','active',
                     'h3c_security','H3C_SECURITY','/home/syslog/192.0.2.21/*.log',?,?,?)""", (stamp,stamp,stamp))
    client = create_app(FakeSettings(), db).test_client()
    path = "/api/v1/log-inputs/devices/discovery:demo"
    headers = {"Authorization":"Bearer test-secret"}
    data = {"name":"H3C", "parser":"h3c_waf"}
    assert client.put(path, headers=headers, json=dict(data, log_mask="*")).status_code == 400
    assert client.put(path, headers=headers, json=data).status_code == 200
    with db.connect() as conn:
        assert tuple(conn.execute("SELECT name,parser,status FROM discovered_devices").fetchone()) == ("H3C","h3c_waf","active")

def test_risk_feed_filters_only_visible_rows(tmp_path):
    db = Database(tmp_path / "feed.db")
    db.initialize()
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("INSERT INTO whitelist_entries(network,reason,created_at) VALUES(?,?,?)", ("8.8.8.8/32","trusted",stamp))
        for ip in ("8.8.8.8","1.1.1.1","10.40.90.90"):
            conn.execute("""INSERT INTO security_events(id,raw_hash,source,device_id,occurred_at,received_at,
                event_type,src_ip,category,vendor_category,severity,attributes_json)
                VALUES(?,?,'WAF','demo',?,?,'attack',?,'scan','scan','high','{}')""",(ip,ip,stamp,stamp,ip))
            conn.execute("""INSERT INTO policy_decisions(id,event_id,decision,rule_id,rule_version,reason,
                window_count,location,created_at) VALUES(?,?,'OBSERVE','demo',1,'demo',1,'UNKNOWN',?)""",(ip,ip,stamp))
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization":"Bearer test-secret"}
    rule = {"id":"hide-trusted-risk-sources","name":"实时风险过滤 · 内网、保留地址及有效白名单","enabled":True,"priority":100,"trigger":"risk_feed","match":{"source_scope":["internal","whitelist"]},"actions":[{"type":"hide_risk","reason":"仅在实时风险中隐藏，事件及告警留存"}]}
    assert client.put('/api/v1/playbooks/'+rule['id'],json=rule,headers=headers).status_code == 200
    feed = client.get('/api/v1/soc/brain?part=summary',headers=headers).json['data']['risks']
    assert [x['src_ip'] for x in feed] == ['1.1.1.1']
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM soc_alerts WHERE status='open'").fetchone()[0] == 3

def test_public_wall_geography():
    import sqlite3
    from monitor.services.wall_map import wall_geography
    with sqlite3.connect(":memory:") as conn:
        conn.row_factory = sqlite3.Row
        conn.executescript("""
            CREATE TABLE soc_alerts(src_ip, event_id, occurred_at);
            CREATE TABLE ip_geo_cache(ip,country,region,city);
            CREATE TABLE policy_decisions(event_id,location,decision,created_at);
            INSERT INTO soc_alerts VALUES ('10.40.90.90',1,5),('192.0.2.1',1,5),('100.64.0.1',1,5),
              ('8.8.8.8',2,5),('8.8.8.8',2,6),('1.1.1.1',3,5),('9.9.9.9',4,5);
            INSERT INTO policy_decisions VALUES (1,'中国/四川/成都市','OBSERVE',1),
              (2,'中国/广东/广州市','OBSERVE',1),(3,'China/Guangdong/Guangzhou','OBSERVE',1);
        """)
        points, unknown = wall_geography(conn, 1)
        assert unknown == 1
        assert len(points) == 1 and points[0]["events"] == 3 and points[0]["sources"] == 2
        assert 112 < points[0]["lon"] < 115

def test_history_cleanup_preserves_device_entries_and_tasks_and_rechecks_snapshot(tmp_path):
    db = Database(tmp_path / "history.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    path = "/api/v1/blacklist/history/"
    assert client.get(path + "preview").status_code == 401
    assert client.post(path + "cleanup", json={}).status_code == 401
    ids = [client.post("/api/v1/blacklist", headers=headers,
                       json={"ip": f"192.0.2.{i}", "reason": "test"}).json["data"]["id"] for i in range(1, 34)]
    with db.transaction() as conn:
        conn.execute("UPDATE blacklist_entries SET desired_state='unblocked',actual_state='unblocked'")
        conn.execute("UPDATE action_outbox SET status='succeeded',attempts=1")
        for entry, state in zip(ids[:3], ["pending", "running", "retry"]):
            conn.execute("UPDATE action_outbox SET status=? WHERE aggregate_id=?", (state, entry))
        conn.execute("UPDATE blacklist_entries SET actual_state='error' WHERE id=?", (ids[3],))
        conn.execute("UPDATE blacklist_entries SET desired_state='pending_block' WHERE id=?", (ids[4],))
        conn.execute("UPDATE blacklist_entries SET actual_state='blocked',desired_state='blocked' WHERE id=?", (ids[5],))
        for direction, ip in [("src", "192.0.2.7"), ("dst", "192.0.2.8")]:
            conn.execute("""INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at)
                         VALUES(?,'blacklist',?,?,?)""", (direction, direction, ip, utc_now().isoformat()))

    def preview():
        return client.get(path + "preview", headers=headers).json["data"]

    first = preview()
    assert first["count"] == 26
    assert client.post(path + "cleanup", headers=headers, json={}).status_code == 409
    with db.transaction() as conn:
        conn.execute("UPDATE action_outbox SET status='pending' WHERE aggregate_id=?", (ids[-1],))
        conn.execute("UPDATE action_outbox SET status='succeeded' WHERE aggregate_id=?", (ids[0],))
        jobs = conn.execute("SELECT * FROM action_outbox ORDER BY id").fetchall()
    assert client.post(path + "cleanup", headers=headers, json=first).status_code == 409
    second = preview()
    assert second["count"] == 26 and second["snapshot"] != first["snapshot"]
    result = client.post(path + "cleanup", headers=headers, json=second)
    assert result.json["data"] == {"deleted": 26, "cancelled_actions": 0}
    assert preview()["count"] == 0
    assert client.post(path + "cleanup", headers=headers, json=second).status_code == 409
    with db.connect() as conn:
        assert {row[0] for row in conn.execute("SELECT id FROM blacklist_entries")} == set(ids[1:7] + [ids[-1]])
        assert conn.execute("SELECT * FROM action_outbox ORDER BY id").fetchall() == jobs
        assert conn.execute("SELECT COUNT(*) FROM firewall_list_entries").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='delete_local'").fetchone()[0] == 26


def test_expired_blacklist_cleanup(tmp_path):
    db = Database(tmp_path / "expired.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization":"Bearer test-secret"}
    path = '/api/v1/blacklist/expired/'
    ids = [client.post('/api/v1/blacklist', headers=headers,
                       json={'ip':f'192.0.2.{i}','reason':'fixture'}).json['data']['id'] for i in range(1,7)]
    with db.transaction() as conn:
        conn.execute("UPDATE blacklist_entries SET desired_expires_at='2020-01-01T00:00:00+00:00' WHERE id<>?",(ids[5],))
        conn.execute("UPDATE action_outbox SET attempts=1 WHERE aggregate_id=?",(ids[2],))
        conn.execute("UPDATE action_outbox SET status='running' WHERE aggregate_id=?",(ids[3],))
        conn.execute("""INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at)
                     VALUES('kept','blacklist','src','192.0.2.5',?)""",(utc_now().isoformat(),))
    assert client.post(path+'cleanup',json={}).status_code == 401
    def preview():
        return client.get(path+'preview', headers=headers).json['data']
    before = preview()
    assert before['count']==before['actions']==2
    with db.transaction() as conn:
        conn.execute("UPDATE blacklist_entries SET desired_expires_at='2099-01-01T00:00:00Z' WHERE id=?",(ids[1],))
    assert client.post(path+'cleanup',headers=headers,json=before).status_code==409
    updated=preview()
    assert updated['count']==1
    result=client.post(path+'cleanup',headers=headers,json=updated)
    assert result.json['data']=={'deleted':1,'cancelled_actions':1}
    assert preview()['count']==0
    with db.connect() as conn:
        assert {row[0] for row in conn.execute("SELECT id FROM blacklist_entries")}==set(ids[1:])
        assert conn.execute("SELECT status FROM action_outbox WHERE aggregate_id=?",(ids[0],)).fetchone()[0]=='cancelled'
        assert conn.execute("SELECT COUNT(*) FROM firewall_list_entries").fetchone()[0]==1
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='delete_local'").fetchone()[0]==1


def test_manual_blacklist_duplicate_and_description(tmp_path):
    import json
    db = Database(tmp_path / "duplicate.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    url = "/api/v1/blacklist"
    body = {"ip": "192.0.2.15", "minutes": 1440, "description": "Desk-01", "reason": "审计说明"}
    def post(**values):
        return client.post(url, headers=headers, json={**body, **values})
    assert post(description="invalid ;").status_code == 400
    for i, direction in enumerate(["dst", "src"]):
        ip = f"192.0.2.{i+1}"
        with db.transaction() as conn:
            conn.execute("INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at) VALUES(?,?,?,?,?)",
                         (direction, "blacklist", direction, ip, utc_now().isoformat()))
        assert post(ip=ip).status_code == 409
    assert post().status_code == 201
    assert post().status_code == 409
    with db.connect() as conn:
        tasks = conn.execute("SELECT payload_json FROM action_outbox WHERE action_type='BLOCK'").fetchall()
        assert len(tasks) == 1 and json.loads(tasks[0][0])["description"] == "Desk-01"
    assert client.get(url+"?q=Desk-01", headers=headers).json["data"][0]["description"] == "Desk-01"


def test_manual_huawei_checks_existing_and_verifies_result():
    from unittest.mock import Mock
    import pytest
    from monitor.infrastructure.providers import HuaweiActionProvider
    from monitor.common.errors import ExternalServiceError
    provider = HuaweiActionProvider({}, "fixture")
    provider.client = Mock()
    body = dict(ip="192.0.2.15", category="MANUAL", minutes=1440, description="Desk-01")
    row = dict(ip=body["ip"], direction="dst", reason="Manual", protocol="any", age_time="1440", description="Desk-01")
    provider.client.verified_items.return_value = [row]
    with pytest.raises(ValueError):
        provider.apply(body)
    provider.client.write_list_item.assert_not_called()
    provider.client.verified_items.return_value = []
    row["direction"] = "src"
    provider.client.write_list_item.return_value = [{**row, "description": "wrong"}]
    with pytest.raises(ExternalServiceError):
        provider.apply(body)
    provider.client.write_list_item.return_value = [row]
    provider.apply({**body, "direction": "dst"})
    provider.client.write_list_item.assert_called_with("blacklist", body["ip"], direction="src",
                                                       minutes=1440, description="Desk-01")


def test_block_web_save_replay(tmp_path):
    db = Database(tmp_path / "web-block.db")
    db.initialize()
    client = create_app(FakeSettings(),db).test_client()
    headers = {"Authorization":"Bearer test-secret"}
    rule = {"id":"block-demo","enabled":False,"trigger":"event_received","match":{"count_gte":100},
            "actions":[{"type":"BLOCK","duration_minutes":1440,"reason":"test"}]}
    assert client.put("/api/v1/playbooks/block-demo",headers=headers,json={"definition":rule}).status_code == 200
    result = client.post("/api/v1/playbooks/replay",headers=headers,json={"definition":rule})
    assert result.json["data"]["analysis_only"]
    with db.connect() as conn:
        assert not conn.execute("SELECT 1 FROM action_outbox").fetchone()


def test_review_pending_history(tmp_path):
    db=Database(tmp_path/'history.db')
    db.initialize()
    client=create_app(FakeSettings(),db).test_client()
    headers={'Authorization':'Bearer test-secret'}
    with db.transaction() as c:
        for status in ['open','claimed','rejected','approved','closed']:
            c.execute("insert into security_events(id,raw_hash,source,device_id,occurred_at,received_at,event_type,src_ip,category,severity) values(?,?,'demo','demo','2026-12-15','2026-12-15','alert','192.0.2.1','test','high')",(status,status))
            c.execute("insert into review_cases(id,dedup_key,event_id,ip,category,source,status,count,reason,created_at,updated_at) values(?,?,?,'192.0.2.1','test','demo',?,1,'test','2026-12-15','2026-12-15')",(status,)*4)
    def states(key):
        return {r['status'] for r in client.get('/api/v1/reviews?status='+key,headers=headers).json['data']}
    assert states('pending')=={'open','claimed'}
    assert states('handled')=={'rejected','approved','closed'}
    assert len(states('all'))==5
    assert client.post('/api/v1/reviews/rejected/approve',headers=headers,json={'reason':'test'}).status_code==409
    assert client.post('/api/v1/reviews/open/reject',headers=headers,json={'reason':'test'}).status_code==200
    assert states('pending')=={'claimed'}

def test_soc_center_config(tmp_path, monkeypatch):
    import pytest
    from monitor.services import soc_center

    db = Database(tmp_path / "center.db")
    db.initialize()
    client = create_app(FakeSettings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    url = "/api/v1/display/center"
    def overview():
        return client.get("/api/v1/display/overview", headers=headers).get_json()["data"]["soc_center"]

    assert overview() is None
    assert client.put(url, json={"mode": "auto"}).status_code == 401
    html = '<li class="w-geo"><span>经纬度</span><div class="val">30.658529, 104.075546</div></li>'
    pos = soc_center.parse_ipip(html)
    assert pos == {"lat": 30.658529, "lon": 104.075546}
    for bad in (html.replace("w-geo", "other"), html.replace("30.658529","99"), "no position"):
        with pytest.raises(ValueError):
            soc_center.parse_ipip(bad)
    monkeypatch.setattr(soc_center, "locate", lambda: pos)
    auto = client.put(url, json={"mode":"auto"}, headers=headers).get_json()["data"]
    assert auto["mode"] == "auto" and auto["lat"] == pos["lat"]
    def fail():
        raise ValueError("no result")
    monkeypatch.setattr(soc_center, "locate", fail)
    assert client.put(url, json={"mode":"auto"}, headers=headers).status_code == 502
    assert overview() == auto
    for value in (None, False, "90", -91):
        assert client.put(url, json={"mode":"manual","lat":value,"lon":50}, headers=headers).status_code == 400
    manual = client.put(url, json={"mode":"manual","lat":-15,"lon":-160}, headers=headers).get_json()["data"]
    monkeypatch.setattr(soc_center, "locate", lambda: pos)
    soc_center._refresh(db, auto)
    assert overview() == manual


def test_storage_integrity_error_is_not_an_authentication_error(tmp_path):
    import sqlite3
    db = Database(tmp_path / 'integrity.db')
    db.initialize()
    app = create_app(FakeSettings(), db)

    @app.get('/test-storage-error')
    def broken():
        raise sqlite3.DatabaseError('database disk image is malformed: private-detail')

    response = app.test_client().get('/test-storage-error')
    assert response.status_code == 503
    assert response.json['error']['code'] == 'DATABASE_INTEGRITY'
    assert 'private-detail' not in response.get_data(as_text=True)

def test_refresh_lists_is_read_only_atomic_and_reconciles_only_verified_release(tmp_path, monkeypatch):
    from monitor.infrastructure.firewall import HuaweiFirewallClient

    class Settings(FakeSettings):
        firewall_password = "fixture"

        def section(self, name):
            if name == "firewall":
                return {"host": "192.0.2.1", "mode": "disabled"}
            return super().section(name)

    db = Database(tmp_path / "refresh.db")
    db.initialize()
    client = create_app(Settings(), db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    endpoint = "/api/v1/firewall-lists/refresh"
    calls = []
    row = "192.0.2.14 / any (dst) / any Manual 2026-08-04 22:34:23 Permanent 0"
    outputs = {"blacklist": "Total: 1\n" + row, "whitelist": "Total: 1\n"}

    def read(self, commands):
        assert commands in (["display firewall blacklist item"], ["display firewall whitelist item"])
        calls.extend(commands)
        return [outputs[commands[0].split()[2]]]

    monkeypatch.setattr(HuaweiFirewallClient, "_commands", read)
    assert client.post(endpoint).status_code == 401
    assert client.post(endpoint, headers=headers, base_url="http://monitor.test").status_code == 403
    assert not calls
    resp = client.post("/api/v1/blacklist", json={"ip": "192.0.2.14", "reason": "test"}, headers=headers)
    entry = resp.json["data"]["id"]
    error = "firewall did not confirm unblocked IP"
    with db.transaction() as conn:
        conn.execute("""UPDATE blacklist_entries SET actual_state='error',desired_state='pending_unblock',
            actual_firewall_target='default',last_error=? WHERE id=?""", (error, entry))
        conn.execute("""UPDATE action_outbox SET action_type='UNBLOCK',status='dead',attempts=1,
            last_error=? WHERE aggregate_id=?""", (error, entry))
        conn.execute("""INSERT INTO firewall_list_entries(id,list_type,direction,ip,synced_at)
            VALUES('old','blacklist','src','192.0.2.55',?)""", (utc_now().isoformat(),))

    assert client.post(endpoint, headers=headers).status_code == 502
    with db.connect() as conn:
        assert conn.execute("SELECT id FROM firewall_list_entries").fetchall()[0][0] == "old"
    assert client.get("/api/v1/blacklist?status=解封异常", headers=headers).json["data"][0]["id"] == entry
    outputs["whitelist"] = "Total: 1\n" + row.replace("192.0.2.14", "192.0.2.15").replace("dst", "src")
    outputs["blacklist"] = "Total: 2\n" + row + "\n" + row.replace("dst", "src")
    assert client.post(endpoint, headers=headers).json["data"]["reconciled"] == 0
    outputs["blacklist"] = "Total: 1\n" + row
    result = client.post(endpoint, headers=headers).json["data"]
    assert result["blacklist"] == result["whitelist"] == result["reconciled"] == 1
    assert len(calls) == 6
    assert client.post(endpoint, headers=headers).json["data"]["reconciled"] == 0
    assert client.get("/api/v1/whitelist?source=防火墙同步", headers=headers).json["data"][0]["network"] == "192.0.2.15"
    history = client.get("/api/v1/blacklist?status=已解封", headers=headers).json["data"][0]
    assert history["can_delete_local"] and history["id"] == entry
    job = client.get("/api/v1/actions?status=dead", headers=headers).json["data"][0]
    assert job["release_obsolete"]
    assert client.post("/api/v1/actions/" + job["id"] + "/retry", headers=headers, json={"reason":"test"}).status_code == 409
    url = "/api/v1/blacklist/" + entry + "/local"
    body = {"reason": "test", "history": True}
    with db.transaction() as conn:
        conn.execute("UPDATE action_outbox SET status='running' WHERE aggregate_id=?", (entry,))
    assert client.delete(url, headers=headers, json=body).status_code == 409
    with db.transaction() as conn:
        conn.execute("UPDATE action_outbox SET status='dead' WHERE aggregate_id=?", (entry,))
    assert client.delete(url, headers=headers, json=body).status_code == 200
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM firewall_list_entries").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='reconcile_release'").fetchone()[0] == 1
        assert conn.execute("SELECT status FROM action_outbox WHERE aggregate_id=?", (entry,)).fetchone()[0] == "dead"
