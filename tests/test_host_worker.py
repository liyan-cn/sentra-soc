from monitor.workers import host_worker


def test_tcp_probe_can_keep_ping_disabled_resource_online(monkeypatch):
    monkeypatch.setattr(host_worker, "tcp_connect", lambda ip, port, timeout: (port == 8443, f"TCP/{port}"))
    target = {"ip": "192.0.2.10", "probe": {"methods": ["tcp"], "ports": [443, 8443],
                                                       "success_policy": "any"}}
    online, _, _, detail = host_worker.probe_target(target, 2, 1, .75)
    assert online is True
    assert "TCP/443" in detail and "TCP/8443" in detail


def test_host_notifications_do_not_report_initial_online_or_degraded_recovery():
    assert not host_worker.should_notify_transition(None, "online")
    assert not host_worker.should_notify_transition("degraded", "online")
    assert host_worker.should_notify_transition("online", "offline")
    assert host_worker.should_notify_transition("offline", "online")


def test_confirmed_outage_requires_two_successes_to_recover():
    status, failures, successes = host_worker.transition_state("offline", 4, 0, True, 4, 2)
    assert (status, failures, successes) == ("offline", 4, 1)
    assert not host_worker.should_notify_transition("offline", status)
    status, failures, successes = host_worker.transition_state(status, failures, successes, True, 4, 2)
    assert (status, failures, successes) == ("online", 0, 0)
    assert host_worker.should_notify_transition("offline", status)


def test_outage_requires_configured_failure_rounds():
    status, failures, successes = "online", 0, 0
    for _ in range(3):
        status, failures, successes = host_worker.transition_state(status, failures, successes, False, 4, 2)
        assert status == "degraded"
    status, failures, successes = host_worker.transition_state(status, failures, successes, False, 4, 2)
    assert status == "offline"


def test_icmp_outage_requires_full_confirmation_window():
    status, failures, successes = host_worker.transition_state(
        "online", 14, 0, False, 4, 2, 29 * 60 + 59, 30 * 60)
    assert (status, failures, successes) == ("degraded", 15, 0)
    status, failures, successes = host_worker.transition_state(
        status, failures, successes, False, 4, 2, 30 * 60, 30 * 60)
    assert status == "offline"


def test_virtual_machine_message_contains_physical_host_and_mac():
    fields = host_worker.transition_fields(
        {"ip": "10.40.21.134", "name": "示例虚拟机", "kind": "virtual",
         "site": "示例机房", "physical_host_ip": "10.40.21.19",
         "mac_address": "02:00:00:00:00:01"},
        "offline", "2026-08-31T08:30:00+00:00", "2026-08-31T08:00:00+00:00", None,
        {"icmp": {"online": False, "loss_rate": 1.0, "latency_ms": None}, "tcp": {}},
        4, 2, 30)
    message = host_worker.notification_payload("asset_offline", fields)["content"]
    assert "【归属物理机IP】10.40.21.19" in message
    assert "【MAC地址】02:00:00:00:00:01" in message
    assert "连续30分钟" in message


def test_configured_icmp_and_each_tcp_port_are_reported_on_recovery(monkeypatch):
    monkeypatch.setattr(host_worker, "ping", lambda *_: (False, 1.0, None, "fixture"))
    monkeypatch.setattr(host_worker, "tcp_connect", lambda _, port, timeout: (port == 3389, "fixture"))
    target = {"ip": "192.0.2.10", "probe": {"methods": ["icmp", "tcp"], "ports": [22, 3389], "success_policy":"all"}}
    evidence = host_worker.probe_target_evidence(target, 2, 1, .75)
    assert evidence["online"] is True
    fields = host_worker.transition_fields(target, "online", "2026-12-03T19:55:57+00:00", None, None,
                                           evidence, 4, 2)
    assert fields["probe_results"].splitlines() == ["ICMP / Ping：失败，丢包率 100%", "SSH 22：失败", "RDP 3389：成功"]
    assert fields["checked_at"] == "2026-12-04 03:55:57"
    tcp_only = host_worker.probe_target_evidence({**target, "probe": {"methods": ["tcp"], "ports": [3389]}}, 2, 1, .75)
    fields = host_worker.transition_fields(target, "online", "2026-12-03T19:55:57+00:00", None, None, tcp_only, 4, 2)
    assert fields["probe_results"] == "RDP 3389：成功"


def test_database_tcp_monitor_overrides_legacy_yaml_target(tmp_path):
    from monitor.infrastructure.database import Database
    from monitor.domain.models import utc_now

    class Settings:
        config_path = tmp_path / "config" / "server.yaml"
        raw = {"hosts": [{"ip": "198.51.100.254", "name": "legacy", "probe": {"methods": ["icmp"]}}]}

    db = Database(tmp_path / "hosts.db"); db.initialize()
    timestamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,site,criticality,status,source,
               attributes_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("example-site-b", "default", "示例B机房公网", "site", "198.51.100.254", "示例B机房",
             "critical", "online", "host-monitor",
             '{"monitor_enabled":true,"probe":{"methods":["tcp"],"ports":[64443],"success_policy":"any"}}',
             timestamp, timestamp),
        )
    target = next(item for item in host_worker.load_targets(Settings(), db)
                  if item["ip"] == "198.51.100.254")
    assert target["probe"]["methods"] == ["tcp"]
    assert target["probe"]["ports"] == [64443]


def test_vm_online_notification_requires_matching_confirmed_transition(tmp_path):
    import json
    from monitor.domain.models import utc_now
    from monitor.domain.playbook_engine import PlaybookEngine
    from monitor.infrastructure.database import Database

    db = Database(tmp_path / "host-notification.db")
    db.initialize()
    rule = {"id": "vm-notify", "enabled": True, "trigger": "asset_online",
            "match": {"asset_type": "virtual", "transition": "recovered"},
            "actions": [{"type": "notify", "reason": "虚拟机已恢复"}]}
    engine = PlaybookEngine([rule])
    host = {"ip": "192.0.2.8", "kind": "virtual", "name": "VM"}
    stamp = utc_now().isoformat()
    old = {"status": "offline", "last_probe_json": '{"online":false}'}
    with db.transaction() as conn:
        assert not host_worker.queue_host_playbook(conn, engine, host, None, "online", stamp)
        assert not host_worker.queue_host_playbook(conn, engine, host, old, "offline", stamp)
        assert not host_worker.queue_host_playbook(conn, engine, {**host, "kind": "network"}, old, "online", stamp)
        assert host_worker.queue_host_playbook(conn, engine, host, old, "online", stamp)
        assert not host_worker.queue_host_playbook(
            conn, engine, host, {"status": "online", "last_probe_json": '{"online":true}'}, "online", stamp)
        actions = conn.execute("SELECT action_type,payload_json FROM action_outbox").fetchall()
        assert len(actions) == 1 and actions[0]["action_type"] == "NOTIFY"
        assert json.loads(actions[0]["payload_json"])["playbook_id"] == "vm-notify"


def test_device_offline_playbook_queues_only_on_confirmed_outage(tmp_path):
    import json
    from monitor.common.playbooks import PlaybookLoader
    from monitor.domain.models import utc_now
    from monitor.domain.playbook_engine import PlaybookEngine
    from monitor.infrastructure.database import Database

    db = Database(tmp_path / "offline-notify.db")
    db.initialize()
    rule = {"id": "notify-asset-offline", "enabled": True, "trigger": "asset_offline", "match": {},
            "actions": [{"type": "notify", "reason": "设备确认离线"}]}
    PlaybookLoader._validate([rule])
    engine = PlaybookEngine([rule])
    host = {"ip": "192.0.2.8", "kind": "physical", "name": "Test asset"}
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        assert not host_worker.queue_host_playbook(conn, engine, host, {"status": "online"}, "degraded", stamp)
        assert host_worker.queue_host_playbook(conn, engine, host, {"status": "degraded"}, "offline", stamp)
        assert not host_worker.queue_host_playbook(conn, engine, host, {"status": "offline"}, "offline", stamp)
        actions = conn.execute("SELECT action_type,payload_json FROM action_outbox").fetchall()
        assert len(actions) == 1 and actions[0]["action_type"] == "NOTIFY"
        assert json.loads(actions[0]["payload_json"])["trigger"] == "asset_offline"


def test_host_worker_starts_and_reaches_first_heartbeat(tmp_path, monkeypatch):
    from monitor.common.config import Settings
    from monitor.infrastructure.database import Database
    from threading import Event

    db = Database(tmp_path / "worker.db")
    db.initialize()
    settings = Settings({"hosts": []}, tmp_path / "config/base.yaml")
    stopping = Event()
    monkeypatch.setattr(host_worker, "build_runtime", lambda: (settings, db, {}))
    monkeypatch.setattr(host_worker, "install_shutdown_handlers", lambda: stopping)
    monkeypatch.setattr(stopping, "wait", lambda _seconds: stopping.set())
    host_worker.run()
    with db.connect() as conn:
        assert conn.execute("SELECT status FROM service_heartbeats WHERE service='host-worker'").fetchone()[0] == "ok"

def test_current_target_preserves_edits_during_probe():
    import sqlite3
    from monitor.workers.host_worker import current_target
    with sqlite3.connect(':memory:') as conn:
        conn.row_factory = sqlite3.Row
        conn.executescript("""CREATE TABLE soc_assets(id,ip,source,name,asset_type,site,attributes_json);
            INSERT INTO soc_assets VALUES('a','10.0.0.1','host-monitor','new','virtual','97','{}');""")
        stale = {'ip':'10.0.0.1','_asset_id':'a','name':'old','kind':'server'}
        updated = current_target(conn, stale)
        assert (updated['name'],updated['kind']) == ('new','virtual')
        conn.execute('DELETE FROM soc_assets')
        assert current_target(conn, stale) is None
