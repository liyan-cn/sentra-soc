import json
from datetime import datetime, timedelta, timezone

from monitor.api.app import create_app
from monitor.common.config import Settings
from monitor.domain.models import utc_now
from monitor.infrastructure.database import Database
from monitor.services.offline_reminders import (
    daily_reminder_notification, duration_reminder_skip_reason, queue_offline_duration_reminders, resolve_due_reminders,
)


def test_scheduled_reminders_require_fresh_probe_and_are_sent_once(tmp_path):
    db = Database(tmp_path / "reminders.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}}, tmp_path / "config" / "base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    now = utc_now()
    due = now + timedelta(minutes=5)
    ips = ("192.0.2.1", "192.0.2.2", "192.0.2.3")
    with db.transaction() as conn:
        for ip in ips:
            conn.execute(
                """INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,source,created_at,updated_at)
                VALUES(?,'default',?,'server',?,'host-monitor',?,?)""",
                (ip, ip, ip, now.isoformat(), now.isoformat()),
            )
            conn.execute(
                """INSERT INTO host_offline_reminders(id,asset_id,due_at,note,created_at,updated_at)
                VALUES(?,?,?,'legacy memo',?,?)""",
                (ip, ip, due.isoformat(), now.isoformat(), now.isoformat()),
            )
    with db.transaction() as conn:
        conn.execute("UPDATE host_offline_reminders SET due_at=?", ((now - timedelta(minutes=1)).isoformat(),))
        observations = {
            ips[0]: (now.isoformat(), False, "offline"),
            ips[1]: (now.isoformat(), True, "online"),
            ips[2]: ((now - timedelta(minutes=2)).isoformat(), False, "offline"),
        }
        resolve_due_reminders(conn, observations)
        resolve_due_reminders(conn, observations)
        reminders = dict(conn.execute("SELECT asset_id,status FROM host_offline_reminders"))
        assert reminders == dict(zip(ips, ("queued", "recovered", "pending")))
        tasks = conn.execute("SELECT payload_json FROM action_outbox").fetchall()
        assert len(tasks) == 1
        assert ips[0] in json.loads(tasks[0]["payload_json"])["content"]
    path = f"/api/v1/assets/{ips[2]}/offline-reminders"
    item = client.get(path, headers=headers).json["data"][0]
    assert client.delete(f"{path}/{item['id']}", headers=headers).json["data"]["status"] == "cancelled"


def test_duration_rule_reminds_once_per_confirmed_outage(tmp_path):
    db = Database(tmp_path / "duration.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}}, tmp_path / "config" / "base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    other_workspace = {**headers, "X-Workspace-ID": "other"}
    ip = "192.0.2.6"
    start = utc_now() - timedelta(hours=12)
    with db.transaction() as conn:
        conn.execute("INSERT INTO hosts(ip,status,last_changed_at) VALUES(?,'offline',?)",
                     (ip, start.isoformat()))
        asset_id = conn.execute("SELECT id FROM soc_assets WHERE ip=?", (ip,)).fetchone()[0]
    path = f"/api/v1/assets/{asset_id}/offline-reminder-rule"
    assert client.get(path, headers=headers).json["data"] is None
    assert client.put(path, headers=other_workspace, json={"delay_hours": 6}).status_code == 404
    assert client.put(path, headers=headers, json={"delay_hours": True}).status_code == 400
    assert client.put(path, headers=headers, json={"delay_hours": 6}).json["data"]["delay_hours"] == 6

    def probe(at, online=False):
        with db.transaction() as conn:
            queue_offline_duration_reminders(conn, {ip: (at.isoformat(), online, "offline")})
            return [json.loads(row[0]) for row in conn.execute("SELECT payload_json FROM action_outbox")]

    assert probe(start + timedelta(hours=6, seconds=-1)) == []
    assert probe(start + timedelta(hours=6), online=True) == []
    tasks = probe(start + timedelta(hours=6))
    assert len(tasks) == 1 and "6 小时" in tasks[0]["content"]
    assert len(probe(start + timedelta(hours=7))) == 1
    assert duration_reminder_skip_reason(db, tasks[0]) is None
    next_outage = start + timedelta(hours=8)
    with db.transaction() as conn:
        conn.execute("UPDATE hosts SET status='online' WHERE ip=?", (ip,))
    assert duration_reminder_skip_reason(db, tasks[0]) == "recovered"
    with db.transaction() as conn:
        conn.execute("UPDATE hosts SET status='offline',last_changed_at=? WHERE ip=?", (next_outage.isoformat(), ip))
    assert len(probe(next_outage + timedelta(hours=1))) == 1
    assert len(probe(next_outage + timedelta(hours=6))) == 2
    assert client.delete(path, headers=headers).status_code == 200
    assert client.get(path, headers=headers).json["data"] is None


def test_overview_summary_and_charts_match_combined_overview(tmp_path):
    db = Database(tmp_path / "overview.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}}, tmp_path / "config" / "base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    path = "/api/v1/soc/brain"
    full = client.get(path, headers=headers).json["data"]
    summary = client.get(path + "?part=summary", headers=headers).json["data"]
    charts = client.get(path + "?part=charts", headers=headers).json["data"]
    assert "geography" not in summary and "hosts" not in charts
    assert {**summary["totals"], **charts["totals"]} == full["totals"]
    assert summary["vpn_status"] == full["vpn_status"]
    assert charts["geography"] == full["geography"]


def test_workspace_default_daily_summary_and_individual_precedence(tmp_path, monkeypatch):
    db = Database(tmp_path / "defaults.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    endpoint = "/api/v1/assets/offline-reminder-defaults"
    ips = ("192.0.2.21", "192.0.2.22", "192.0.2.23")
    assert client.get(endpoint, headers=headers).json["data"] is None
    assert client.put(endpoint, headers=headers, json={"mode":"daily","daily_time":"24:00"}).status_code == 400
    assert client.put(endpoint, headers=headers, json={"mode":"duration","delay_hours":0}).status_code == 400
    assert client.put(endpoint, headers=headers, json={"mode":"daily","daily_time":"23:59"}).status_code == 200
    with db.transaction() as conn:
        # Use a fixed slot spanning Beijing midnight.
        conn.execute("UPDATE runtime_settings SET updated_at=? WHERE name='offline-reminder-defaults:default'",
                     ("2026-11-29T10:00:00+00:00",))
        for ip in ips:
            conn.execute("INSERT INTO hosts(ip,status,last_changed_at) VALUES(?,'offline',?)",
                         (ip, "2026-11-29T12:00:00+00:00"))
        individual = conn.execute("SELECT id FROM soc_assets WHERE ip=?", (ips[0],)).fetchone()[0]
    assert client.put(f"/api/v1/assets/{individual}/offline-reminder-rule", headers=headers,
                      json={"delay_hours": 12}).status_code == 200
    checked = datetime(2026, 11, 30, 16, 1, tzinfo=timezone.utc)
    observations = {ip: (checked.isoformat(), False, "offline") for ip in ips}
    with db.transaction() as conn:
        queue_offline_duration_reminders(conn, observations)
        queue_offline_duration_reminders(conn, observations)
        rows = conn.execute("SELECT aggregate_type,payload_json FROM action_outbox").fetchall()
        assert len(rows) == 2
        payload = next(json.loads(row["payload_json"]) for row in rows if row["aggregate_type"] == "host_offline_daily")
        assert {item["ip"] for item in payload["assets"]} == set(ips[1:])
        conn.execute("UPDATE hosts SET status='online' WHERE ip=?", (ips[1],))
    monkeypatch.setattr("monitor.services.offline_reminders.utc_now", lambda: checked)
    content = daily_reminder_notification(db, payload)["content"]
    assert "【仍离线】1 台" in content and ips[1] not in content and ips[2] in content
    assert client.delete(endpoint, headers=headers).status_code == 200
    assert daily_reminder_notification(db, payload) is None


def test_workspace_duration_default_does_not_send_before_threshold(tmp_path):
    db = Database(tmp_path / "duration-default.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    endpoint = "/api/v1/assets/offline-reminder-defaults"
    assert client.put(endpoint, headers=headers, json={"mode":"duration","delay_hours":6}).status_code == 200
    start = utc_now() - timedelta(hours=7)
    ip = "192.0.2.30"
    with db.transaction() as conn:
        conn.execute("INSERT INTO hosts(ip,status,last_changed_at) VALUES(?,'offline',?)", (ip, start.isoformat()))
        queue_offline_duration_reminders(conn, {ip: ((start + timedelta(hours=5)).isoformat(), False, "offline")})
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0
        queue_offline_duration_reminders(conn, {ip: ((start + timedelta(hours=6)).isoformat(), False, "offline")})
        payload = json.loads(conn.execute("SELECT payload_json FROM action_outbox").fetchone()[0])
    assert payload["workspace_default"] == "default"
    assert duration_reminder_skip_reason(db, payload) is None
    assert client.delete(endpoint, headers=headers).status_code == 200
    assert duration_reminder_skip_reason(db, payload) == "cancelled"


def test_vmware_recovery_is_bound_to_the_asset_and_current_outage(tmp_path, monkeypatch):
    from monitor.services import vmware_recovery

    db = Database(tmp_path / "vmware.db")
    db.initialize()
    ip, host_ip = "192.0.2.51", "192.0.2.10"
    target = {"host_ip": host_ip, "endpoint": "https://vmhost.example.test:5986/wsman",
              "username": "VMHOST\\vm-service", "password_env": "TEST_VMWARE_PASSWORD",
              "ca_bundle": "/etc/monitor3/vmware-ca.pem",
              "vmrun": r"C:\VMware\vmrun.exe", "vmx": r"D:\VMs\test.vmx"}
    settings = Settings({"api": {"admin_token": "test-secret"},
                         "vmware_recovery": {"enabled": True, "targets": {ip: target}}},
                        tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    monkeypatch.setattr("monitor.api.soc_features.prepared", bool)
    monkeypatch.setattr(vmware_recovery, "prepared", bool)
    checked = utc_now()
    outage = (checked - timedelta(hours=6)).isoformat()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO hosts(ip,kind,status,last_changed_at,last_checked_at,last_probe_json)
                        VALUES(?,'virtual','offline',?,?,'{"online":false}')""",
                     (ip, outage, checked.isoformat()))
        asset_id = conn.execute("SELECT id FROM soc_assets WHERE ip=?", (ip,)).fetchone()[0]
        conn.execute("UPDATE soc_assets SET attributes_json=? WHERE id=?",
                     (json.dumps({"physical_host_ip": host_ip}), asset_id))
    asset_path = f"/api/v1/assets/{asset_id}"
    path = asset_path + "/vmware-recovery"
    assert client.get(path, headers=headers).json["data"] == {
        "enabled": False, "ready": True, "hard_fallback": False, "bound": False, "trigger": None, "last_run": None}
    assert client.put(path, headers=headers, json={"enabled": True}).status_code == 200
    assert client.get(path, headers=headers).json["data"]["bound"]
    rule = asset_path + "/offline-reminder-rule"
    assert client.put(rule, headers=headers, json={"delay_hours": 6}).status_code == 200
    assert client.get(path, headers=headers).json["data"]["trigger"] == {
        "scope": "asset", "mode": "duration", "delay_hours": 6}
    with db.transaction() as conn:
        queue_offline_duration_reminders(conn, {ip: (checked.isoformat(), True, "offline")})
        queue_offline_duration_reminders(conn, {ip: ((checked - timedelta(seconds=1)).isoformat(), False, "offline")})
        assert not conn.execute("SELECT 1 FROM action_outbox").fetchone()
        for _ in range(2):
            queue_offline_duration_reminders(conn, {ip: (checked.isoformat(), False, "offline")})
        actions = conn.execute("SELECT * FROM action_outbox ORDER BY action_type").fetchall()
    assert [row["action_type"] for row in actions] == ["NOTIFY", "VMWARE_RESTART"]
    assert actions[1]["max_attempts"] == 1
    payload = json.loads(actions[1]["payload_json"])
    assert duration_reminder_skip_reason(db, payload, check_threshold=True) is None
    assert vmware_recovery.recovery_command(db, settings, payload) == target
    assert client.put(rule, headers=headers, json={"delay_hours": 7}).status_code == 200
    assert duration_reminder_skip_reason(db, payload, check_threshold=True) == "cancelled"
    with db.transaction() as conn:
        conn.execute("UPDATE hosts SET last_probe_json=? WHERE ip=?", ('{"online":true}', ip))
    assert vmware_recovery.recovery_command(db, settings, payload) is None
    with db.transaction() as conn:
        conn.execute("UPDATE hosts SET last_probe_json=? WHERE ip=?", ('{"online":false}', ip))
    assert client.put(path, headers=headers, json={"enabled": False}).status_code == 200
    assert client.put(path, headers=headers, json={"enabled": True}).status_code == 200
    assert vmware_recovery.recovery_command(db, settings, payload) is None


def test_vmware_timeout_is_inconclusive_and_does_not_retry(monkeypatch):
    import pytest
    from monitor.services import vmware_recovery as vm

    calls = []
    def timeout(args, **kwargs):
        calls.append(kwargs["timeout"])
        raise vm.subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(vm.subprocess, "run", timeout)
    with pytest.raises(RuntimeError) as exc:
        vm.execute_vmware({})
    assert calls == [45]
    assert str(exc.value) == vm.VMWARE_COMMAND_ERRORS["TIMEOUT"]
    assert "45 秒" in str(exc.value) and "结果未知" in str(exc.value)


def test_vmware_winrm_uses_certificate_validation_and_explicit_reset_mode(monkeypatch):
    import sys
    from types import SimpleNamespace

    from monitor.services.vmware_recovery import _remote_restart

    def create_session(address, **options):
        assert address == "https://vmhost.example.test:5986/wsman"
        assert options["server_cert_validation"] == "validate"
        assert options["ca_trust_path"] == "/etc/monitor3/vmware-ca.pem"
        assert options["proxy"] is None

        def run_ps(script):
            assert "$vmx = 'D:\\VMs\\Owner''s VM.vmx'" in script
            assert "-T ws list" in script
            if "'VERIFIED'" in script:
                assert "reset $vmx" not in script and "start $vmx" not in script
                return SimpleNamespace(status_code=0, std_out=b"VERIFIED\r\n")
            assert "Where-Object { [string]::Equals" in script
            assert "Get-CimInstance Win32_Process" in script
            if "reset $vmx hard" in script:
                assert "$state -ne 'running'" in script and "start $vmx" not in script
                assert "'HARD_RESET_OK'" in script
                return SimpleNamespace(status_code=0, std_out=b"HARD_RESET_OK\r\n")
            assert "if ($state -eq 'running')" in script
            assert "if ((Get-VMXState) -eq 'running') { 'START_OK'" in script
            assert "start $vmx nogui" in script
            assert "reset $vmx soft" in script
            return SimpleNamespace(status_code=0, std_out=b"RESET_OK\r\n")

        return SimpleNamespace(run_ps=run_ps)

    monkeypatch.setenv("TEST_VMWARE_PASSWORD", "fake-value")
    monkeypatch.setitem(sys.modules, "winrm", SimpleNamespace(Session=create_session))
    target = {"endpoint": "https://vmhost.example.test:5986/wsman", "username": "test",
              "password_env": "TEST_VMWARE_PASSWORD", "ca_bundle": "/etc/monitor3/vmware-ca.pem",
              "vmrun": r"C:\VMware\vmrun.exe", "vmx": r"D:\VMs\Owner's VM.vmx"}
    assert _remote_restart(target) == "RESET_OK"
    assert _remote_restart(target, hard_reset=True) == "HARD_RESET_OK"
    assert _remote_restart(target, verify_only=True, hard_reset=True) == "VERIFIED"


def test_vmware_web_configuration_keeps_credentials_private_and_requires_enable(tmp_path, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.serialization import Encoding

    from monitor.services.vmware_recovery import WEB_DRAFT_PREFIX, WEB_RECORD_PREFIX, read_web_target

    db = Database(tmp_path / "web-vmware.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-secret"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    monkeypatch.setattr("monitor.api.soc_features.prepared", bool)
    timestamp = utc_now()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,source,
                      attributes_json,created_at,updated_at)
                      VALUES('vm-web','default','VM','virtual','192.0.2.25','host-monitor',?,?,?)""",
                     (json.dumps({"physical_host_ip": "192.168.5.9"}), timestamp.isoformat(), timestamp.isoformat()))
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Synthetic WinRM CA")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(timestamp - timedelta(days=1))
                   .not_valid_after(timestamp + timedelta(days=30)).sign(key, None))
    payload = {"username": "vm-account", "password": "example-password", "vmx": r"D:\VMs\guest.vmx",
               "ca_pem": certificate.public_bytes(Encoding.PEM).decode()}
    path = "/api/v1/assets/vm-web/vmware-recovery"
    config = path + "/config"
    draft_path = config + "/draft"
    partial = {**payload, "ca_pem": "-----BEGIN CERTIFICATE-----", "monitor_ip": "192.168.5.2",
               "admin_compatibility": True}
    assert client.put(draft_path, base_url="http://monitor.example.test", headers=headers, json=partial).status_code == 403
    assert client.put(draft_path, headers=headers, json=partial).status_code == 200
    draft = client.get(config, headers=headers).json["data"]["draft"]
    assert draft["username"] == "vm-account" and draft["has_password"]
    assert draft["ca_pem"] == partial["ca_pem"] and draft["admin_compatibility"]
    assert "password" not in draft and "example-password" not in str(draft)
    assert client.get(config, base_url="http://monitor.example.test", headers=headers).json["data"]["draft"] is None
    assert not client.get(path, headers=headers).json["data"]["ready"]
    with db.connect() as conn:
        assert read_web_target(conn, settings, "vm-web") is None
        assert "example-password" not in conn.execute("SELECT value_json FROM runtime_settings WHERE name=?",
                                                      (WEB_DRAFT_PREFIX + "vm-web",)).fetchone()[0]
    assert client.put(config, headers=headers, json={**partial, "password": "", "use_draft": True}).status_code == 400
    assert client.get(config, headers=headers).json["data"]["draft"]
    assert client.put(config, base_url="http://monitor.example.test", headers=headers, json=payload).status_code == 403
    assert client.put(config, headers=headers, json={**payload, "password": "", "use_draft": True}).status_code == 200
    result = client.get(config, headers=headers)
    assert result.json["data"]["draft"] is None
    assert result.json["data"]["has_password"] and result.json["data"]["has_certificate"]
    assert "example-password" not in result.get_data(as_text=True)
    assert "BEGIN CERTIFICATE" not in result.get_data(as_text=True)
    with db.connect() as conn:
        assert "example-password" not in conn.execute("SELECT value_json FROM runtime_settings WHERE name=?",
                                                       (WEB_RECORD_PREFIX + "vm-web",)).fetchone()[0]
        assert read_web_target(conn, settings, "vm-web")["endpoint"] == "https://192.168.5.9:5986/wsman"
    assert client.get(path, headers=headers).json["data"]["ready"]
    assert not client.get(path, headers=headers).json["data"]["enabled"]
    assert client.put(path, headers=headers, json={"enabled": True}).status_code == 200
    assert client.get(path, headers=headers).json["data"]["bound"]
    assert client.put(draft_path, headers=headers, json={"username": "other", "vmx": "unfinished"}).status_code == 200
    assert not client.get(config, headers=headers).json["data"]["draft"]["has_password"]
    assert client.get(path, headers=headers).json["data"]["enabled"]
    assert client.delete(draft_path, headers=headers).status_code == 200
    assert client.get(config, headers=headers).json["data"]["draft"] is None
    payload.update(vmx=r"D:\VMs\replacement.vmx", password="", ca_pem="")
    assert client.put(config, headers=headers, json=payload).status_code == 200
    assert not client.get(path, headers=headers).json["data"]["enabled"]
    assert client.put(draft_path, headers=headers, json=partial).status_code == 200
    assert client.post("/api/v1/assets/batch-delete", headers=headers, json={"ids": ["vm-web"]}).status_code == 200
    with db.connect() as conn:
        assert read_web_target(conn, settings, "vm-web") is None
        assert read_web_target(conn, settings, "vm-web", prefix=WEB_DRAFT_PREFIX) is None
