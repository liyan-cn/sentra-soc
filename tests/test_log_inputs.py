from datetime import timedelta
import logging
from pathlib import Path
from threading import Event

import pytest

from monitor.api.app import create_app
from monitor.common.config import Settings
from monitor.common.log_inputs import InputSettingsReader, effective_input
from monitor.domain.models import utc_now
from monitor.infrastructure.database import Database
from monitor.workers.host_worker import load_targets
from monitor.workers.discovery_worker import ManagedCollectors, scan
from monitor.workers import collector_worker, vpn_worker


@pytest.mark.parametrize("kind", ["site", "physical", "virtual", "server"])
def test_deleted_host_is_hidden_from_dashboard_and_wall(tmp_path, kind):
    db = Database(tmp_path / "sites.db")
    db.initialize()
    ip = "192.0.2.45"
    settings = Settings({"api": {"admin_token": "test-secret"},
                         "hosts": [{"ip": ip, "kind": kind}]}, tmp_path / "base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    with db.transaction() as conn:
        conn.execute("INSERT INTO hosts(ip,name,kind,status) VALUES(?,'Test host',?,'offline')", (ip, kind))
        asset_id = conn.execute("SELECT id FROM soc_assets WHERE ip=?", (ip,)).fetchone()[0]
    wall = client.get("/api/v1/display/overview", headers=headers).json["data"]
    assert len(wall["sites"]) == int(kind == "site")
    assert wall["totals"]["assets_total"] == int(kind != "site")
    assert client.post("/api/v1/assets/batch-delete", headers=headers, json={"ids": [asset_id]}).status_code == 200
    assert client.get("/api/v1/display/overview", headers=headers).json["data"]["sites"] == []
    assert client.get("/api/v1/display/overview", headers=headers).json["data"]["totals"]["assets_total"] == 0
    assert client.get("/api/v1/soc/brain?part=summary", headers=headers).json["data"]["hosts"] == []
    assert load_targets(settings, db) == []


def test_log_patterns_stay_in_configured_directories_and_vpn_window_affects_wall(tmp_path):
    db = Database(tmp_path / "inputs.db")
    db.initialize()
    vpn = {"id": "test-vpn", "source": "HUAWEI_VPN", "log_glob": str(tmp_path / "traffic" / "*.log"),
           "login_audit_glob": str(tmp_path / "audit" / "*.log")}
    source_root = tmp_path / "approved-logs"
    new_dir = source_root / "new-traffic"
    new_audit_dir = source_root / "new-audit"
    new_dir.mkdir(parents=True)
    new_audit_dir.mkdir()
    settings = Settings({"api": {"admin_token": "test-secret"}, "devices": [vpn],
                         "log_inputs": {"allowed_roots": [str(source_root)]}}, tmp_path / "base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer test-secret"}
    path = "/api/v1/log-inputs/devices/test-vpn"
    assert client.get("/api/v1/log-inputs").status_code == 401
    assert client.put(path, headers=headers, json={"log_mask": "../*.log"}).status_code == 400
    assert client.put(path, headers=headers, json={"log_mask": "**/*.log"}).status_code == 400
    assert client.put(path, headers=headers, json={"log_directory": str(tmp_path)}).status_code == 400
    assert client.put(path, headers=headers, json={
        "name": "新 VPN",
        "log_directory": str(new_dir), "audit_directory": str(new_audit_dir),
        "log_mask": "session-*.log", "audit_mask": "auth.log",
    }).status_code == 200
    updated = effective_input(vpn, InputSettingsReader(db).read())
    assert updated["log_glob"] == str(new_dir / "session-*.log")
    assert updated["login_audit_glob"] == str(new_audit_dir / "auth.log")
    assert updated["id"] == vpn["id"]
    info = client.get("/api/v1/log-inputs", headers=headers).json["data"]
    assert info["devices"][0]["audit_mask"] == "auth.log"
    assert info["devices"][0]["name"] == "新 VPN"
    assert info["vpn_window_presets"] == [5, 10, 15]
    with db.transaction() as conn:
        conn.execute("""INSERT INTO vpn_sessions(id,session_key,username,client_ip,login_at,status)
                     VALUES('session','session','test-user','8.8.8.8',?,'active')""",
                     ((utc_now() - timedelta(minutes=12)).isoformat(),))
    assert client.get("/api/v1/display/overview", headers=headers).json["data"]["totals"]["vpn_online"] == 0
    assert client.put("/api/v1/log-inputs/vpn-window", headers=headers, json={"minutes": 30}).status_code == 400
    assert client.put("/api/v1/log-inputs/vpn-window", headers=headers, json={"minutes": 15}).status_code == 200
    assert client.get("/api/v1/display/overview", headers=headers).json["data"]["totals"]["vpn_online"] == 1
    assert len(client.get("/api/v1/soc/brain?part=summary", headers=headers).json["data"]["vpn_sessions"]) == 1


def test_log_source_handoff_and_removal(tmp_path, monkeypatch):
    source_root = tmp_path / "source"
    target_root = tmp_path / "target"
    for root in (source_root, target_root):
        for child in ("192.0.2.8", "192.0.2.12", "192.0.2.20", "audit"):
            (root / child).mkdir(parents=True)
    headers = {"Authorization": "Bearer test-secret"}
    endpoint = "/api/v1/log-inputs"

    def instance(root):
        cfg = Settings({"api": {"admin_token": "test-secret"}, "discovery": {"syslog_root": str(root)}},
                       root / "base.yaml")
        db = Database(root / "monitor.db")
        db.initialize()
        return cfg, db, create_app(cfg, db).test_client()

    settings, db, client = instance(source_root)
    regular = {"id": "sensor", "name": "Security device", "parser": "topsec_waf",
               "log_directory": str(source_root / "192.0.2.8"), "log_mask": "*.log"}
    vpn = {"id": "gateway", "name": "Test VPN", "parser": "huawei_vpn",
           "log_directory": str(source_root / "192.0.2.12"), "audit_directory": str(source_root / "audit")}
    assert client.post(endpoint + "/devices", json=regular).status_code == 401
    assert client.post(endpoint + "/devices", headers=headers, json={**regular, "log_directory": str(target_root)}).status_code == 400
    assert client.post(endpoint + "/devices", headers=headers, json=regular).status_code == 200
    assert client.post(endpoint + "/devices", headers=headers, json={**regular, "id": "duplicate", "log_mask": "event-*.log"}).status_code == 400
    assert client.post(endpoint + "/devices", headers=headers, json=vpn).status_code == 200
    stamp = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("""INSERT INTO discovered_devices(id,source_ip,name,status,parser,source,log_glob,
            first_seen_at,last_seen_at,confirmed_at) VALUES('d','192.0.2.20','Discovered','observing',
            'topsec_waf','TOPSEC_WAF',?,?,?,?)""",
            (str(source_root / "192.0.2.20" / "*.log"), stamp, stamp, stamp))
    manifest = client.get(endpoint + "/configuration", headers=headers).json["data"]
    assert {source["id"] for source in manifest["devices"]} == {"sensor", "gateway", "auto-192-0-2-20"}
    _, _, target = instance(target_root)
    payload = {"configuration": manifest, "old_root": str(source_root), "new_root": str(target_root)}
    broken = {**manifest, "devices": [*manifest["devices"], {**regular, "id": "broken", "parser": "unknown"}]}
    assert target.post(endpoint + "/configuration", headers=headers, json={**payload, "configuration": broken}).status_code == 400
    assert target.get(endpoint, headers=headers).json["data"]["devices"] == []
    for _ in range(2):
        assert target.post(endpoint + "/configuration", headers=headers, json=payload).status_code == 200
    restored = target.get(endpoint + "/configuration", headers=headers).json["data"]
    assert all(Path(item["log_directory"]).is_relative_to(target_root) for item in restored["devices"])

    starts = {"sensor": Event(), "gateway": Event()}
    stops = {key: Event() for key in starts}

    def collect(key, *, runtime, stopping, managed_device):
        assert managed_device["id"] == key
        starts[key].set()
        if stopping.wait(5):
            stops[key].set()

    monkeypatch.setattr(collector_worker, "run", collect)
    monkeypatch.setattr(vpn_worker, "run", collect)
    supervisor = ManagedCollectors((settings, db, {}), logging.getLogger("test"))
    try:
        supervisor.refresh()
        assert all(event.wait(2) for event in starts.values())
        assert client.delete(endpoint + "/devices/sensor", headers=headers).status_code == 200
        assert client.delete(endpoint + "/devices/discovery:d", headers=headers).status_code == 200
        supervisor.refresh()
        assert stops["sensor"].wait(2) and not stops["gateway"].is_set()
    finally:
        supervisor.close()
    scan(settings, db)
    assert client.get("/api/v1/discovered-devices", headers=headers).json["data"] == []
    assert client.get("/api/v1/discovered-devices/candidates", headers=headers).json["data"] == []
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM discovered_devices WHERE id='d'").fetchone()[0] == 1


def test_vpn_sources_do_not_close_each_others_sessions(tmp_path):
    db = Database(tmp_path / "vpn.db")
    db.initialize()
    geo = type("Geo", (), {"lookup": lambda self, ip: "UNKNOWN"})()
    stamp = utc_now().isoformat()
    for source, ip in (("gateway-a", "198.51.100.8"), ("gateway-b", "203.0.113.9")):
        vpn_worker.process_line(db, geo, source,
                                f"{stamp} FW USERLOGINSUCC User Name=test, Virtual IP=192.0.2.5, Client IP={ip}",
                                allow_legacy=False)
    with db.connect() as conn:
        assert [tuple(row) for row in conn.execute(
            "SELECT device_id, status FROM vpn_sessions ORDER BY device_id"
        )] == [("gateway-a", "active"), ("gateway-b", "active")]
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0
