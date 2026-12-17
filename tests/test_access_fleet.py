from monitor.api.app import create_app
from monitor.common.config import Settings
from monitor.common.log_inputs import input_settings, registered_log_devices
from monitor.infrastructure.database import Database
from monitor.parsers import get_parser
from monitor.services.event_service import EventService

ADMIN = {"Authorization": "Bearer test-secret"}
URL = "/api/v1/log-inputs"
SAMPLE = "IPS/4/DETECT SrcIp=198.51.100.9, DstIp=192.0.2.2, Category=attack"


def setup_sources(path):
    db = Database(path / "inputs.db")
    db.initialize()
    sources = path / "sources"
    folder = sources / "192.0.2.10"
    folder.mkdir(parents=True)
    devices = [{"id": "fixed", "source": "HUAWEI_WAF", "parser": "huawei_waf",
                "log_glob": str(sources / "192.0.2.20" / "*.log")},
               {"id": "vpn", "source": "HUAWEI_VPN", "log_glob": str(sources / "192.0.2.20" / "*.log")}]
    settings = Settings({"api": {"admin_token": "test-secret"}, "devices": devices,
                         "log_inputs": {"allowed_roots": [str(sources)]},
                         "discovery": {"promote_min_parsed": 2}}, path / "base.yaml")
    client = create_app(settings, db).test_client()
    body = {"name": "manual", "parser": "huawei_waf", "id": "manual", "log_directory": str(folder)}
    assert client.post(URL+"/devices", json=body, headers=ADMIN).status_code == 200
    return db, client, settings, folder / "input.log"


def test_fleet_permissions_and_sampling(tmp_path):
    db, client, settings, log = setup_sources(tmp_path)
    log.write_text("policy permit\n" + SAMPLE + "\n", encoding="utf8")
    assert client.get(URL+"/fleet").status_code == 401
    items = client.get(URL+"/fleet", headers=ADMIN).json["data"]["items"]
    assert {(x["id"], x["mode"]) for x in items} == {
        ("fixed", "active"), ("vpn", "vpn"), ("manual", "observing")}
    assert not next(x for x in items if x["id"] == "vpn")["can_switch"]
    result = client.get(URL+"/quality?id=manual&id=unknown", headers=ADMIN).json["data"]
    assert set(result) == {"manual"}
    assert result["manual"]["parsed_count"] == result["manual"]["ignored"] == 1
    assert "198.51" not in str(result)
    body = {"mode": "active", "reason": "sample", "override": True}
    assert client.post(URL+"/devices/manual/mode", json=body).status_code == 401
    assert client.post(URL+"/devices/manual/mode", json=body, headers=ADMIN).status_code == 409
    assert client.post(URL+"/devices/vpn/mode", json=body, headers=ADMIN).status_code == 404
    with db.connect() as conn:
        for table in ("security_events", "action_outbox", "collector_checkpoints"):
            assert conn.execute("SELECT count(*) FROM "+table).fetchone()[0] == 0


def test_existing_reader_applies_changes_and_resets_on_parser_change(tmp_path):
    db, client, settings, log = setup_sources(tmp_path)
    log.write_text((SAMPLE+"\n")*4, encoding="utf8")
    service = EventService(db, {"defaults": {}}, observation_only=True)
    with db.connect() as conn:
        service.collector_input = registered_log_devices(settings, input_settings(conn))["manual"]
    def event(suffix):
        return get_parser("huawei_waf").parse(SAMPLE+suffix, "manual")
    def change(mode):
        return client.post(URL+"/devices/manual/mode", headers=ADMIN,
                           json={"mode": mode, "reason": "verified"}).status_code
    assert service.submit(event("1")).rule_id == "observation-mode"
    assert change("active") == 200
    assert change("active") == 409
    assert service.submit(event("2")).rule_id != "observation-mode"
    assert change("observing") == 200
    assert service.submit(event("3")).rule_id == "observation-mode"
    assert change("active") == 200
    assert client.put(URL+"/devices/manual", headers=ADMIN, json={"parser": "huawei_ips"}).status_code == 200
    assert service.submit(event("4")).rule_id == "observation-mode"
    with db.connect() as conn:
        assert conn.execute("select count(*) from audit_logs where action in ('promote','observe')").fetchone()[0] == 3
