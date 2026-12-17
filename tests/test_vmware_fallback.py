import json
import sys
from datetime import timedelta
from types import SimpleNamespace

import pytest

from monitor.api.app import create_app
from monitor.common.config import Settings
from monitor.domain.models import utc_now
from monitor.infrastructure.database import Database
from monitor.services import vmware_recovery as vm
from monitor.workers import action_worker as worker


def test_automatic_reset_is_bound_to_failed_soft_attempt(tmp_path, monkeypatch):
    db = Database(tmp_path / "fallback.db")
    db.initialize()
    stamp = utc_now()
    start = stamp - timedelta(minutes=5)
    ip = "192.0.2.45"
    offline_at = (stamp - timedelta(hours=2)).isoformat()
    target = {"web_revision": "rev-1"}
    settings = Settings({"api": {"admin_token": "offline-test"}}, tmp_path / "base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer offline-test"}
    for module in ("monitor.services.vmware_recovery", "monitor.api.soc_features"):
        monkeypatch.setattr(module + ".prepared", bool)
        monkeypatch.setattr(module + ".recovery_target", lambda *args: target)
    with db.transaction() as conn:
        conn.execute("""INSERT INTO hosts(ip,status,kind,last_changed_at,last_checked_at,last_probe_json)
            VALUES(?,'offline','virtual',?,?,'{"online":false,"icmp":{"online":false}}')""",
                     (ip, offline_at, start.isoformat()))
        aid = conn.execute("SELECT id FROM soc_assets WHERE ip=?", (ip,)).fetchone()[0]
        conn.execute("""UPDATE soc_assets SET attributes_json='{"mac_address":"00:11:22:33:44:55"}'
                        WHERE id=?""", (aid,))
    url = f"/api/v1/assets/{aid}/vmware-recovery"
    def put(**body):
        return client.put(url, headers=headers, json={"enabled": True, **body})
    assert put(hard_fallback=True).status_code == 409
    assert put().status_code == 200
    assert not client.get(url, headers=headers).json["data"]["hard_fallback"]
    assert put(hard_fallback="true").status_code == 400
    assert put(hard_fallback=True).json["data"]["hard_fallback"]
    def observe(at, online=False):
        with db.transaction() as conn:
            conn.execute("UPDATE hosts SET last_checked_at=? WHERE ip=?", (at.isoformat(), ip))
            conn.execute("INSERT INTO host_checks(ip,checked_at,online) VALUES(?,?,?)", (ip, at.isoformat(), online))
            row = conn.execute("SELECT id AS asset_id,ip,attributes_json FROM soc_assets WHERE id=?", (aid,)).fetchone()
            if not online:
                vm.queue_recovery(conn, row, dict(asset_id=aid, ip=ip, offline_at=offline_at), at.isoformat())
            return conn.execute("SELECT count(*) FROM action_outbox WHERE action_type='VMWARE_RESTART'").fetchone()[0]
    assert observe(start) == 1
    task = worker.claim(db, "test", 60)
    original = json.loads(task["payload_json"])
    first = vm.recovery_command(db, settings, original)
    assert first["_auto_mac"] == "001122334455"
    assert "_fallback_process" not in first
    token = "888:638900000000000000"
    monkeypatch.setattr(worker, "utc_now", lambda: start + timedelta(seconds=30))
    assert worker.finish(db, task, False, vm.VMWARE_COMMAND_ERRORS["SOFT_TIMEOUT"], failed_soft_process=token)
    monkeypatch.setattr(worker, "utc_now", lambda: stamp)
    assert observe(start + timedelta(seconds=90)) == 1
    assert observe(start + timedelta(seconds=209)) == 1
    assert observe(stamp) == 2
    second = worker.claim(db, "test", 60)
    fallback = json.loads(second["payload_json"])
    assert fallback["fallback"]["soft_action_id"] == task["id"]
    hard = vm.recovery_command(db, settings, fallback)
    assert hard["_fallback_process"] == token
    calls = []
    monkeypatch.setattr(worker, "restart", lambda t, hard_reset=False: calls.append(hard_reset) or "HARD_RESET_OK")
    monkeypatch.setattr("monitor.workers.host_worker.probe_target_evidence", lambda *a: {"online": True})
    assert worker.run_recovery(db, settings, fallback, hard) == "SKIPPED"
    monkeypatch.setattr("monitor.workers.host_worker.probe_target_evidence", lambda *a: {"online": False})
    assert worker.run_recovery(db, settings, fallback, hard) == "HARD_RESET_OK"
    assert calls == [True]
    worker.finish(db, second, True, "HARD_RESET_OK")
    assert observe(stamp) == 2
    monkeypatch.setattr(vm, "utc_now", lambda: stamp + timedelta(seconds=91))
    assert vm.recovery_command(db, settings, fallback) is None
    monkeypatch.setattr(vm, "utc_now", lambda: stamp)
    assert put(hard_fallback=False).status_code == 200
    assert vm.recovery_command(db, settings, fallback) is None
    assert put(hard_fallback=True).status_code == 200
    assert vm.recovery_command(db, settings, fallback) is None
    with db.transaction() as conn:
        args = (conn, fallback, stamp.isoformat())
        assert vm._fallback_evidence(*args)
        conn.execute("INSERT INTO host_checks(ip,checked_at,online) VALUES(?,?,1)", (ip, (stamp - timedelta(seconds=60)).isoformat()))
        assert not vm._fallback_evidence(*args)


def test_all_configured_probes_must_have_failed():
    probe = {"online": False, "icmp": {"online": False}, "tcp": {"22": False}}
    config = {"methods": ["icmp", "tcp"], "ports": [22, 443]}
    assert not vm._all_failed(config, probe)
    probe["tcp"]["443"] = True
    assert not vm._all_failed(config, probe)
    probe["tcp"]["443"] = False
    assert vm._all_failed(config, probe)


def test_only_explicit_soft_result_authorizes_escalation(monkeypatch):
    target = {"_auto_mac": "001122334455"}
    response = SimpleNamespace(returncode=0, stdout="SOFT_TIMEOUT 888:638900000000000000")
    monkeypatch.setattr(vm.subprocess, "run", lambda *args, **kw: response)
    with pytest.raises(vm.SoftResetFailure) as error:
        vm.execute_vmware(target)
    assert error.value.process == "888:638900000000000000"
    for code in ("AUTH_FAILED", "CONNECTION_FAILED", "START_FAILED", "POWER_UNKNOWN", "SOFT_TIMEOUT"):
        response.stdout = code
        with pytest.raises(RuntimeError) as error:
            vm.execute_vmware(target)
        assert not isinstance(error.value, vm.SoftResetFailure)


def test_fallback_script_never_starts_or_soft_resets(monkeypatch):
    scripts = []
    def run_ps(script):
        scripts.append(script)
        return SimpleNamespace(status_code=0, std_out=b"test")
    monkeypatch.setenv("TEST_SECRET", "dummy")
    monkeypatch.setitem(sys.modules, "winrm", SimpleNamespace(Session=lambda *a, **kw: SimpleNamespace(run_ps=run_ps)))
    target = {"vmrun": vm.WORKSTATION_VMRUN, "vmx": r"D:\Test VM\Test.vmx", "ca_bundle": "ca.pem",
              "endpoint": "https://192.0.2.5:5986/wsman", "username": "dummy", "password_env": "TEST_SECRET",
              "_auto_mac": "001122334455"}
    vm._remote_restart(target)
    assert "WaitForExit(22000)" in scripts[0] and "SOFT_TIMEOUT" in scripts[0]
    assert "start $vmx nogui" in scripts[0] and "reset $vmx hard" not in scripts[0]
    assert vm._remote_restart(target, hard_reset=True) == "GUARD_FAILED"
    vm._remote_restart({**target, "_fallback_process": "888:638900000000000000"}, hard_reset=True)
    script = scripts[1]
    assert script.count("reset $vmx hard") == 1
    assert "start $vmx" not in script and " soft" not in script
    for check in ("$instance -ne $previous", "$addresses -notcontains $mac", "$job.CommandLine", "$state -ne 'running'"):
        assert check in script
