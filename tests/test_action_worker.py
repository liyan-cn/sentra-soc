import json
import uuid

from monitor.domain.models import utc_now
from monitor.domain.playbook_engine import PlaybookEngine
from monitor.infrastructure.database import Database
from monitor.services.event_service import EventService
from monitor.workers.action_worker import cancel_regional_auto_block, claim, enqueue_notification, finish, notification_suppressed


def add_action(db, action_type="BLOCK"):
    now = utc_now().isoformat()
    aggregate_id = str(uuid.uuid4())
    with db.transaction() as conn:
        conn.execute(
            """INSERT INTO blacklist_entries(id,ip,desired_state,actual_state,first_seen_at,last_seen_at,
            desired_expires_at,hit_count,category,source) VALUES(?,?,'pending_block','unknown',?,?,?,?,?,?)""",
            (aggregate_id, "8.8.4.4", now, now, now, 1, "scan", "TEST"),
        )
        conn.execute(
            """INSERT INTO action_outbox(id,action_type,aggregate_type,aggregate_id,payload_json,
            idempotency_key,status,available_at,created_at,updated_at) VALUES(?,?, 'blacklist',?,?,?,'pending',?,?,?)""",
            (str(uuid.uuid4()), action_type, aggregate_id, json.dumps({"ip": "8.8.4.4"}),
             str(uuid.uuid4()), now, now, now),
        )
    return aggregate_id


def test_disabled_mode_does_not_claim_firewall_action(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize(); add_action(db)
    assert claim(db, "worker", 60, "disabled") is None


def test_existing_automatic_block_is_rechecked_without_cancelling_manual_block(tmp_path):
    db = Database(tmp_path / "regional-actions.db")
    db.initialize()
    entry_id = add_action(db)
    with db.transaction() as conn:
        conn.execute("UPDATE blacklist_entries SET location='China/Sichuan/Chengdu'")
        conn.execute("UPDATE action_outbox SET idempotency_key='block:old-chengdu'")
        EventService._enqueue(conn, "BLOCK", "blacklist", entry_id,
                              {"ip": "8.8.4.4"}, "manual-block:chengdu", -1)
    rules = PlaybookEngine([{"id": "test", "enabled": True, "trigger": "block_proposed",
                            "match": {"location_city": ["Chengdu"]},
                            "actions": [{"type": "require_review", "reason": "Review first"}]}])
    auto = claim(db, "worker", 60, "live")
    assert cancel_regional_auto_block(db, auto, rules)
    with db.connect() as conn:
        assert conn.execute("SELECT status FROM action_outbox WHERE id=?", (auto["id"],)).fetchone()[0] == "cancelled"
    manual = claim(db, "worker", 60, "live")
    assert not cancel_regional_auto_block(db, manual, rules)


def test_firewall_jobs_keep_their_execution_target(tmp_path):
    db = Database(tmp_path / "test.db")
    db.initialize()
    entry_id = add_action(db)  # Task created before target support stays on the default device.
    now = utc_now().isoformat()
    with db.transaction() as conn:
        conn.execute("INSERT INTO runtime_settings VALUES('firewall_enforcement_target',?,?)",
                     (json.dumps("branch"), now))
        EventService._enqueue(conn, "BLOCK", "blacklist", entry_id, {"ip": "192.0.2.9"}, "test-branch", 100)
    branch = claim(db, "worker", 60, "live", "branch")
    assert branch["idempotency_key"] == "test-branch"
    assert finish(db, branch, True)
    with db.transaction() as conn:
        conn.execute("UPDATE runtime_settings SET value_json=? WHERE name='firewall_enforcement_target'",
                     (json.dumps("default"),))
        EventService._enqueue(conn, "UNBLOCK", "blacklist", entry_id, {"ip": "192.0.2.9"}, "test-unblock", 100)
    branch_unblock = claim(db, "worker", 60, "live", "branch")
    assert branch_unblock["idempotency_key"] == "test-unblock"
    assert finish(db, branch_unblock, True)
    default = claim(db, "worker", 60, "live", "default")
    assert default["action_type"] == "BLOCK" and "firewall_target" not in json.loads(default["payload_json"])


def test_dry_run_is_not_reported_as_applied(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize(); entry_id = add_action(db)
    action = claim(db, "worker", 60, "dry_run")
    finish(db, action, True, simulated=True)
    with db.connect() as conn:
        row = conn.execute("SELECT desired_state,actual_state FROM blacklist_entries WHERE id=?", (entry_id,)).fetchone()
    assert tuple(row) == ("pending_block", "simulated")


def test_notification_is_separate_and_idempotent(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize(); add_action(db)
    action = claim(db, "worker", 60, "live")
    finish(db, action, True)
    enqueue_notification(db, action, "blocked")
    enqueue_notification(db, action, "blocked")
    with db.connect() as conn:
        actions = conn.execute("SELECT action_type,status FROM action_outbox ORDER BY created_at").fetchall()
    assert [(row["action_type"], row["status"]) for row in actions] == [
        ("BLOCK", "succeeded"), ("NOTIFY", "pending")
    ]


def test_vmware_playbook_notifies_terminal_results_once_and_ignores_skipped(tmp_path):
    from monitor.services.vmware_recovery import VMWARE_COMMAND_ERRORS

    db = Database(tmp_path / "test.db")
    db.initialize()
    rules = PlaybookEngine([{
        "id": "notify-vmware-recovery", "enabled": True,
        "trigger": "vmware_recovery_finished",
        "match": {"result": ["RESET_OK", "START_OK", "FAILED"]},
        "actions": [{"type": "notify", "reason": "auto recovery result"}],
    }])
    now = utc_now().isoformat()
    timeout = VMWARE_COMMAND_ERRORS["TIMEOUT"]
    triggers = {"manual": {"manual": True}, "scheduled": {"slot": now},
                "forced": {"manual": True, "hard_reset": True}}
    for action_id, success, result in [("reset", True, "RESET_OK"), ("start", True, "START_OK"),
                                       ("manual", False, timeout), ("scheduled", False, timeout),
                                       ("forced", False, timeout),
                                       ("failed", False, "private WinRM error"), ("skipped", True, "SKIPPED")]:
        with db.transaction() as conn:
            conn.execute(
                """INSERT INTO action_outbox(id,action_type,aggregate_type,aggregate_id,payload_json,
                idempotency_key,status,priority,max_attempts,available_at,created_at,updated_at)
                VALUES(?,'VMWARE_RESTART','vmware_recovery','vm-test',?,?,'pending',60,1,?,?,?)""",
                (action_id, json.dumps({"ip": "192.0.2.25", **triggers.get(action_id, {})}), action_id, now, now, now),
            )
        action = claim(db, "worker", 60)
        assert action["id"] == action_id
        assert finish(db, action, success, result, recovery_playbooks=rules)
        assert not finish(db, action, success, result, recovery_playbooks=rules)
    with db.connect() as conn:
        rows = conn.execute("SELECT aggregate_id,payload_json FROM action_outbox WHERE action_type='NOTIFY'").fetchall()
    assert {row["aggregate_id"] for row in rows} == {"reset", "start", "failed", *triggers}
    labels = {"manual": "手动恢复", "scheduled": "定时恢复", "forced": "手动强制重置"}
    for row in rows:
        payload = json.loads(row["payload_json"])
        assert payload["trigger"] == "vmware_recovery_finished"
        assert "192.0.2.25" in payload["content"]
        assert "private WinRM error" not in row["payload_json"]
        key = row["aggregate_id"]
        assert labels.get(key, "持续离线自动恢复") in payload["content"]
        if key in triggers:
            assert timeout in payload["content"]
        if key == "failed":
            assert "执行失败或结果待核对" in payload["content"]


def test_notification_delivery_is_audited(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize(); add_action(db)
    block = claim(db, "worker", 60, "live")
    finish(db, block, True); enqueue_notification(db, block, "blocked")
    notification = claim(db, "worker", 60, "live")
    finish(db, notification, False, "channel unavailable")
    with db.connect() as conn:
        row = conn.execute("SELECT status,error FROM notification_logs WHERE id=?", (notification["id"],)).fetchone()
    assert row["status"] == "retry"
    assert "unavailable" in row["error"]


def test_successful_notification_can_suppress_same_key(tmp_path):
    db = Database(tmp_path / "test.db"); db.initialize(); add_action(db)
    block = claim(db, "worker", 60, "live"); finish(db, block, True); enqueue_notification(db, block, "blocked")
    notification = claim(db, "worker", 60, "live"); finish(db, notification, True)
    assert notification_suppressed(db, block["aggregate_id"], 3600)
