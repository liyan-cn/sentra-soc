from datetime import timedelta
from itertools import count

import pytest

from monitor.api.app import create_app
from monitor.api.auth import Identity, TokenAuthenticator
from monitor.common.config import Settings
from monitor.domain.models import DecisionType, SecurityEvent, utc_now
from monitor.infrastructure.database import Database
from monitor.services.event_service import EventService


@pytest.fixture
def queue(tmp_path):
    db = Database(tmp_path / "queue.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "review-test-token"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = "Bearer review-test-token"
    seq = count()
    rules = {"defaults": {"warn_threshold": 1, "window_seconds": 300, "playbook_only": True}}

    def submit(source="WAF", category="scan", severity="medium", block=False):
        direct = {"id": "volume", "enabled": True, "trigger": "event_block",
                  "match": {"count_gte": 3, "window_seconds": 60, "exclude_cities": ["成都"]},
                  "actions": [{"type": "BLOCK", "duration_minutes": 1440, "reason": "volume"}]}
        svc = EventService(db, rules, playbooks=[direct] if block else [])
        event = SecurityEvent(source, "device", "attack", utc_now(), "8.8.4.4",
                              category=category, severity=severity, raw_line=str(next(seq)))
        return svc.submit(event, "中国/广东/广州").decision

    def rows(status="pending"):
        return client.get("/api/v1/reviews?status=" + status).json["data"]

    submit()
    endpoint = "/api/v1/reviews/" + rows()[0]["id"] + "/"

    def act(operation, **args):
        return client.post(endpoint + operation, json={"reason": "verified", **args})

    return db, submit, rows, act


@pytest.mark.parametrize("hours", [1, 24, 168])
def test_ignore_scope_and_expiry(queue, monkeypatch, hours):
    db, submit, rows, act = queue
    assert act("ignore", hours=2).status_code == 400
    assert act("ignore", hours=hours).status_code == 200
    assert not rows() and rows("ignored")[0]["control_active"]
    assert act("approve").status_code == 409
    submit()
    assert not rows()
    submit(category="other")
    submit(source="IPS")
    assert len(rows()) == 2
    future = utc_now() + timedelta(hours=hours, seconds=1)
    monkeypatch.setattr("monitor.services.event_service.utc_now", lambda: future)
    submit()
    assert len(rows()) == 3
    assert not rows("ignored")
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 5
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='ignore'").fetchone()[0] == 1


@pytest.mark.parametrize("operation", ["ignore", "watch"])
def test_controls_do_not_override_direct_block_playbooks(queue, operation):
    db, submit, rows, act = queue
    assert act(operation, hours=1, watch_count=10).status_code == 200
    assert submit(block=True) == DecisionType.MANUAL_REVIEW
    assert not rows()
    assert submit(block=True) == DecisionType.BLOCK
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox WHERE action_type='BLOCK'").fetchone()[0] == 1


@pytest.mark.parametrize("severity,threshold", [("medium", 3), ("high", 20)])
def test_watch_escalates_once_and_preserves_reason(queue, severity, threshold):
    db, submit, rows, act = queue
    assert act("watch", watch_count=1).status_code == 400
    assert act("watch", watch_count=threshold).status_code == 200
    submit()
    assert not rows() and rows("watching")[0]["watch_count"] == threshold
    submit(severity=severity)
    submit()
    assert len(rows()) == 1 and rows()[0]["reason"].startswith("观察升级")
    assert len(rows("escalated")) == 1
    assert not rows("watching")
    assert act("resume").status_code == 409


def test_resume_and_one_time_rejection(queue):
    db, submit, rows, act = queue
    assert act("ignore", hours=1).status_code == 200
    assert act("resume").status_code == 200
    assert not rows("ignored")
    submit()
    assert len(rows()) == 1


def test_reject_does_not_suppress_or_enforce(queue):
    db, submit, rows, act = queue
    assert act("reject").status_code == 200
    submit()
    assert len(rows()) == len(rows("rejected")) == 1
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0


def test_whitelist_only_exact_source_and_operator(queue, monkeypatch):
    db, submit, rows, act = queue
    with monkeypatch.context() as patch:
        patch.setattr(TokenAuthenticator, "authenticate", lambda *args: Identity("id", "test", "reviewer"))
        assert act("whitelist", confirm_ip="8.8.4.4").status_code == 403
    assert act("whitelist", confirm_ip="8.8.4.5").status_code == 409
    assert len(rows()) == 1
    assert act("whitelist", confirm_ip="8.8.4.4").json["data"]["network"] == "8.8.4.4/32"
    assert not rows()
    assert submit(source="IPS") == DecisionType.OBSERVE
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action IN ('create','whitelist')").fetchone()[0] == 2


def test_whitelist_refuses_active_blacklist(queue):
    db, submit, rows, act = queue
    with db.transaction() as c:
        c.execute("""INSERT INTO firewall_list_entries(id,list_type,ip,direction,synced_at)
                   VALUES('test','blacklist','8.8.4.4','src',?)""", (utc_now().isoformat(),))
    assert act("whitelist", confirm_ip="8.8.4.4").status_code == 409
    assert len(rows()) == 1


def test_approve_queues_only_once(queue):
    db, submit, rows, act = queue
    assert act("approve").status_code == 200
    assert act("approve").status_code == 409
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox WHERE action_type='BLOCK'").fetchone()[0] == 1
