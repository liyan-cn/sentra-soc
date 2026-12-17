from datetime import datetime, timezone

import pytest

from monitor.common.errors import ConfigError
from monitor.common.playbooks import PlaybookLoader
from monitor.domain.models import DecisionType, SecurityEvent
from monitor.domain.playbook_engine import PlaybookContext, PlaybookEngine
from monitor.infrastructure.database import Database
from monitor.services.event_service import EventService


def event(category="health-check", severity="low"):
    return SecurityEvent("DPTECH_WAF", "waf-1", "attack", datetime.now(timezone.utc),
                         "203.0.113.8", category=category, severity=severity, raw_line=category)


def playbook(enabled=True):
    return {"id": "close-health", "enabled": enabled, "priority": 10, "trigger": "review_created",
            "match": {"decision": "MANUAL_REVIEW", "source": "DPTECH_WAF",
                      "category_regex": "health", "severity": "low", "count_lte": 20},
            "actions": [{"type": "close_review", "reason": "known health check"}]}


def test_engine_matches_explicit_low_risk_playbook_only():
    engine = PlaybookEngine([playbook()])
    context = PlaybookContext("MANUAL_REVIEW", 10, "UNKNOWN")
    assert engine.match_event(event(), context)["playbook"]["id"] == "close-health"
    assert engine.match_event(event(severity="high"), context) is None
    assert engine.match_event(event(), PlaybookContext("MANUAL_REVIEW", 21)) is None


def test_chengdu_block_rule_keeps_events_and_requires_manual_review(tmp_path):
    db = Database(tmp_path / "regional-review.db")
    db.initialize()
    rule = {"id": "review-block-chengdu", "enabled": True, "trigger": "block_proposed",
            "match": {"location_city": ["成都", "Chengdu"]},
            "actions": [{"type": "require_review", "reason": "成都源 IP 转人工研判"}]}
    PlaybookLoader._validate([rule])
    with pytest.raises(ConfigError):
        PlaybookLoader._validate([{**rule, "match": {}}])
    worker = EventService(db, {"defaults": {"block_threshold": 1, "warn_threshold": 1}},
                          playbooks=[rule, playbook()])
    for location in ("中国/四川/成都市", "China/Sichuan/Chengdu City"):
        assert worker.submit(event(category=location), location).decision == DecisionType.MANUAL_REVIEW
    assert worker.submit(event(category="other-city"), "中国/四川/绵阳市").decision == DecisionType.BLOCK
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM review_cases WHERE status='open'").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM playbook_executions WHERE action_type='require_review'").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM action_outbox WHERE action_type='BLOCK'").fetchone()[0] == 1


def test_auto_close_is_audited_without_enqueuing_enforcement(tmp_path):
    db = Database(tmp_path / "playbook.db"); db.initialize()
    rules = {"defaults": {"window_seconds": 300, "warn_threshold": 1, "block_threshold": None}}
    decision = EventService(db, rules, playbooks=[playbook()], playbook_version="abc123").submit(event())
    assert decision.decision == DecisionType.MANUAL_REVIEW
    with db.connect() as conn:
        review = conn.execute("SELECT status,resolution FROM review_cases").fetchone()
        execution = conn.execute("SELECT playbook_id,status,playbook_version FROM playbook_executions").fetchone()
        audit = conn.execute("SELECT actor,action FROM audit_logs").fetchone()
        actions = conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0]
    assert tuple(review) == ("auto_closed", "known health check")
    assert tuple(execution) == ("close-health", "succeeded", "abc123")
    assert tuple(audit) == ("playbook:close-health", "auto_close")
    assert actions == 0


def test_loader_rejects_match_all_auto_close(tmp_path):
    config = tmp_path / "config"; config.mkdir()
    path = config / "playbooks.yaml"
    path.write_text("playbooks: [{id: unsafe, enabled: true, match: {}, actions: [{type: close_review, reason: x}]}]", encoding="utf-8")

    class Settings:
        config_path = config / "base.yaml"
        def section(self, _name): return {"file": "./config/playbooks.yaml"}

    with pytest.raises(ConfigError):
        PlaybookLoader(Settings()).load()


def test_whitelist_playbook_keeps_event_and_closes_only_whitelisted_alert(tmp_path):
    from monitor.api.app import create_app
    from monitor.common.config import Settings
    from monitor.domain.models import utc_now

    db = Database(tmp_path / "whitelist.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "playbook-test-token"}}, tmp_path / "config/base.yaml")
    loader = PlaybookLoader(settings, database=db)
    rules = {"defaults": {"warn_threshold": 1, "block_threshold": 1}}
    worker = EventService(db, rules, playbooks=loader.load(), playbook_version=loader.version)
    with db.transaction() as conn:
        conn.execute("INSERT INTO whitelist_entries(network,reason,created_at) VALUES(?,?,?)",
                     ("203.0.113.8/32", "trusted source", utc_now().isoformat()))
    trusted = event(category="whitelisted")
    assert worker.submit(trusted, "known").decision == DecisionType.OBSERVE
    assert worker.submit(trusted, "known") is None
    outside = event(category="outside")
    outside.src_ip = "203.0.113.9"
    observing = EventService(db, rules, playbooks=loader.playbooks, observation_only=True)
    assert observing.submit(outside, "known").decision == DecisionType.OBSERVE
    assert observing.submit(event(category="observing"), "known").decision == DecisionType.OBSERVE
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 3
        alerts = dict(conn.execute("SELECT title,status FROM soc_alerts"))
        assert alerts == {"whitelisted": "closed", "outside": "open", "observing": "open"}
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM review_cases").fetchone()[0] == 0
        assert tuple(conn.execute("SELECT action_type,status FROM playbook_executions").fetchone()) == ("close_alert", "succeeded")
        assert conn.execute("SELECT target_type FROM audit_logs").fetchone()[0] == "alert"
    response = create_app(settings, db).test_client().post(
        "/api/v1/playbooks/replay", headers={"Authorization": "Bearer playbook-test-token"},
        json={"id": "close-whitelisted-source-alert"})
    assert response.json["data"]["matched"] == 1


def test_security_notification_playbooks_keep_event_and_alert_and_queue_once(tmp_path):
    import json
    from monitor.api.app import create_app
    from monitor.common.config import Settings
    from monitor.workers.action_worker import claim, finish

    db = Database(tmp_path / "notification.db")
    db.initialize()
    event_rule = {"id": "test-event", "enabled": True, "trigger": "event_received",
                  "match": {"severity": ["high"]}, "actions": [{"type": "notify", "reason": "event rule"}]}
    alert_rule = {**event_rule, "id": "test-alert", "trigger": "alert_created",
                  "actions": [{"type": "notify", "reason": "alert rule"}]}
    PlaybookLoader._validate([event_rule, alert_rule])
    worker = EventService(db, {}, playbooks=[event_rule, alert_rule])
    item = event(category="high-risk", severity="high")
    assert worker.submit(item).decision == DecisionType.OBSERVE
    assert worker.submit(item) is None
    assert worker.submit(event(category="low-risk")).decision == DecisionType.OBSERVE
    action = claim(db, "fake-notifier", 60)
    assert action["action_type"] == "NOTIFY"
    payload = json.loads(action["payload_json"])
    assert payload["playbook_id"] == "test-alert" and "alert rule" in payload["content"]
    assert claim(db, "fake-notifier", 60) is None
    assert finish(db, action, True)
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM soc_alerts WHERE status='open'").fetchone()[0] == 2
        assert conn.execute("SELECT status FROM notification_logs").fetchone()[0] == "succeeded"
    settings = Settings({"api": {"admin_token": "notification-test"}}, tmp_path / "config/base.yaml")
    reply = create_app(settings, db).test_client().post(
        "/api/v1/playbooks/replay", headers={"Authorization": "Bearer notification-test"},
        json={"definition": alert_rule})
    assert reply.json["data"]["matched"] == 1
    assert claim(db, "fake-notifier", 60) is None


def test_log_fields_match_identically_in_ingestion_and_replay(tmp_path):
    import json
    from monitor.api.app import create_app
    from monitor.common.config import Settings

    db = Database(tmp_path / "log-fields.db")
    db.initialize()
    sample = event(category="WEB攻击,漏洞利用", severity="high")
    sample.dst_ip = "192.0.2.10"
    sample.attributes["vendor_fields"] = {"action": "DENY", "dstPort": 443}
    filters = [
        {"field": "device_id", "op": "eq", "value": "waf-1"},
        {"field": "dst_ip", "op": "cidr", "value": "192.0.2.0/24"},
        {"field": "category", "op": "contains", "value": "漏洞利用"},
        {"field": "attributes.vendor_fields.action", "op": "in", "value": ["deny", "blocked"]},
        {"field": "attributes.vendor_fields.dstPort", "op": "gte", "value": 443},
        {"field": "attributes.time_validation.status", "op": "eq", "value": "consistent"},
        {"field": "received_at", "op": "eq", "value": sample.received_at.isoformat()},
        {"field": "rule_id", "op": "eq", "value": "DPTECH_WAF"},
    ]
    definition = {"id": "attack-test", "enabled": True, "trigger": "event_received",
                  "notification_group": "device_decision", "match": {"filters": filters},
                  "actions": [{"type": "notify", "reason": "Web attack"}]}
    PlaybookLoader._validate([definition])
    settings = Settings({"api": {"admin_token": "notification-test"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    headers = {"Authorization": "Bearer notification-test"}
    assert any(item["field"] == "dst_ip" for item in
               client.get("/api/v1/playbooks/fields", headers=headers).json["data"]["fields"])
    assert client.put("/api/v1/playbooks/attack-test", headers=headers,
                      json={"definition": definition}).status_code == 200
    worker = EventService(db, {"defaults": {"warn_threshold": 1}}, playbooks=[definition])
    assert worker.submit(sample).decision == DecisionType.MANUAL_REVIEW
    worker.submit(event(category="no destination"))
    replay = client.post("/api/v1/playbooks/replay", headers=headers,
                         json={"definition": definition}).json["data"]
    assert replay["matched"] == 1 and replay["samples"][0]["dst_ip"] == sample.dst_ip
    with db.connect() as conn:
        rows = conn.execute("SELECT payload_json FROM action_outbox WHERE action_type='NOTIFY'").fetchall()
    assert len(rows) == 1
    assert json.loads(rows[0][0])["dedup_key"] == 'security:device_decision:["attack-test", "waf-1", "MANUAL_REVIEW"]'


@pytest.mark.parametrize("field,op,value", [
    ("dst_ip", "cidr", "192.0.2.0/not-a-prefix"),
    ("missing_operand", "eq", "bad"),
    ("window_count", "gte", "1"),
    ("occurred_at", "lte", "2026-12-03T00:00:00"),
    ("attributes.*", "exists", True),
])
def test_reject_malformed_log_conditions(field, op, value):
    definition = playbook()
    definition["match"] = {"filters": [{"field": field, "op": op, "value": value}]}
    with pytest.raises(ConfigError, match="第 1 条日志条件无效"):
        PlaybookLoader._validate([definition])

def test_pair_playbook(tmp_path):
    db = Database(tmp_path / "pair.db")
    db.initialize()
    rule = {"id":"close-whitelisted-source-alert","name":"内网／保留地址与有效白名单双向访问自动关闭","enabled":True,"priority":100,"trigger":"internal_whitelist_alert","match":{},"actions":[{"type":"close_alert","reason":"一端为内网或保留地址，另一端命中有效白名单"}]}
    worker = EventService(db, {"defaults": {"warn_threshold": 500, "block_threshold": 600}}, playbooks=[rule])
    with db.transaction() as conn:
        conn.execute("INSERT INTO whitelist_entries(network,reason,created_at) VALUES(?,?,?)",
                     ("8.8.8.8/32", "trusted", datetime.now(timezone.utc).isoformat()))
    for i, (src, dst, expected) in enumerate([
        ("10.1.1.1", "8.8.8.8", "closed"), ("8.8.8.8", "10.1.1.1", "closed"),
        ("8.8.8.8", "1.1.1.1", "open"), ("8.8.8.8", None, "open")]):
        item = event(category=str(i))
        item.src_ip, item.dst_ip = src, dst
        worker.submit(item)
        with db.connect() as conn:
            assert conn.execute("SELECT status FROM soc_alerts WHERE event_id=?", (item.id,)).fetchone()[0] == expected


def direct_block():
    return {"id":"block-test","enabled":True,"trigger":"event_block",
            "match":{"count_gte":2,"exclude_cities":["成都","Chengdu"]},
            "actions":[{"type":"BLOCK","duration_minutes":1440,"reason":"high volume"}]}


def test_web_block_threshold_and_dedup(tmp_path):
    import json
    db = Database(tmp_path / "direct.db")
    db.initialize()
    rule = direct_block()
    PlaybookLoader._validate([rule])
    svc = EventService(db, {}, playbooks=[rule])
    for i in range(3):
        e = event(str(i))
        e.src_ip = "8.8.4.4"
        d = svc.submit(e, "中国/广东/广州")
        assert d.decision == (DecisionType.OBSERVE if i == 0 else DecisionType.BLOCK)
    with db.connect() as conn:
        tasks = conn.execute("SELECT payload_json FROM action_outbox WHERE action_type='BLOCK'").fetchall()
        assert len(tasks) == 1
        assert json.loads(tasks[0][0])["minutes"] == 1440
        assert conn.execute("SELECT count(*) FROM playbook_executions WHERE action_type='BLOCK'").fetchone()[0] == 2


@pytest.mark.parametrize("ip,location", [("10.1.2.3","中国/广东/广州"),("8.8.4.4","中国/四川/成都市"),
    ("8.8.4.4","China/Sichuan/CHENGDU"),("8.8.4.4","UNKNOWN"),("8.8.4.4","中国/四川")])
def test_direct_exclusions(ip,location):
    e = event()
    e.src_ip = ip
    assert not PlaybookEngine([direct_block()]).match_event(e,PlaybookContext("OBSERVE",200,location),"event_block")


def test_block_invalid_config():
    for n in (0,True,525601,"60"):
        rule = direct_block()
        rule["actions"][0]["duration_minutes"] = n
        with pytest.raises(ConfigError):
            PlaybookLoader._validate([rule])


def test_rolling_180_seconds_block(tmp_path):
    from datetime import timedelta
    from monitor.repositories.event_repository import EventRepository
    db = Database(tmp_path / "rolling.db")
    db.initialize()
    rule = direct_block()
    rule["match"].update(window_seconds=180, count_gte=500)
    rule["actions"][0]["description"] = "SOC_AUTO_180s_500"
    PlaybookLoader._validate([rule])
    svc = EventService(db, {"defaults":{"window_seconds":300,"block_threshold":30,"playbook_only":True}}, playbooks=[rule])
    now = datetime.now(timezone.utc)
    def sample(i, age, source="DPTECH_WAF"):
        return SecurityEvent(source,"test","attack",now-timedelta(seconds=age),"8.8.4.4",raw_line=str(i))
    with db.transaction() as conn:
        for i in range(498):
            EventRepository.insert(conn,sample(i,179))
        EventRepository.insert(conn,sample(501,180))
        EventRepository.insert(conn,sample(502,-1))
        EventRepository.insert(conn,sample(503,1,"OTHER"))
    assert svc.submit(sample(499,0),"中国/广东/广州").decision == DecisionType.MANUAL_REVIEW
    result = svc.submit(sample(500,0),"中国/广东/广州")
    assert result.decision == DecisionType.BLOCK and result.window_count == 500
    with db.connect() as conn:
        tasks = conn.execute("select payload_json from action_outbox where action_type='BLOCK'").fetchall()
        assert len(tasks) == 1 and 'SOC_AUTO_180s_500' in tasks[0][0]
    for bad in (0, -1, True, 86401, "180"):
        rule["match"]["window_seconds"] = bad
        with pytest.raises(ConfigError):
            PlaybookLoader._validate([rule])


def test_playbook_only_guard_and_remarks(tmp_path):
    db = Database(tmp_path / "old.db")
    db.initialize()
    for i, policies in enumerate([[],[{"id":"legacy","decision":"BLOCK"}]]):
        svc = EventService(db, {"defaults":{"playbook_only":True,"block_threshold":1},"policies":policies})
        ev = event(str(i))
        ev.src_ip = "8.8.4.4"
        assert svc.submit(ev,"中国/广东/广州").decision != DecisionType.BLOCK
    for text in ["", "A"*64,"bad;value","bad name",True,"中文"]:
        rule = direct_block()
        rule["actions"][0]["description"]=text
        with pytest.raises(ConfigError):
            PlaybookLoader._validate([rule])
