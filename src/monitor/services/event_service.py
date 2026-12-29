from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import timedelta

from monitor.common.firewall_sync import DEFAULT_SYNC_TARGET, FIREWALL_ACTIONS, selected_enforcement_target_id
from monitor.domain.models import DecisionType, PolicyDecision, SecurityEvent, utc_now
from monitor.domain.policy_engine import EvaluationContext, PolicyEngine
from monitor.domain.playbook_engine import PlaybookContext, PlaybookEngine
from monitor.repositories.event_repository import EventRepository
from monitor.services.notification_templates import payload as notification_payload, readable_time
from monitor.services.review_controls import review_gate
from monitor.services.whitelist_service import find_whitelist_match, internal_whitelist_pair


class EventService:
    def __init__(self, database, rules: dict, local_region: str = "", playbooks: list[dict] | None = None,
                 playbook_version: str = "", observation_only: bool = False):
        self.db = database
        self.rules = rules
        self.playbook_only = rules.get("defaults", {}).get("playbook_only") is True
        self.local_region = local_region
        self.policy_engine = PolicyEngine(rules.get("policies", [])) if rules.get("policies") else None
        self.playbook_engine = PlaybookEngine(playbooks or [])
        self.playbook_version = playbook_version or "unversioned"
        self.observation_only = observation_only
        self.collector_input = None

    def submit(self, event: SecurityEvent, location: str = "UNKNOWN", threat: dict | None = None) -> PolicyDecision | None:
        ipaddress.ip_address(event.src_ip)
        rule = self.rules.get(event.source, self.rules.get("defaults", {}))
        window = int(rule.get("window_seconds", 300))
        since = (event.occurred_at - timedelta(seconds=window)).isoformat()
        now = utc_now()
        with self.db.transaction(immediate=True) as conn:
            observation_only = self.observation_only
            if self.collector_input is not None:
                # Check inside the same transaction as policy evaluation so a
                # demotion applies even to a batch that was already in flight.
                from monitor.common.log_inputs import disabled_log_device, input_settings, observes_only
                overrides = input_settings(conn)
                observation_only = (disabled_log_device(overrides, event.device_id)
                                    or observes_only(self.collector_input, overrides))
            if not EventRepository.insert(conn, event):
                return None
            if event.attributes.get("multiple_sources") and event.attributes.get("format") == "ATK/FIREWALLATCK":
                # The aggregate has no per-source hit counts. Never target the first IP for the group.
                decision = PolicyDecision(event.id, DecisionType.OBSERVE, "aggregate-attack",
                                          "multiple sources in one firewall alert", 1, location)
                EventRepository.save_decision(conn, decision)
                return decision
            whitelist = find_whitelist_match(conn, event.src_ip, now.isoformat())
            pair = None
            if not observation_only and any(
                    p.get("trigger") == "internal_whitelist_alert" for p in self.playbook_engine.playbooks):
                pair = internal_whitelist_pair(conn, event.src_ip, event.dst_ip, now.isoformat())
            if whitelist:
                rule_id = "observation-mode" if observation_only else f"whitelist:{whitelist['id']}"
                decision = PolicyDecision(
                    event.id, DecisionType.OBSERVE, rule_id,
                    f"matched {whitelist['network']}: {whitelist['reason'] or 'no reason'}", 1, location,
                )
                EventRepository.save_decision(conn, decision)
                if not observation_only:
                    automation = self.playbook_engine.match_event(
                        event, PlaybookContext(decision.decision.value, 1, location,
                                               tuple((threat or {}).get("tags", [])),
                                               int((threat or {}).get("confidence", 0)), decision.rule_id),
                        "whitelist_alert_created")
                    if pair:
                        self._close_pair(conn, event, decision, threat, pair, now.isoformat())
                    elif automation:
                        self._close_whitelist_alert(conn, event, automation, whitelist, now.isoformat())
                return decision
            count = EventRepository.window_count(conn, event, since)
            if observation_only:
                decision = PolicyDecision(event.id, DecisionType.OBSERVE, "observation-mode",
                                          "device is in observation mode; automated actions suppressed",
                                          count, location)
                EventRepository.save_decision(conn, decision)
                return decision
            decision = self._decide(event, rule, count, location, threat or {})
            direct = None
            if not pair and any(p.get("trigger") == "event_block" for p in self.playbook_engine.playbooks):
                direct = self.playbook_engine.match_event(event, PlaybookContext(
                    decision.decision.value, count, location, tuple((threat or {}).get("tags", [])),
                    int((threat or {}).get("confidence", 0)), decision.rule_id), "event_block",
                    counter=lambda seconds: EventRepository.rolling_count(
                        conn, event.src_ip, event.source, event.occurred_at, seconds,
                        conn.execute("SELECT rowid FROM security_events WHERE id=?", (event.id,)).fetchone()[0]))
                if direct and self.playbook_only:
                    seconds = direct["playbook"]["match"].get("window_seconds",window)
                    if not 0 <= (now - event.occurred_at).total_seconds() < seconds:
                        direct = None
                if direct:
                    count = direct.get("window_count", count)
                    action = direct["action"]
                    decision = PolicyDecision(event.id, DecisionType.BLOCK, "playbook:" + direct["playbook"]["id"],
                                              action["reason"], count, location, action["duration_minutes"])
            review_guard = None
            if decision.decision == DecisionType.BLOCK:
                review_guard = self.playbook_engine.match_block_city(location)
                if review_guard:
                    playbook = review_guard["playbook"]
                    reason = review_guard["action"]["reason"]
                    decision = PolicyDecision(event.id, DecisionType.MANUAL_REVIEW,
                                              "playbook:" + playbook["id"], reason, count, location)
            EventRepository.save_decision(conn, decision)
            if pair and decision.decision != DecisionType.IGNORE:
                self._close_pair(conn, event, decision, threat, pair, now.isoformat())
            self._queue_event_notification(conn, event, decision, threat or {})
            if decision.decision == DecisionType.BLOCK:
                if direct:
                    existing = conn.execute("""SELECT 1 FROM blacklist_entries WHERE ip=? AND
                        (desired_state='pending_unblock' OR (desired_state IN ('pending_block','blocked')
                        AND desired_expires_at>?))""", (event.src_ip,now.isoformat())).fetchone()
                    conn.execute("""INSERT INTO playbook_executions
                        (id,playbook_id,playbook_version,event_id,action_type,status,reason,details_json,created_at)
                        VALUES(?,?,?,?,'BLOCK',?,?,?,?)""",
                        (str(uuid.uuid4()),direct["playbook"]["id"],self.playbook_version,event.id,
                         "skipped" if existing else "queued",decision.reason,
                         json.dumps({"ip":event.src_ip,"minutes":decision.block_minutes,"count":count,"description":direct["action"].get("description","SOC_playbook")}),now.isoformat()))
                    if existing:
                        return decision
                expires = now + timedelta(minutes=decision.block_minutes)
                blacklist_id = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO blacklist_entries
                    (id,ip,desired_state,actual_state,first_seen_at,last_seen_at,desired_expires_at,
                     hit_count,category,source,location)
                    VALUES(?,?,'pending_block','unknown',?,?,?,?,?,?,?)
                    ON CONFLICT(ip) DO UPDATE SET
                      desired_state='pending_block', last_seen_at=excluded.last_seen_at,
                      desired_expires_at=MAX(blacklist_entries.desired_expires_at,excluded.desired_expires_at),
                      hit_count=blacklist_entries.hit_count+excluded.hit_count,
                      category=excluded.category,source=excluded.source,location=excluded.location,
                      version=blacklist_entries.version+1""",
                    (blacklist_id, event.src_ip, now.isoformat(), now.isoformat(), expires.isoformat(),
                     count, event.category, event.source, location),
                )
                row = conn.execute("SELECT id,version FROM blacklist_entries WHERE ip=?", (event.src_ip,)).fetchone()
                action_payload = {"ip": event.src_ip, "minutes": decision.block_minutes, "category": event.category,
                               **({"playbook_id":direct["playbook"]["id"],"description":direct["action"].get("description","SOC_playbook"),"block_rule":direct["playbook"]} if direct else {})}
                sync = self.playbook_engine.match_event(event, PlaybookContext(
                    decision.decision.value, count, location), "block_decided")
                if sync:
                    action_payload.update(firewall_playbook_id=sync["playbook"]["id"],
                                          firewall_playbook_expires_at=expires.isoformat(), source=event.source)
                self._enqueue(conn, "BLOCK", "blacklist", row["id"],
                              action_payload,
                              f"block:{row['id']}:{row['version']}", 100)
            elif decision.decision == DecisionType.MANUAL_REVIEW:
                dedup = f"{event.src_ip}:{event.source}:{event.category}"
                skip, escalation = review_gate(conn, dedup, event.severity, count, now)
                if skip:
                    return decision
                review_id = str(uuid.uuid4())
                automation = None if review_guard or escalation else self.playbook_engine.match_event(event, PlaybookContext(
                    decision.decision.value, count, location,
                    tuple((threat or {}).get("tags", [])), int((threat or {}).get("confidence", 0)),
                    decision.rule_id,
                ))
                review_status = "auto_closed" if automation else "open"
                resolution = automation["action"]["reason"] if automation else None
                closed_at = now.isoformat() if automation else None
                conn.execute(
                    """INSERT INTO review_cases
                    (id,dedup_key,event_id,ip,category,source,status,count,reason,resolution,created_at,updated_at,closed_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(dedup_key) WHERE status IN ('open','claimed') DO UPDATE SET
                      event_id=CASE WHEN EXISTS(SELECT 1 FROM security_events WHERE id=review_cases.event_id)
                                    THEN review_cases.event_id ELSE excluded.event_id END,
                      count=excluded.count,updated_at=excluded.updated_at,
                      reason=CASE WHEN review_cases.reason LIKE '观察升级 · %' THEN review_cases.reason
                                  ELSE excluded.reason END""",
                    (review_id, dedup, event.id, event.src_ip, event.category, event.source, review_status,
                     count, escalation or decision.reason, resolution, now.isoformat(), now.isoformat(), closed_at),
                )
                if review_guard:
                    case = conn.execute("""SELECT id FROM review_cases WHERE dedup_key=?
                        AND status IN ('open','claimed')""", (dedup,)).fetchone()
                    conn.execute("""INSERT INTO playbook_executions
                        (id,playbook_id,playbook_version,event_id,review_id,action_type,status,reason,details_json,created_at)
                        VALUES(?,?,?,?,?,'require_review','succeeded',?,?,?)""",
                        (str(uuid.uuid4()), review_guard["playbook"]["id"], self.playbook_version, event.id,
                         case["id"], decision.reason, json.dumps({"location": location}, ensure_ascii=False),
                         now.isoformat()))
                if automation:
                    playbook = automation["playbook"]
                    conn.execute(
                        """INSERT INTO playbook_executions
                        (id,playbook_id,playbook_version,event_id,review_id,action_type,status,reason,details_json,created_at)
                        VALUES(?,?,?,?,?,'close_review','succeeded',?,?,?)""",
                        (str(uuid.uuid4()), str(playbook["id"]), self.playbook_version, event.id, review_id,
                         resolution, json.dumps({"count": count, "location": location}, ensure_ascii=False),
                         now.isoformat()),
                    )
                    conn.execute(
                        """INSERT INTO audit_logs(actor,action,target_type,target_id,reason,after_json,source_ip,created_at)
                        VALUES(?,?,?,?,?,?,?,?)""",
                        (f"playbook:{playbook['id']}", "auto_close", "review", review_id, resolution,
                         json.dumps({"status": "auto_closed"}, ensure_ascii=False), "system", now.isoformat()),
                    )
            return decision

    def _queue_event_notification(self, conn, event, decision, threat):
        context = PlaybookContext(decision.decision.value, decision.window_count, decision.location,
                                  tuple(threat.get("tags", [])), int(threat.get("confidence", 0)), decision.rule_id)
        match = None
        if decision.decision != DecisionType.IGNORE:
            match = self.playbook_engine.match_event(event, context, "alert_created")
        if not match:
            match = self.playbook_engine.match_event(event, context, "event_received")
        if not match and decision.decision != DecisionType.NOTIFY:
            return
        playbook = match["playbook"] if match else {}
        trigger = playbook.get("trigger")
        kind = "security_alert" if trigger == "alert_created" else "security_event"
        reason = match["action"]["reason"] if match else decision.reason
        values = {"source": event.source[:80], "device_id": event.device_id, "category": event.category[:120],
                  "severity": event.severity, "decision": decision.decision.value, "src_ip": event.src_ip,
                  "dst_ip": event.dst_ip or "--", "reason": reason[:160], "location": decision.location,
                  "occurred_at": readable_time(event.occurred_at), "received_at": readable_time(event.received_at)}
        dedup = f"security:{playbook.get('id', decision.rule_id)}:{event.source}:{event.src_ip}:{event.category}"
        if playbook.get("notification_group") == "device_decision":
            group = json.dumps([playbook["id"], event.device_id, decision.decision.value], ensure_ascii=False)
            dedup = f"security:device_decision:{group}"
        payload = {**notification_payload(kind, values), "dedup_key": dedup,
                   "playbook_id": playbook.get("id"), "trigger": trigger}
        self._enqueue(conn, "NOTIFY", "playbook_notification" if match else "policy_notification",
                      event.id, payload, f"event-notify:{event.id}", 40)

    def _close_pair(self, conn, event, decision, threat, pair, timestamp):
        context = PlaybookContext(decision.decision.value, decision.window_count, decision.location,
                                  tuple((threat or {}).get("tags", [])),
                                  int((threat or {}).get("confidence", 0)), decision.rule_id)
        hit = self.playbook_engine.match_event(event, context, "internal_whitelist_alert")
        if hit:
            self._close_whitelist_alert(conn, event, hit, pair, timestamp)

    def _close_whitelist_alert(self, conn, event, automation, whitelist, timestamp):
        playbook_id = automation["playbook"]["id"]
        actor = f"playbook:{playbook_id}"
        reason = automation["action"]["reason"]
        alert_id = f"alert-{event.id}"
        closed = conn.execute(
            """UPDATE soc_alerts SET status='closed',assignee=?,resolution=?,updated_at=?
               WHERE id=? AND status='open'""", (actor, reason, timestamp, alert_id),
        )
        if not closed.rowcount:
            return
        details = {"alert_id": alert_id, "whitelist_id": whitelist["id"], "network": whitelist["network"],
                   "status": "closed"}
        encoded = json.dumps(details, ensure_ascii=False)
        conn.execute(
            """INSERT INTO playbook_executions
               (id,playbook_id,playbook_version,event_id,action_type,status,reason,details_json,created_at)
               VALUES(?,?,?,?,'close_alert','succeeded',?,?,?)""",
            (str(uuid.uuid4()), playbook_id, self.playbook_version, event.id, reason, encoded, timestamp),
        )
        conn.execute(
            """INSERT INTO audit_logs(actor,action,target_type,target_id,reason,after_json,source_ip,created_at)
               VALUES(?,'auto_close','alert',?,?,?,'system',?)""",
            (actor, alert_id, reason, encoded, timestamp),
        )

    def _decide(self, event, rule, count, location, threat=None) -> PolicyDecision:
        if self.policy_engine:
            threat = threat or {}
            decision = self.policy_engine.evaluate(event, EvaluationContext(
                count, location, tuple(threat.get("tags", [])), int(threat.get("confidence", 0))))
            if self.playbook_only and decision.decision == DecisionType.BLOCK:
                return PolicyDecision(event.id, DecisionType.MANUAL_REVIEW, decision.rule_id,
                                      "自动封禁仅由剧本执行",count,location)
            if decision.decision == DecisionType.BLOCK and decision.block_minutes <= 0:
                decision.block_minutes = int(rule.get("block_minutes", self.rules.get("defaults", {}).get("block_minutes", 10000)))
            return decision
        block = None if self.playbook_only else rule.get("block_threshold")
        warn = int(rule.get("warn_threshold", 50))
        is_local = bool(self.local_region) and location != "UNKNOWN" and self.local_region in location
        if block is not None and count >= int(block) and not is_local and location != "UNKNOWN":
            return PolicyDecision(event.id, DecisionType.BLOCK, event.source,
                                  f"count {count} reached block threshold {block}", count, location,
                                  int(rule.get("block_minutes", self.rules.get("defaults", {}).get("block_minutes", 10000))))
        if count >= warn:
            reason = "local region requires review" if is_local else "location unknown or warning threshold reached"
            return PolicyDecision(event.id, DecisionType.MANUAL_REVIEW, event.source, reason, count, location)
        return PolicyDecision(event.id, DecisionType.OBSERVE, event.source, "below threshold", count, location)

    @staticmethod
    def _enqueue(conn, action_type, aggregate_type, aggregate_id, payload, key, priority=0):
        now = utc_now().isoformat()
        if action_type in FIREWALL_ACTIONS and aggregate_type == "blacklist":
            entry = conn.execute("""SELECT actual_firewall_target,actual_state,confirmed_expires_at
                FROM blacklist_entries WHERE id=?""", (aggregate_id,)).fetchone()
            target_id = selected_enforcement_target_id(conn)
            if entry and (action_type == "UNBLOCK" or (entry["confirmed_expires_at"] or "") > now):
                if entry["actual_firewall_target"] is not None or entry["actual_state"] == "blocked":
                    target_id = entry["actual_firewall_target"] or DEFAULT_SYNC_TARGET
            payload = {**payload, "firewall_target": target_id}
        conn.execute(
            """INSERT OR IGNORE INTO action_outbox
            (id,action_type,aggregate_type,aggregate_id,payload_json,idempotency_key,status,priority,available_at,created_at,updated_at)
            VALUES(?,?,?,?,?,?,'pending',?,?,?,?)""",
            (str(uuid.uuid4()), action_type, aggregate_type, aggregate_id,
             json.dumps(payload, ensure_ascii=False), key, priority, now, now, now),
        )
