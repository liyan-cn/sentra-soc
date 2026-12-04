from __future__ import annotations

import json
import logging
import os
import socket
import uuid
from datetime import timedelta

from monitor.common.firewall_sync import (
    DEFAULT_SYNC_TARGET, enforcement_config, selected_enforcement_target_id, sync_password,
)
from monitor.common.logging import configure_logging
from monitor.common.playbooks import PlaybookLoader
from monitor.domain.models import utc_now
from monitor.domain.playbook_engine import PlaybookEngine, RECOVERY_RESULTS
from monitor.plugins.builtins import create_registry
from monitor.infrastructure.notification_settings import DisabledNotifier, database_notifier
from monitor.services.offline_reminders import daily_reminder_notification, duration_reminder_skip_reason
from monitor.services.notification_templates import payload as notification_payload, readable_time, render_delivery
from monitor.services.vmware_recovery import recovery_command, restart
from monitor.services.event_service import EventService
from .runtime import build_runtime, heartbeat, install_shutdown_handlers


def claim(db, worker_id: str, lease_seconds: int, firewall_mode: str = "disabled",
          firewall_target: str = DEFAULT_SYNC_TARGET):
    now = utc_now()
    locked_until = now + timedelta(seconds=lease_seconds)
    with db.transaction(immediate=True) as conn:
        # A worker can exit after claiming work. Requeue expired leases in bounded
        # batches; a completed action cannot be overwritten by its former owner.
        expired=conn.execute("""SELECT id,attempts,max_attempts FROM action_outbox
            WHERE status='running' AND locked_until IS NOT NULL AND locked_until<? LIMIT 50""",
            (now.isoformat(),)).fetchall()
        for item in expired:
            exhausted=int(item['attempts'])>=int(item['max_attempts'])
            conn.execute("""UPDATE action_outbox SET status=?,locked_by=NULL,locked_until=NULL,
                available_at=?,updated_at=?,last_error=? WHERE id=?""",
                ('dead' if exhausted else 'retry',now.isoformat(),now.isoformat(),
                 'worker lease expired; retry limit reached' if exhausted else 'worker lease expired; queued for retry',item['id']))
        firewall_filter = "AND action_type NOT IN ('BLOCK','REFRESH_BLOCK','UNBLOCK')"
        params = (now.isoformat(), now.isoformat())
        if firewall_mode != "disabled":
            firewall_filter = """AND (action_type NOT IN ('BLOCK','REFRESH_BLOCK','UNBLOCK')
                OR CASE WHEN json_valid(payload_json)
                   THEN COALESCE(json_extract(payload_json,'$.firewall_target'),'default') END=?)"""
            params += (firewall_target,)
        row = conn.execute(
            f"""SELECT * FROM action_outbox WHERE status IN ('pending','retry')
            AND available_at<=? AND (locked_until IS NULL OR locked_until<?)
            {firewall_filter}
            ORDER BY priority DESC,created_at ASC LIMIT 1""", params  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
        ).fetchone()
        if not row:
            return None
        conn.execute(
            """UPDATE action_outbox SET status='running',locked_by=?,locked_until=?,attempts=attempts+1,updated_at=?
            WHERE id=?""", (worker_id, locked_until.isoformat(), now.isoformat(), row["id"]),
        )
        return {**dict(row),'locked_by':worker_id,'locked_until':locked_until.isoformat()}


def finish(db, action, success: bool, error: str = "", simulated: bool = False, notification_status: str | None = None,
           recovery_playbooks=None):
    now = utc_now()
    attempts = int(action["attempts"]) + 1
    status = "succeeded" if success else ("dead" if attempts >= int(action["max_attempts"]) else "retry")
    available = now + timedelta(seconds=min(300, 2 ** min(attempts, 8)))
    with db.transaction(immediate=True) as conn:
        changed=conn.execute(
            """UPDATE action_outbox SET status=?,available_at=?,locked_by=NULL,locked_until=NULL,last_error=?,updated_at=?
            WHERE id=? AND status='running' AND locked_by=? AND locked_until=?""",
            (status, available.isoformat(), error[:2000] or None, now.isoformat(), action["id"],
             action['locked_by'],action['locked_until']),
        )
        if not changed.rowcount:return False
        if action["action_type"] == "VMWARE_RESTART" and recovery_playbooks and status in {"succeeded", "dead"}:
            result = error if success else "FAILED"
            rule = recovery_playbooks.match_recovery_result(result)
            if rule:
                try:
                    payload = json.loads(action["payload_json"])
                except (TypeError, ValueError):
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                asset = conn.execute("SELECT name FROM soc_assets WHERE id=?", (payload.get("asset_id"),)).fetchone()
                ip = str(payload.get("ip", "--"))
                name = asset["name"] if asset else ip
                notice = notification_payload("vmware_recovery", {"name": name or ip, "ip": ip,
                    "result": RECOVERY_RESULTS[result], "playbook": rule["action"]["reason"], "time": readable_time(now)})
                key = f"vmware-result:{action['id']}"
                EventService._enqueue(conn, "NOTIFY", "playbook_notification", action["id"],
                                      {**notice, "dedup_key": key,
                                       "playbook_id": rule["playbook"]["id"], "trigger": "vmware_recovery_finished"},
                                      key, 50)
        if action["action_type"] == "NOTIFY":
            payload = json.loads(action["payload_json"])
            dedup_key = str(payload.get("dedup_key", action["aggregate_id"]))
            conn.execute(
                """INSERT INTO notification_logs(id,dedup_key,channel,status,error,created_at)
                VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,error=excluded.error""",
                (action["id"], dedup_key, "configured",
                 notification_status or ("succeeded" if success else status), error[:2000] or None, now.isoformat()),
            )
        if action["aggregate_type"] == "blacklist":
            target_id = json.loads(action["payload_json"]).get("firewall_target", DEFAULT_SYNC_TARGET) if success else None
            verified = success and not simulated
            actual = "simulated" if simulated else ("unblocked" if action["action_type"] == "UNBLOCK" else "blocked")
            desired = (("pending_unblock" if action["action_type"] == "UNBLOCK" else "pending_block") if simulated
                       else ("unblocked" if action["action_type"] == "UNBLOCK" else "blocked"))
            conn.execute(
                """UPDATE blacklist_entries SET actual_state=?,desired_state=?,last_error=?,
                confirmed_expires_at=CASE WHEN ? THEN NULL WHEN ? THEN desired_expires_at ELSE confirmed_expires_at END,
                actual_firewall_target=CASE WHEN ? THEN ? ELSE actual_firewall_target END WHERE id=?""",
                (actual if success else "error", desired if success else ("pending_unblock" if action["action_type"] == "UNBLOCK" else "pending_block"),
                 error[:2000] or None, verified and action["action_type"] == "UNBLOCK", verified,
                 verified, target_id, action["aggregate_id"]),
            )
    return True


def enqueue_notification(db, action: dict, content: str | dict) -> None:
    """Create a separate idempotent task after the enforcement state commits."""
    now = utc_now().isoformat()
    notice = {"content": content} if isinstance(content, str) else content
    with db.transaction() as conn:
        conn.execute(
            """INSERT OR IGNORE INTO action_outbox
            (id,action_type,aggregate_type,aggregate_id,payload_json,idempotency_key,status,
             priority,available_at,created_at,updated_at)
            VALUES(?,'NOTIFY','notification',?,?,?,'pending',10,?,?,?)""",
            (str(uuid.uuid4()), action["id"], json.dumps({**notice, "dedup_key": action["aggregate_id"]}, ensure_ascii=False),
             f"notify:{action['id']}", now, now, now),
        )


def safe_enqueue_notification(db, action: dict, content: str | dict, logger: logging.Logger) -> None:
    try:
        enqueue_notification(db, action, content)
    except Exception:
        # Enforcement is already committed. Never roll it back or repeat it just
        # because creation of its informational notification failed.
        logger.exception("failed to enqueue post-action notification", extra={"action_id": action["id"]})


def notification_suppressed(db, dedup_key: str, interval_seconds: int) -> bool:
    if interval_seconds <= 0:
        return False
    cutoff = (utc_now() - timedelta(seconds=interval_seconds)).isoformat()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM notification_logs WHERE dedup_key=? AND status='succeeded' AND created_at>=? LIMIT 1",
            (dedup_key, cutoff),
        ).fetchone()
    return row is not None


def active_playbooks(loader, logger):
    try:
        return PlaybookEngine(loader.load())
    except Exception:
        logger.warning("Could not update recovery notification playbooks", exc_info=True)
        return PlaybookEngine(loader.playbooks or [])


def cancel_regional_auto_block(db, action, playbooks):
    if action["action_type"] not in {"BLOCK", "REFRESH_BLOCK"} or not action["idempotency_key"].startswith("block:"):
        return False
    with db.transaction(immediate=True) as conn:
        entry = conn.execute("""SELECT COALESCE(NULLIF(NULLIF(b.location,'UNKNOWN'),''),g.city,'UNKNOWN')
            FROM blacklist_entries b LEFT JOIN ip_geo_cache g ON g.ip=b.ip WHERE b.id=?""",
            (action["aggregate_id"],)).fetchone()
        rule = playbooks.match_block_city(entry[0]) if entry else None
        if not rule:
            return False
        conn.execute("""UPDATE action_outbox SET status='cancelled',locked_by=NULL,locked_until=NULL,
            last_error=?,updated_at=? WHERE id=? AND status='running' AND locked_by=? AND locked_until=?""",
            (rule["action"]["reason"], utc_now().isoformat(), action["id"], action["locked_by"], action["locked_until"]))
    return True


def run():
    settings, db, _ = build_runtime()
    stopping = install_shutdown_handlers()
    worker_id = f"{socket.gethostname()}:{os.getpid()}"
    worker_cfg = settings.section("workers")
    firewall_cfg = settings.section("firewall")
    firewall_mode = str(firewall_cfg.get("mode", "disabled")).lower()
    if firewall_mode not in {"disabled", "dry_run", "live"}:
        raise ValueError("firewall.mode must be disabled, dry_run, or live")
    notify_cfg = settings.section("notification")
    registry = create_registry()
    logger = logging.getLogger("action-worker")
    playbooks = PlaybookLoader(settings, database=db)
    processed = 0
    failed = 0
    while not stopping.is_set():
        with db.connect() as conn:
            firewall_target = selected_enforcement_target_id(conn)
            target_config = enforcement_config(settings, firewall_target, conn)
        effective_mode = firewall_mode if target_config is not None else "disabled"
        action = claim(db, worker_id, int(worker_cfg.get("lease_seconds", 60)), effective_mode, firewall_target)
        if not action:
            heartbeat(db, "action-worker", details={"processed": processed, "failed": failed,
                                                      "firewall_mode": effective_mode,
                                                      "firewall_target": firewall_target})
            stopping.wait(float(worker_cfg.get("poll_seconds", 2)))
            continue
        recovery_rules = None
        try:
            payload = json.loads(action["payload_json"])
            simulated = False
            suppressed = False
            notification_status = None
            recovery_status = ""
            if effective_mode == "live" and action["action_type"] in ("BLOCK", "REFRESH_BLOCK", "UNBLOCK"):
                if action["idempotency_key"].startswith("block:") and cancel_regional_auto_block(
                    db, action, active_playbooks(playbooks, logger)
                ):
                    continue
                action_factory = registry.load("actions", str(target_config.get("provider", "huawei_ssh")))
                password = sync_password(settings, {**target_config, "id": firewall_target})
                firewall = action_factory(target_config, password=password)
            if action["action_type"] in ("BLOCK", "REFRESH_BLOCK"):
                if effective_mode == "live":
                    firewall.apply(payload)
                else:
                    simulated = True
            elif action["action_type"] == "UNBLOCK":
                if effective_mode == "live":
                    firewall.revoke(payload)
                else:
                    simulated = True
            elif action["action_type"] == "VMWARE_RESTART":
                recovery_rules = active_playbooks(playbooks, logger)
                if "slot" in payload:
                    eligible = bool(daily_reminder_notification(db, {**payload, "assets": [payload]}))
                else:
                    eligible = not duration_reminder_skip_reason(db, payload, check_threshold=True)
                target = recovery_command(db, settings, payload) if eligible else None
                recovery_status = restart(target) if target else "SKIPPED"
            elif action["action_type"] == "NOTIFY":
                dedup_key = str(payload.get("dedup_key", action["aggregate_id"]))
                aggregate_type = action["aggregate_type"]
                notice = payload
                if aggregate_type == "host_offline_reminder" and "offline_at" in payload:
                    notification_status = duration_reminder_skip_reason(db, payload)
                elif aggregate_type == "host_offline_daily":
                    notice = daily_reminder_notification(db, payload)
                    if not notice:
                        notification_status = "cancelled"
                if not notification_status:
                    suppressed = notification_suppressed(
                        db, dedup_key, int(notify_cfg.get("min_interval_seconds", 0)))
                if not notification_status and not suppressed:
                    # Web-managed notification changes become effective on the
                    # next message and do not require restarting the worker.
                    notifier = database_notifier(db, settings, registry)
                    if isinstance(notifier, DisabledNotifier) or not getattr(notifier, "enabled", True):
                        notification_status = "no_channel"
                    else:
                        notifier.send(render_delivery(db, notice))
            else:
                raise ValueError(f"unsupported action: {action['action_type']}")
            if not finish(db, action, True, recovery_status, simulated=simulated,
                          notification_status="suppressed" if suppressed else notification_status,
                          recovery_playbooks=recovery_rules):
                logger.warning('ignored completion from expired action lease',extra={'action_id':action['id']})
                continue
            if action["action_type"] in ("BLOCK", "REFRESH_BLOCK"):
                safe_enqueue_notification(
                    db, action,
                    notification_payload("firewall_action", {
                        "result": "模拟封禁" if simulated else "封禁成功", "ip": payload["ip"],
                        "category": payload.get("category", "--"), "time": readable_time(utc_now()),
                    }),
                    logger,
                )
            elif action["action_type"] == "UNBLOCK":
                safe_enqueue_notification(
                    db, action,
                    notification_payload("firewall_action", {
                        "result": "模拟解封" if simulated else "解封成功", "ip": payload["ip"],
                        "category": "--", "time": readable_time(utc_now()),
                    }),
                    logger,
                )
            processed += 1
            heartbeat(db, "action-worker", details={"processed": processed, "failed": failed,
                                                      "firewall_mode": effective_mode,
                                                      "firewall_target": firewall_target})
        except Exception as exc:
            logger.exception("action failed", extra={"action_id": action["id"]})
            finish(db, action, False, str(exc),
                   recovery_playbooks=recovery_rules if action["action_type"] == "VMWARE_RESTART" else None)
            failed += 1
            heartbeat(db, "action-worker", status="degraded",
                      details={"processed": processed, "failed": failed, "last_error": str(exc)[:500],
                               "firewall_mode": effective_mode, "firewall_target": firewall_target})


def main():
    configure_logging()
    run()


if __name__ == "__main__":
    main()
