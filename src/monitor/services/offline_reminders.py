import json
from collections import defaultdict
from datetime import datetime, time, timedelta, timezone
from uuid import NAMESPACE_URL, uuid5

from monitor.domain.models import utc_now
from monitor.services.event_service import EventService
from monitor.services.notification_templates import payload as notification_payload, readable_time
from monitor.services.vmware_recovery import queue_recovery

REMINDER_DEFAULTS_PREFIX = "offline-reminder-defaults:"
BEIJING = timezone(timedelta(hours=8))


def workspace_reminder_rule(conn, workspace):
    row = conn.execute("SELECT value_json,updated_at FROM runtime_settings WHERE name=?",
                       (REMINDER_DEFAULTS_PREFIX + workspace,)).fetchone()
    return {**json.loads(row["value_json"]), "updated_at": row["updated_at"]} if row else None


def utc_datetime(value):
    value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def daily_reminder_slot(rule, checked_at, offline_at):
    local = checked_at.astimezone(BEIJING)
    slot = datetime.combine(local.date(), time.fromisoformat(rule["daily_time"]), BEIJING)
    if checked_at < slot:
        slot -= timedelta(days=1)
    if (checked_at - slot >= timedelta(hours=1)
            or offline_at > slot or utc_datetime(rule["updated_at"]) > slot):
        return None
    return slot


def queue_offline_duration_reminders(conn, observations):
    """Queue individual duration alerts and daily workspace summaries."""
    defaults = {
        row["name"][len(REMINDER_DEFAULTS_PREFIX):]: {
            **json.loads(row["value_json"]), "updated_at": row["updated_at"]}
        for row in conn.execute(
            "SELECT name,value_json,updated_at FROM runtime_settings WHERE name GLOB ?",
            (REMINDER_DEFAULTS_PREFIX + "*",),
        )
    }
    daily = defaultdict(list)
    rows = conn.execute(
        """SELECT a.id AS asset_id,a.workspace_id,r.delay_hours,r.note,a.name,a.ip,a.attributes_json,h.last_changed_at
        FROM soc_assets a JOIN hosts h ON h.ip=a.ip
        LEFT JOIN host_offline_reminder_rules r ON a.id=r.asset_id
        WHERE h.status='offline' AND h.last_changed_at IS NOT NULL
          AND a.source='host-monitor'
          AND COALESCE(json_extract(a.attributes_json,'$.monitor_enabled'),1)<>0"""
    ).fetchall()
    for row in rows:
        observation = observations.get(row["ip"])
        if not observation:
            continue
        checked_at, online, status = observation
        if online or status != "offline":
            continue
        try:
            offline_at = utc_datetime(row["last_changed_at"])
            checked = utc_datetime(checked_at)
        except ValueError:
            continue
        workspace = row["workspace_id"]
        asset_rule = row["delay_hours"] is not None
        rule = ({"mode": "duration", "delay_hours": row["delay_hours"], "note": row["note"]}
                if asset_rule else defaults.get(workspace))
        if not rule:
            continue
        evidence = {"asset_id": row["asset_id"], "ip": row["ip"], "offline_at": row["last_changed_at"]}
        if rule["mode"] == "daily":
            slot = daily_reminder_slot(rule, checked, offline_at)
            if slot:
                daily[(workspace, slot)].append(evidence)
                queue_recovery(conn, row, {**evidence, "workspace": workspace,
                                           "daily_time": rule["daily_time"], "slot": slot.isoformat()}, checked_at)
            continue
        hours, note = rule["delay_hours"], rule.get("note", "")
        due = offline_at + timedelta(hours=hours)
        if checked < due:
            continue
        evidence = {**evidence, "workspace_default": None if asset_rule else workspace}
        queue_recovery(conn, row, evidence, checked_at)
        reminder_id = str(uuid5(NAMESPACE_URL, f"monitor3:offline:{row['asset_id']}:{offline_at.isoformat()}"))
        created = conn.execute(
            """INSERT OR IGNORE INTO host_offline_reminders
            (id,asset_id,due_at,note,status,created_at,updated_at)
            VALUES(?,?,?,?,'queued',?,?)""",
            (reminder_id, row["asset_id"], due.isoformat(), note, checked_at, checked_at),
        ).rowcount
        if not created:
            continue
        notice = notification_payload("offline_duration", {
            "name": row["name"], "ip": row["ip"], "offline_at": readable_time(offline_at),
            "hours": hours, "condition": f"持续离线至少 {hours} 小时，本轮仍未恢复", "note": note or "--",
        })
        EventService._enqueue(conn, "NOTIFY", "host_offline_reminder", reminder_id,
                              {**notice, **evidence},
                              f"host-offline-reminder:{reminder_id}", 50)
    for (workspace, slot), assets in daily.items():
        key = f"offline-daily:{workspace}:{slot.date().isoformat()}"
        EventService._enqueue(conn, "NOTIFY", "host_offline_daily", key,
                              {"workspace": workspace, "daily_time": slot.strftime("%H:%M"), "assets": assets,
                               "slot": slot.isoformat()}, key, 50)


def duration_reminder_skip_reason(db, payload, *, check_threshold=False):
    """Recheck outstanding duration reminders before delivery or retry."""
    with db.connect() as conn:
        row = read_reminder_host(conn, payload)
        workspace = payload.get("workspace_default")
        if row and workspace:
            rule = workspace_reminder_rule(conn, workspace)
            if row["workspace_id"] != workspace or row["has_rule"] or not rule or rule["mode"] != "duration":
                return "cancelled"
        elif row and not row["has_rule"]:
            return "cancelled"
        elif row:
            rule = row
    if row is None:
        return "cancelled"
    if row["status"] != "offline" or row["last_changed_at"] != payload["offline_at"]:
        return "recovered"
    if check_threshold:
        due = utc_datetime(payload["offline_at"]) + timedelta(hours=rule["delay_hours"])
        if utc_datetime(payload["checked_at"]) < due:
            return "cancelled"
    return None


def read_reminder_host(conn, evidence):
    return conn.execute(
        """SELECT a.name,a.workspace_id,h.status,h.last_changed_at,r.delay_hours,r.asset_id IS NOT NULL AS has_rule
        FROM soc_assets a LEFT JOIN hosts h ON h.ip=a.ip
        LEFT JOIN host_offline_reminder_rules r ON r.asset_id=a.id
        WHERE a.id=? AND a.ip=? AND a.source='host-monitor'
          AND COALESCE(json_extract(a.attributes_json,'$.monitor_enabled'),1)<>0""",
        (evidence["asset_id"], evidence["ip"]),
    ).fetchone()


def daily_reminder_notification(db, payload):
    workspace = payload["workspace"]
    slot = utc_datetime(payload["slot"])
    if utc_now() >= slot + timedelta(hours=2):
        return None
    with db.connect() as conn:
        rule = workspace_reminder_rule(conn, workspace)
        if (not rule or rule["mode"] != "daily" or rule["daily_time"] != payload["daily_time"]
                or utc_datetime(rule["updated_at"]) > slot):
            return None
        offline = []
        for evidence in payload["assets"]:
            row = read_reminder_host(conn, evidence)
            if (row and row["workspace_id"] == workspace and not row["has_rule"]
                    and row["status"] == "offline" and row["last_changed_at"] == evidence["offline_at"]):
                offline.append(f"{row['name']} · {evidence['ip']}")
    if not offline:
        return None
    listing = []
    size = 0
    for index, line in enumerate(offline):
        size += len(line.encode("utf-8")) + 1
        if size > 1300:
            listing.append(f"另有 {len(offline) - index} 台，请查看资产管理。")
            break
        listing.append(line)
    return notification_payload("offline_daily", {"workspace": workspace, "daily_time": payload["daily_time"],
                                                   "count": len(offline), "assets": "\n".join(listing)})


def resolve_due_reminders(conn, observations):
    """Resolve reminders from probes that started after their scheduled time."""
    now = utc_now()
    timestamp = now.isoformat()
    expired = (now - timedelta(hours=1)).isoformat()
    conn.execute(
        """UPDATE host_offline_reminders SET status='unverified',updated_at=?
        WHERE status='pending' AND due_at<?""", (timestamp, expired)
    )
    rows = conn.execute(
        """SELECT r.id,r.due_at,r.note,a.name,a.ip
        FROM host_offline_reminders r JOIN soc_assets a ON a.id=r.asset_id
        WHERE r.status='pending' AND r.due_at<=? ORDER BY r.due_at LIMIT 200""", (timestamp,)
    ).fetchall()
    for row in rows:
        observation = observations.get(row["ip"])
        if observation is None:
            continue
        checked_after, online, status = observation
        if checked_after < row["due_at"]:
            continue
        if online:
            outcome = "recovered"
        elif status == "offline":
            outcome = "queued"
            notice = notification_payload("offline_duration", {
                "name": row["name"], "ip": row["ip"], "offline_at": "--", "hours": "--",
                "condition": f"{readable_time(row['due_at'])} 到期检测仍离线", "note": row["note"] or "--",
            })
            EventService._enqueue(conn, "NOTIFY", "host_offline_reminder", row["id"],
                                  notice, f"host-offline-reminder:{row['id']}", 50)
        else:
            continue
        conn.execute("UPDATE host_offline_reminders SET status=?,updated_at=? WHERE id=?",
                     (outcome, timestamp, row["id"]))
