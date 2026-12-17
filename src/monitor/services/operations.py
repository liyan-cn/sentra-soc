"""Bounded, read-only diagnostics. No event scans, raw notifications or credentials."""
from datetime import timedelta
import json


def cycle_result(conn):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name='maintenance_result'").fetchone()
    return json.loads(row[0]) if row else {}


def blacklist_backlog(conn, now):
    # Jobs and IPs have different cardinality. Ignore cancelled and terminal tasks.
    return dict(conn.execute("""
        WITH live AS (
          SELECT DISTINCT aggregate_id FROM action_outbox
          WHERE status IN ('pending','retry','running') AND aggregate_type='blacklist'
            AND action_type IN ('BLOCK','REFRESH_BLOCK')
        )
        SELECT COUNT(*) total,
               COUNT(CASE WHEN b.desired_expires_at<=? THEN 1 END) expired,
               COUNT(CASE WHEN b.desired_expires_at>? AND live.aggregate_id IS NULL THEN 1 END) missing,
               COUNT(CASE WHEN b.desired_expires_at>? AND live.aggregate_id IS NOT NULL THEN 1 END) queued
        FROM blacklist_entries b LEFT JOIN live ON live.aggregate_id=b.id
        WHERE b.desired_state='pending_block'
    """, (now, now, now)).fetchone())


def probe_state(row, settings):
    probe = json.loads(row["probe"] or "{}")
    if not isinstance(probe, dict):
        probe = {}
    def threshold(value, default, floor):
        try:
            return max(floor, int(value))
        except (TypeError, ValueError, OverflowError):
            return default
    if row["status"] == "offline" and row["consecutive_successes"]:
        return f"恢复确认 {row['consecutive_successes']}/{threshold(probe.get('recovery_successes'), 2, 2)} 轮"
    if row["status"] == "offline":
        return "已确认离线"
    if row["status"] != "degraded":
        return "等待探测"
    methods = probe.get("methods", ["icmp"])
    if isinstance(methods, list) and "icmp" in methods:
        minutes = probe.get("failure_confirm_minutes", settings.section("host_monitor").get("icmp_failure_confirm_minutes", 30))
        return f"连续失败满 {threshold(minutes, 30, 1)} 分钟才确认离线"
    return f"离线确认 {row['consecutive_failures']}/{threshold(probe.get('failures'), 4, 2)} 轮"


def snapshot(conn, settings, now):
    stamp = now.isoformat()
    cutoff = (now - timedelta(hours=24)).isoformat()
    notices = dict(conn.execute("""SELECT status,COUNT(*) FROM notification_logs
                                   WHERE created_at>=? AND created_at<=? GROUP BY status""", (cutoff, stamp)))
    last = conn.execute("""SELECT MAX(created_at) FROM notification_logs
                          WHERE created_at>=? AND created_at<=? AND status='succeeded'""", (cutoff, stamp)).fetchone()[0]
    queue = {r["status"]: dict(r) for r in conn.execute("""
        SELECT status,COUNT(*) total,MIN(created_at) oldest,
               COUNT(CASE WHEN status IN ('pending','retry') AND available_at<=? THEN 1 END) ready
        FROM action_outbox WHERE status IN ('pending','retry','running','dead') GROUP BY status
    """, (stamp,))}
    # Start with enabled assets, so removed hosts cannot reappear through historical probes.
    assets = conn.execute("""
        SELECT a.name,a.ip,COALESCE(h.status,'unknown') status,h.last_checked_at,
               h.outage_started_at,h.outage_notified_at,h.consecutive_failures,h.consecutive_successes,
               CASE WHEN json_type(a.attributes_json,'$.probe')='object'
                    THEN json_extract(a.attributes_json,'$.probe') END AS probe,
               CASE WHEN json_valid(h.last_probe_json) THEN substr(json_extract(h.last_probe_json,'$.detail'),1,200) END AS detail
        FROM soc_assets a LEFT JOIN hosts h ON h.ip=a.ip WHERE a.source='host-monitor'
        AND a.ip IS NOT NULL AND COALESCE(json_extract(a.attributes_json,'$.monitor_enabled'),1)<>0
        ORDER BY CASE h.status WHEN 'offline' THEN 0 WHEN 'degraded' THEN 1 ELSE 2 END,a.name,a.ip
    """)
    counts = {}
    problems = []
    for row in assets:
        status = row["status"]
        counts[status] = counts.get(status, 0) + 1
        if status == "online" or len(problems) >= 30:
            continue
        item = {k: row[k] for k in ("name", "ip", "status", "last_checked_at", "outage_started_at", "detail")}
        item["reason"] = probe_state(row, settings)
        if row["outage_notified_at"]:
            notice = conn.execute("""
              SELECT COALESCE(n.status,a.status) FROM action_outbox a
              LEFT JOIN notification_logs n ON n.id=a.id
              WHERE a.action_type='NOTIFY' AND a.aggregate_id=? AND
              (a.idempotency_key=? OR a.idempotency_key=?)
              ORDER BY a.created_at DESC LIMIT 1
            """, (row["ip"], f"asset-offline:{row['ip']}:{row['outage_notified_at']}",
                  f"host:{row['ip']}:offline:{row['outage_started_at']}")).fetchone()
            item["notice"] = notice[0] if notice else "unknown"
        problems.append(item)
    return {"generated_at": stamp, "maintenance": cycle_result(conn),
            "blacklist": blacklist_backlog(conn, stamp), "queue": queue,
            "notice_counts": notices, "last_notice": last, "asset_counts": counts, "problems": problems}
