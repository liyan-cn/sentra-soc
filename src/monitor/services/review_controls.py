"""Review queue controls apply to the same IP, source and category as the case."""
from __future__ import annotations

import json
from datetime import timedelta

LEVELS = {"info": 0, "informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def set_control(conn, row, operation, body, severity, now):
    control = {"review_id": row["id"], "mode": operation, "severity": severity}
    if operation == "ignore":
        hours = body.get("hours")
        if type(hours) is not int or hours not in (1, 24, 168):
            raise ValueError("忽略时间请选择 1 小时、24 小时或 7 天")
        control["until"] = (now + timedelta(hours=hours)).isoformat()
    else:
        threshold = body.get("watch_count", max(1, row["count"] * 2))
        if type(threshold) is not int or not row["count"] < threshold <= 2147483647:
            raise ValueError(f"观察提醒次数必须大于当前命中次数 {row['count']}，请刷新后确认")
        control["watch_count"] = threshold
    conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                    ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                 ("review_control:" + row["dedup_key"], json.dumps(control), now.isoformat()))
    return control


def end_control(conn, row):
    return conn.execute("""DELETE FROM runtime_settings WHERE name=?
                           AND json_extract(value_json,'$.review_id')=?""",
                        ("review_control:" + row["dedup_key"], row["id"])).rowcount


def review_gate(conn, dedup, severity, count, now):
    """Return (skip queue, escalation reason) after normal policy and block decisions."""
    key = "review_control:" + dedup
    saved = conn.execute("SELECT value_json FROM runtime_settings WHERE name=?", (key,)).fetchone()
    if not saved:
        return False, None
    control = json.loads(saved[0])
    if control["mode"] == "ignore":
        if now.isoformat() < control["until"]:
            return True, None
        conn.execute("DELETE FROM runtime_settings WHERE name=?", (key,))
        return False, None
    before = str(control.get("severity") or "").lower()
    if LEVELS.get(str(severity).lower(), -1) > LEVELS.get(before, 4):
        message = f"观察升级 · 等级从 {before} 升至 {severity}"
    elif count >= control["watch_count"]:
        message = f"观察升级 · 命中达到 {control['watch_count']} 次"
    else:
        return True, None
    conn.execute("DELETE FROM runtime_settings WHERE name=?", (key,))
    return False, message
