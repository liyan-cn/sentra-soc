from __future__ import annotations

import csv
import concurrent.futures
import io
import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from flask import Response, g, jsonify, request

from monitor.workers.host_worker import ping, tcp_connect
from monitor.infrastructure.notification_settings import build_channel_notifier, decrypt_secret, encrypt_secret
from monitor.infrastructure.offline_geo import MAX_XDB_BYTES, install_xdb, xdb_status
from monitor.plugins.builtins import create_registry
from monitor.common.retention import effective_retention, RETENTION_DEFAULTS
from monitor.common.log_inputs import (
    VPN_WINDOW_PRESETS, audit_pattern, directory_source_ip,
    disabled_log_device, effective_input, input_settings, is_vpn_device,
    log_input_roots, log_pattern, registered_log_devices, registration_roots,
    validate_log_directory, vpn_window_seconds,
)
from monitor.discovery import CONFIGURED_DISCOVERY, PARSER_SOURCES, VISIBLE_DISCOVERY
from monitor.services.log_source_registry import device_patterns, export_source, overlapping_patterns, source_definition
from monitor.services.asset_discovery_jobs import DiscoveryJobs, validate_network, discovered_asset
from monitor.services.offline_reminders import REMINDER_DEFAULTS_PREFIX, workspace_reminder_rule
from monitor.services import notification_templates
from monitor.services.event_service import EventService
from monitor.common.log_inputs import observes_only
from monitor.services.source_quality import sample_source
from monitor.services.vmware_recovery import (
    WEB_DRAFT_PREFIX, WEB_RECORD_PREFIX, asset_mac, binding, enqueue_vmware_restart, execute_vmware, prepared, read_web_target, recovery_target, web_target_settings,
)


MAX_DRAFT_PASSWORD_LENGTH = 1024
WORKSPACE_ID = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
SEVERITIES = {"low", "medium", "high", "critical"}


def register_soc_features(app, db, settings, require_role, ok, paged_query, audit):
    def workspace_id():
        return (request.headers.get("X-Workspace-ID") or request.args.get("workspace_id") or "default").strip()

    def workspace_exists(value: str) -> bool:
        with db.connect() as conn:
            return conn.execute("SELECT 1 FROM workspaces WHERE id=? AND status='active'", (value,)).fetchone() is not None

    def invalid(message: str, status: int = 400):
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": message},
                        "meta": {"request_id": g.request_id}}), status

    def body_json():
        return request.get_json(silent=True) or {}

    @app.get("/api/v1/data/ip-geolocation")
    @require_role("admin")
    def offline_geo_status():
        return ok({"databases": [xdb_status(db, family) for family in (4, 6)],
                   "maximum_bytes": MAX_XDB_BYTES})

    @app.put("/api/v1/data/ip-geolocation")
    @require_role("admin")
    def upload_offline_geo():
        request.max_content_length = MAX_XDB_BYTES
        if request.mimetype != "application/octet-stream":
            return invalid("请上传原始 XDB 文件")
        try:
            result = install_xdb(db, request.stream)
        except (ValueError, OSError) as error:
            return invalid(str(error) if isinstance(error, ValueError) else "地址库写入失败，请检查数据目录权限")
        with db.transaction(immediate=True) as conn:
            audit(conn, g.identity.name, "upload", "geoip_database", str(result["family"]),
                  "更新离线 IP 地址库", after=result)
        return ok(result)

    @app.get('/api/v1/data/backup-status')
    @require_role('admin')
    def data_backup_status():
        from monitor.infrastructure.backups import backup_status
        status=backup_status(db)
        with db.connect() as conn:
            rows=conn.execute("SELECT name,value_json FROM runtime_settings WHERE name IN ('backup_last_rehearsal','backup_run')").fetchall()
        for row in rows:
            try:
                value=json.loads(row['value_json'])
                if not isinstance(value,dict):raise ValueError('invalid status')
                if row['name']=='backup_run' and value.get('status')=='running':
                    checked=datetime.fromisoformat(value['checked_at'])
                    if (datetime.now(timezone.utc)-checked).total_seconds()>90*60:
                        value={**value,'status':'interrupted','error':'备份任务超过90分钟未完成，请检查服务状态'}
            except (ValueError,TypeError,KeyError):
                value={'status':'invalid','error':'备份运行记录异常，请检查任务日志'}
            status[row['name']]={key:value[key] for key in ('status','error','checked_at','integrity','live_database_modified','phase','phase_label','started_at','progress_percent','backup_verified') if key in value}
        return ok(status)

    def now():
        return datetime.now(timezone.utc).isoformat()

    def query_text(name: str) -> str:
        return str(request.args.get(name, "")).strip()

    def add_exact_filter(clauses: list[str], params: list, column: str, arg_name: str):
        value = query_text(arg_name)
        if value:
            clauses.append(f"{column}=?")
            params.append(value)

    def add_like_filter(clauses: list[str], params: list, column: str, arg_name: str):
        value = query_text(arg_name)
        if value:
            clauses.append(f"{column} LIKE ?")
            params.append(f"%{value}%")

    def add_text_search(clauses: list[str], params: list, columns: tuple[str, ...]):
        value = query_text("q")
        if value:
            clauses.append("(" + " OR ".join(f"{column} LIKE ?" for column in columns) + ")")
            params.extend([f"%{value}%"] * len(columns))

    def add_time_filters(clauses: list[str], params: list, column: str, *, beijing_dates=False):
        start = query_text("date_from") or query_text("start")
        end = query_text("date_to") or query_text("end")
        if beijing_dates:
            # The dashboard displays Beijing time. Keep the indexed UTC timestamp unmodified.
            for value, operator, shift in ((start, ">=", 0), (end, "<", 1)):
                if not value:
                    continue
                if len(value) == 10:
                    midnight = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone(timedelta(hours=8)))
                    value = (midnight + timedelta(days=shift)).astimezone(timezone.utc).isoformat()
                elif shift:
                    operator = "<="
                clauses.append(f"{column}{operator}?")
                params.append(value)
            return
        if start:
            clauses.append(f"{column}>=?")
            params.append(start)
        if end:
            clauses.append(f"{column}<=?")
            params.append(end + "T23:59:59" if len(end) == 10 else end)

    def where_clause(clauses: list[str]) -> str:
        return (" WHERE " + " AND ".join(clauses)) if clauses else ""

    @app.get("/api/v1/workspaces")
    @require_role("viewer")
    def workspaces_list():
        clauses, params = [], []
        add_like_filter(clauses, params, "name", "q")
        add_exact_filter(clauses, params, "mode", "mode")
        add_exact_filter(clauses, params, "status", "status")
        return paged_query("SELECT * FROM workspaces" + where_clause(clauses) + " ORDER BY created_at",  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           tuple(params))

    @app.post("/api/v1/workspaces")
    @require_role("admin")
    def workspaces_create():
        body = body_json()
        item_id = str(body.get("id", "")).strip().lower()
        name = str(body.get("name", "")).strip()
        mode = str(body.get("mode", "single"))
        if not WORKSPACE_ID.fullmatch(item_id) or not name or mode not in {"single", "centralized", "delegated"}:
            return invalid("工作空间 ID、名称或运营模式无效")
        timestamp = now()
        try:
            with db.transaction(immediate=True) as conn:
                conn.execute("""INSERT INTO workspaces(id,name,description,mode,region,status,created_by,created_at,updated_at)
                              VALUES(?,?,?,?,?,'active',?,?,?)""",
                             (item_id, name, str(body.get("description", ""))[:500], mode,
                              str(body.get("region", ""))[:100], g.identity.name, timestamp, timestamp))
                audit(conn, g.identity.name, "create", "workspace", item_id,
                      str(body.get("reason", "创建工作空间")), None, body)
        except Exception as exc:
            if "UNIQUE" in str(exc).upper():
                return invalid("工作空间 ID 已存在", 409)
            raise
        return ok({"id": item_id, "status": "active"})

    @app.get("/api/v1/workspaces/<item_id>/summary")
    @require_role("viewer")
    def workspace_summary(item_id):
        if not workspace_exists(item_id):
            return invalid("工作空间不存在", 404)
        with db.connect() as conn:
            data = {
                "assets": conn.execute("SELECT COUNT(*) FROM soc_assets WHERE workspace_id=?", (item_id,)).fetchone()[0],
                "assets_online": conn.execute("SELECT COUNT(*) FROM soc_assets WHERE workspace_id=? AND status='online'", (item_id,)).fetchone()[0],
                "open_alerts": conn.execute("SELECT COUNT(*) FROM soc_alerts WHERE workspace_id=? AND status IN ('open','investigating')", (item_id,)).fetchone()[0],
                "critical_alerts": conn.execute("SELECT COUNT(*) FROM soc_alerts WHERE workspace_id=? AND severity='critical' AND status<>'closed'", (item_id,)).fetchone()[0],
                "open_vulnerabilities": conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE workspace_id=? AND status='open'", (item_id,)).fetchone()[0],
                "failed_baselines": conn.execute("SELECT COUNT(*) FROM baseline_findings WHERE workspace_id=? AND status='failed'", (item_id,)).fetchone()[0],
                "enabled_models": conn.execute("SELECT COUNT(*) FROM threat_models WHERE workspace_id=? AND enabled=1", (item_id,)).fetchone()[0],
                "reports": conn.execute("SELECT COUNT(*) FROM operation_reports WHERE workspace_id=?", (item_id,)).fetchone()[0],
            }
        return ok(data)

    @app.get("/api/v1/workspace-delegations")
    @require_role("viewer")
    def delegations_list():
        return paged_query("""SELECT d.*,s.name AS source_name,t.name AS target_name
                           FROM workspace_delegations d JOIN workspaces s ON s.id=d.source_workspace_id
                           JOIN workspaces t ON t.id=d.target_workspace_id ORDER BY d.created_at DESC""")

    @app.post("/api/v1/workspace-delegations")
    @require_role("admin")
    def delegations_create():
        body = body_json(); source = str(body.get("source_workspace_id", "")); target = str(body.get("target_workspace_id", ""))
        kind = str(body.get("delegation_type", ""))
        if source == target or kind not in {"data", "operation"} or not workspace_exists(source) or not workspace_exists(target):
            return invalid("委托源、目标或委托类型无效")
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO workspace_delegations(id,source_workspace_id,target_workspace_id,
                          delegation_type,status,created_by,created_at) VALUES(?,?,?,?,'active',?,?)""",
                         (item_id, source, target, kind, g.identity.name, timestamp))
            audit(conn, g.identity.name, "create", "workspace_delegation", item_id,
                  str(body.get("reason", "创建工作空间委托")), None, body)
        return ok({"id": item_id, "status": "active"})

    @app.get("/api/v1/assets")
    @require_role("viewer")
    def assets_list():
        clauses, params = ["workspace_id=?"], [workspace_id()]
        add_like_filter(clauses, params, "ip", "ip")
        add_like_filter(clauses, params, "name", "name")
        add_like_filter(clauses, params, "site", "site")
        add_exact_filter(clauses, params, "asset_type", "asset_type")
        add_exact_filter(clauses, params, "status", "status")
        add_exact_filter(clauses, params, "criticality", "criticality")
        add_like_filter(clauses, params, "source", "source")
        add_text_search(clauses, params, ("name", "ip", "site", "asset_type", "source", "attributes_json"))
        return paged_query("SELECT * FROM soc_assets" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY criticality DESC,updated_at DESC", tuple(params))

    @app.post("/api/v1/assets/batch-delete")
    @require_role("operator")
    def assets_batch_delete():
        body = body_json(); ids = body.get("ids")
        if not isinstance(ids, list) or not ids or len(ids) > 200:
            return invalid("请选择 1-200 项资产后再删除")
        ids = list(dict.fromkeys(str(item).strip() for item in ids if str(item).strip()))
        if not ids or len(ids) > 200:
            return invalid("资产 ID 列表无效")
        ws = workspace_id(); placeholders = ",".join("?" for _ in ids)
        with db.transaction(immediate=True) as conn:
            rows = conn.execute(
                f"SELECT id,name,ip,asset_type,source FROM soc_assets WHERE workspace_id=? AND id IN ({placeholders})",  # nosec B608 # Only parameter markers are generated; IDs and workspace are bound.
                (ws, *ids),
            ).fetchall()
            if len(rows) != len(ids):
                return invalid("部分资产不存在或不属于当前工作空间，未执行删除", 404)
            audit(conn, g.identity.name, "batch_delete", "asset", "bulk",
                  str(body.get("reason", "Web 批量删除资产"))[:500],
                  [dict(row) for row in rows], {"deleted_count": len(rows), "ids": ids})
            conn.executemany("DELETE FROM runtime_settings WHERE name=?",
                             ((prefix + item_id,) for item_id in ids for prefix in (WEB_RECORD_PREFIX, WEB_DRAFT_PREFIX)))
            conn.execute(f"DELETE FROM soc_assets WHERE workspace_id=? AND id IN ({placeholders})", (ws, *ids))  # nosec B608 # Only parameter markers are generated; IDs and workspace are bound.
        return ok({"deleted": len(ids), "ids": ids})

    @app.get("/api/v1/assets/offline-reminder-defaults")
    @require_role("viewer")
    def get_asset_reminder_defaults():
        with db.connect() as conn:
            return ok(workspace_reminder_rule(conn, workspace_id()))

    @app.put("/api/v1/assets/offline-reminder-defaults")
    @require_role("operator")
    def set_asset_reminder_defaults():
        ws = workspace_id()
        if not workspace_exists(ws):
            return invalid("工作空间不存在", 404)
        body = body_json()
        mode = body.get("mode") if isinstance(body, dict) else None
        if mode == "duration":
            hours = body.get("delay_hours")
            if type(hours) is not int or not 1 <= hours <= 720:
                return invalid("离线时长须为 1 到 720 小时之间的整数")
            rule = {"mode": mode, "delay_hours": hours}
        elif mode == "daily":
            daily_time = body.get("daily_time")
            if not isinstance(daily_time, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", daily_time):
                return invalid("请输入有效的北京时间，格式为 HH:mm")
            rule = {"mode": mode, "daily_time": daily_time}
        else:
            return invalid("请选择离线时长或每日固定时间")
        timestamp = now()
        with db.transaction(immediate=True) as conn:
            before = workspace_reminder_rule(conn, ws)
            if before and {k: v for k, v in before.items() if k != "updated_at"} == rule:
                return ok(before)
            conn.execute(
                """INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                (REMINDER_DEFAULTS_PREFIX + ws, json.dumps(rule), timestamp),
            )
            audit(conn, g.identity.name, "configure", "host_offline_reminder_defaults", ws,
                  "设置统一离线提醒", before, rule)
        return ok({**rule, "updated_at": timestamp})

    @app.delete("/api/v1/assets/offline-reminder-defaults")
    @require_role("operator")
    def disable_asset_reminder_defaults():
        ws = workspace_id()
        with db.transaction(immediate=True) as conn:
            before = workspace_reminder_rule(conn, ws)
            if before:
                conn.execute("DELETE FROM runtime_settings WHERE name=?", (REMINDER_DEFAULTS_PREFIX + ws,))
                audit(conn, g.identity.name, "disable", "host_offline_reminder_defaults", ws,
                      "停用统一离线提醒", before)
        return ok(None)

    @app.get("/api/v1/assets/<asset_id>/offline-reminders")
    @require_role("viewer")
    def asset_reminders(asset_id):
        with db.connect() as conn:
            rows = conn.execute(
                """SELECT r.id,r.due_at,r.note,r.status,r.updated_at,o.status AS delivery_status,
                          n.status AS notification_status
                FROM host_offline_reminders r JOIN soc_assets a ON a.id=r.asset_id
                LEFT JOIN action_outbox o ON o.idempotency_key='host-offline-reminder:'||r.id
                LEFT JOIN notification_logs n ON n.id=o.id
                WHERE a.id=? AND a.workspace_id=?
                ORDER BY (r.status='pending') DESC,r.due_at DESC LIMIT 20""",
                (asset_id, workspace_id()),
            ).fetchall()
        return ok([dict(row) for row in rows])

    @app.get("/api/v1/assets/<asset_id>/offline-reminder-rule")
    @require_role("viewer")
    def read_asset_reminder_rule(asset_id):
        with db.connect() as conn:
            row = conn.execute(
                """SELECT r.delay_hours,r.note,r.updated_at
                FROM soc_assets a LEFT JOIN host_offline_reminder_rules r ON r.asset_id=a.id
                WHERE a.id=? AND a.workspace_id=?""", (asset_id, workspace_id()),
            ).fetchone()
        if not row:
            return invalid("资产不存在", 404)
        return ok(dict(row) if row["delay_hours"] is not None else None)

    @app.put("/api/v1/assets/<asset_id>/offline-reminder-rule")
    @require_role("operator")
    def save_asset_reminder_rule(asset_id):
        body = body_json()
        if not isinstance(body, dict):
            return invalid("提醒设置格式无效")
        hours = body.get("delay_hours")
        if type(hours) is not int or not 1 <= hours <= 720:
            return invalid("离线时长须为 1 到 720 小时之间的整数")
        note = body.get("note", "")
        if not isinstance(note, str) or len(note) > 300:
            return invalid("备忘最多 300 字")
        note = note.strip()
        timestamp = now()
        with db.transaction(immediate=True) as conn:
            asset = conn.execute(
                "SELECT ip,source,attributes_json FROM soc_assets WHERE id=? AND workspace_id=?",
                (asset_id, workspace_id()),
            ).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            if (not asset["ip"] or asset["source"] != "host-monitor"
                    or not json.loads(asset["attributes_json"] or "{}").get("monitor_enabled", True)):
                return invalid("请先为该 IP 启用持续存活监控", 409)
            conn.execute(
                """INSERT INTO host_offline_reminder_rules(asset_id,delay_hours,note,updated_at)
                VALUES(?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET delay_hours=excluded.delay_hours,
                note=excluded.note,updated_at=excluded.updated_at""",
                (asset_id, hours, note, timestamp),
            )
            audit(conn, g.identity.name, "configure", "host_offline_reminder_rule", asset_id,
                  "设置持续离线提醒", None, {"delay_hours": hours})
        return ok({"delay_hours": hours, "note": note, "updated_at": timestamp})

    @app.delete("/api/v1/assets/<asset_id>/offline-reminder-rule")
    @require_role("operator")
    def disable_asset_reminder_rule(asset_id):
        with db.transaction(immediate=True) as conn:
            changed = conn.execute(
                """DELETE FROM host_offline_reminder_rules WHERE asset_id=?
                AND EXISTS (SELECT 1 FROM soc_assets WHERE id=? AND workspace_id=?)""",
                (asset_id, asset_id, workspace_id()),
            ).rowcount
            if not changed:
                return invalid("当前工作空间内没有此设备的提醒规则", 404)
            audit(conn, g.identity.name, "disable", "host_offline_reminder_rule", asset_id, "停用持续离线提醒")
        return ok({"enabled": False})

    @app.delete("/api/v1/assets/<asset_id>/offline-reminders/<reminder_id>")
    @require_role("operator")
    def cancel_asset_reminder(asset_id, reminder_id):
        with db.transaction(immediate=True) as conn:
            changed = conn.execute(
                """UPDATE host_offline_reminders SET status='cancelled',updated_at=?
                WHERE id=? AND asset_id=? AND status='pending'
                  AND EXISTS (SELECT 1 FROM soc_assets WHERE id=? AND workspace_id=?)""",
                (now(), reminder_id, asset_id, asset_id, workspace_id()),
            ).rowcount
            if not changed:
                return invalid("仅可取消当前工作空间内待检查的提醒", 409)
            audit(conn, g.identity.name, "cancel", "host_offline_reminder", reminder_id, "取消下线提醒")
        return ok({"id": reminder_id, "status": "cancelled"})

    @app.get("/api/v1/assets/<asset_id>/vmware-recovery")
    @require_role("viewer")
    def read_vmware_recovery(asset_id):
        with db.connect() as conn:
            asset = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?",
                                 (asset_id, workspace_id())).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            latest = conn.execute(
                """SELECT status,last_error,updated_at FROM action_outbox
                   WHERE aggregate_type='vmware_recovery' AND aggregate_id=?
                   ORDER BY created_at DESC LIMIT 1""", (asset_id,)).fetchone()
            web = read_web_target(conn, settings, asset_id)
            rule = conn.execute("SELECT delay_hours FROM host_offline_reminder_rules WHERE asset_id=?",
                                (asset_id,)).fetchone()
            defaults = None if rule else workspace_reminder_rule(conn, asset["workspace_id"])
        attrs = json.loads(asset["attributes_json"] or "{}")
        saved = attrs.get("vmware_recovery") or {}
        target = recovery_target(settings, asset, attrs, web)
        trigger = {"mode": "duration", "delay_hours": rule["delay_hours"], "scope": "asset"} if rule else None
        if defaults:
            trigger = {"scope": "workspace", "mode": defaults["mode"]}
            key = "daily_time" if defaults["mode"] == "daily" else "delay_hours"
            trigger[key] = defaults[key]
        return ok({"enabled": bool(saved), "ready": prepared(target),
                   "hard_fallback": saved.get("hard_fallback") is True,
                   "bound": bool(target and saved.get("binding") == binding(target)),
                   "trigger": trigger,
                   "last_run": dict(latest) if latest else None})

    @app.put("/api/v1/assets/<asset_id>/vmware-recovery")
    @require_role("admin")
    def set_vmware_recovery(asset_id):
        body = body_json()
        enabled = body.get("enabled") if isinstance(body, dict) else None
        if type(enabled) is not bool:
            return invalid("请选择是否启用 VMware 自动恢复")
        if "hard_fallback" in body and (not enabled or type(body["hard_fallback"]) is not bool):
            return invalid("请先启用自动恢复，再选择是否允许强制重置")
        with db.transaction(immediate=True) as conn:
            asset = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?",
                                 (asset_id, workspace_id())).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            attrs = json.loads(asset["attributes_json"] or "{}")
            previous = attrs.pop("vmware_recovery", None)
            fallback = False
            if enabled:
                target = recovery_target(settings, asset, attrs, read_web_target(conn, settings, asset_id))
                if not prepared(target):
                    return invalid("请先在监控服务器配置该虚拟机的宿主机、WinRM 证书及凭据", 409)
                target_binding = binding(target)
                same = bool(previous and previous.get("binding") == target_binding)
                fallback = same and previous.get("hard_fallback") is True
                if "hard_fallback" in body:
                    if not same:
                        return invalid("自动恢复已停用或宿主机已变更，请重新打开设置", 409)
                    if body["hard_fallback"] and not asset_mac(attrs):
                        return invalid("请先填写该虚拟机的有效 MAC 地址", 409)
                    fallback = body["hard_fallback"]
                if same and fallback == (previous.get("hard_fallback") is True):
                    attrs["vmware_recovery"] = previous
                else:
                    attrs["vmware_recovery"] = {"binding": target_binding, "approval": str(uuid.uuid4()),
                                                "hard_fallback": fallback}
            conn.execute("UPDATE soc_assets SET attributes_json=?,updated_at=? WHERE id=?",
                         (json.dumps(attrs, ensure_ascii=False), now(), asset_id))
            audit(conn, g.identity.name, "configure", "vmware_recovery", asset_id,
                  "设置持续离线后的 VMware 自动恢复",
                  {"enabled": bool(previous), "hard_fallback": (previous or {}).get("hard_fallback") is True},
                  {"enabled": enabled, "hard_fallback": enabled and fallback})
        return ok({"enabled": enabled, "hard_fallback": enabled and fallback})

    @app.post("/api/v1/assets/<asset_id>/vmware-recovery/restart")
    @require_role("admin")
    def manual_vmware_restart(asset_id):
        if not (request.is_secure or (request.remote_addr in {"127.0.0.1", "::1"}
                and request.host.split(":", 1)[0] in {"127.0.0.1", "localhost"})):
            return invalid("请通过 HTTPS 执行 VMware 手动重启", 403)
        body = body_json()
        reason = body.get("reason") if isinstance(body, dict) else None
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300:
            return invalid("请填写 1 至 300 字的手动重启原因")
        hard_reset = body.get("hard_reset", False)
        if type(hard_reset) is not bool:
            return invalid("请选择有效的重启方式")
        with db.transaction(immediate=True) as conn:
            asset = conn.execute("""
                SELECT a.*,h.last_changed_at AS offline_at,h.last_checked_at,h.last_probe_json
                FROM soc_assets a LEFT JOIN hosts h ON h.ip=a.ip AND h.status='offline'
                WHERE a.id=? AND a.workspace_id=?""", (asset_id, workspace_id())).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            target = recovery_target(settings, asset, json.loads(asset["attributes_json"] or "{}"),
                                     read_web_target(conn, settings, asset_id))
            if not prepared(target):
                return invalid("请先配置该虚拟机的 WinRM 证书、账号及 VMX 路径", 409)
            current = datetime.now(timezone.utc)
            cutoff = (current - timedelta(minutes=10)).isoformat()
            if (not asset["offline_at"] or not asset["last_checked_at"] or asset["last_checked_at"] < cutoff
                    or json.loads(asset["last_probe_json"] or "{}").get("online") is not False):
                return invalid("需要最近 10 分钟的离线探测结果才能提交手动重启", 409)
            pending = conn.execute("""SELECT 1 FROM action_outbox
                WHERE aggregate_type='vmware_recovery' AND aggregate_id=?
                  AND (status IN ('pending','retry','running') OR
                       (status='succeeded' AND last_error IN ('RESET_OK','HARD_RESET_OK','START_OK') AND updated_at>=?))
                LIMIT 1""", (asset_id, cutoff)).fetchone()
            if pending:
                return invalid("已有恢复任务运行中，或最近已执行，请先核对虚拟机状态", 409)
            stamp = current.isoformat()
            task = enqueue_vmware_restart(conn, asset_id, "vmware-manual:" + str(uuid.uuid4()), {
                "manual": True, "hard_reset": hard_reset, "asset_id": asset_id, "ip": asset["ip"], "offline_at": asset["offline_at"],
                "binding": binding(target), "checked_at": stamp,
            }, stamp)
            audit(conn, g.identity.name, "manual_restart", "vmware_recovery", asset_id, reason.strip(),
                  None, {"action_id": task, "status": "pending", "hard_reset": hard_reset})
        return ok({"action_id": task, "status": "pending"}), 202

    @app.post("/api/v1/assets/<asset_id>/vmware-recovery/config/test")
    @require_role("admin")
    def test_vmware_config(asset_id):
        if not (request.is_secure or (request.remote_addr in {"127.0.0.1", "::1"}
                and request.host.split(":", 1)[0] in {"127.0.0.1", "localhost"})):
            return invalid("请通过 HTTPS 执行宿主机命令测试", 403)
        with db.connect() as conn:
            asset = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?",
                                 (asset_id, workspace_id())).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            target = recovery_target(settings, asset, json.loads(asset["attributes_json"] or "{}"),
                                     read_web_target(conn, settings, asset_id))
        if not prepared(target):
            return invalid("请先保存有效的宿主机配置", 409)
        try:
            execute_vmware(target, verify_only=True)
        except RuntimeError as exc:
            return invalid(str(exc), 502)
        stamp = now()
        with db.transaction(immediate=True) as conn:
            current = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?",
                                   (asset_id, workspace_id())).fetchone()
            current_target = recovery_target(settings, current, json.loads(current["attributes_json"] or "{}"),
                                              read_web_target(conn, settings, asset_id)) if current else None
            if not current_target or binding(current_target) != binding(target):
                return invalid("测试期间宿主机配置已变化，请重新测试", 409)
            audit(conn, g.identity.name, "verify_config", "vmware_recovery", asset_id, "WinRM 与 vmrun list 测试通过")
            notice = notification_templates.payload("vmware_recovery", {
                "name": current["name"], "ip": current["ip"], "result": "宿主机配置验证通过，VMX 和 vmrun 路径可访问",
                "playbook": "宿主机命令测试", "time": notification_templates.readable_time(stamp),
            })
            EventService._enqueue(conn, "NOTIFY", "vmware_config", asset_id, notice,
                                  f"vmware-config:{asset_id}:{binding(target)}", 40)
        return ok({"status": "verified", "tested_at": stamp})

    def secure_vmware_configuration():
        return request.is_secure or (
            request.remote_addr in {"127.0.0.1", "::1"}
            and request.host.split(":", 1)[0] in {"localhost", "127.0.0.1"})

    @app.route("/api/v1/assets/<asset_id>/vmware-recovery/config/draft", methods=["PUT", "DELETE"])
    @require_role("admin")
    def vmware_config_draft(asset_id):
        if not secure_vmware_configuration():
            return invalid("请通过 HTTPS 或本机 SSH 隧道暂存宿主机凭据", 403)
        with db.transaction(immediate=True) as conn:
            asset = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?",
                                 (asset_id, workspace_id())).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            key = WEB_DRAFT_PREFIX + asset_id
            if request.method == "DELETE":
                conn.execute("DELETE FROM runtime_settings WHERE name=?", (key,))
                return ok({"discarded": True})
            if asset["asset_type"] != "virtual":
                return invalid("仅虚拟机支持宿主机配置暂存")
            body = body_json()
            if not isinstance(body, dict):
                return invalid("配置格式无效")
            fields = {"username": 200, "password": MAX_DRAFT_PASSWORD_LENGTH, "vmx": 1024, "ca_pem": 16384,
                      "monitor_ip": 64}
            draft = {field: body.get(field, "") for field in fields}
            if any(not isinstance(value, str) or len(value) > fields[field]
                   for field, value in draft.items()):
                return invalid("暂存字段格式或长度无效")
            compatibility = body.get("admin_compatibility", False)
            if type(compatibility) is not bool:
                return invalid("授权兼容选项无效")
            attrs = json.loads(asset["attributes_json"] or "{}")
            host_ip = attrs.get("physical_host_ip") or ""
            previous = read_web_target(conn, settings, asset_id, prefix=WEB_DRAFT_PREFIX)
            if previous is None:
                previous = read_web_target(conn, settings, asset_id)
            previous = previous or {}
            if previous.get("host_ip") == host_ip:
                if not draft["password"] and draft["username"].strip() == previous.get("username"):
                    draft["password"] = previous.get("password", "")
                if not draft["ca_pem"]:
                    draft["ca_pem"] = previous.get("ca_pem", "")
            draft.update(host_ip=host_ip, admin_compatibility=compatibility)
            draft["username"] = draft["username"].strip()
            stamp = now()
            conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                            ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                         (key, json.dumps({"secret": encrypt_secret(settings, draft)}), stamp))
            audit(conn, g.identity.name, "save_draft", "vmware_recovery", asset_id,
                  "暂存 VMware 宿主机配置")
            return ok({"saved": True, "updated_at": stamp})

    @app.route("/api/v1/assets/<asset_id>/vmware-recovery/config", methods=["GET", "PUT"])
    @require_role("admin")
    def vmware_recovery_config(asset_id):
        secure_configuration = secure_vmware_configuration()
        with db.transaction(immediate=request.method == "PUT") as conn:
            asset = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?",
                                 (asset_id, workspace_id())).fetchone()
            if not asset:
                return invalid("资产不存在", 404)
            attrs = json.loads(asset["attributes_json"] or "{}")
            web = read_web_target(conn, settings, asset_id) or {}
            if request.method == "GET":
                host_ip = attrs.get("physical_host_ip") or ""
                if web.get("host_ip") != host_ip:
                    web = {}
                draft = read_web_target(conn, settings, asset_id, prefix=WEB_DRAFT_PREFIX) if secure_configuration else None
                if draft and draft.get("host_ip") == host_ip:
                    draft = {**{field: draft.get(field, "") for field in ("username", "vmx", "ca_pem", "monitor_ip")},
                             "has_password": bool(draft.get("password")),
                             "admin_compatibility": bool(draft.get("admin_compatibility")),
                             "updated_at": draft.get("web_revision")}
                else:
                    draft = None
                return ok({"host_ip": host_ip, "username": web.get("username", ""), "vmx": web.get("vmx", ""),
                           "draft": draft,
                           "has_password": bool(web.get("password")), "has_certificate": bool(web.get("ca_pem")),
                           "secure_configuration": secure_configuration,
                           "monitored": asset["source"] == "host-monitor" and attrs.get("monitor_enabled", True)})
            body = body_json()
            if not isinstance(body, dict):
                return invalid("配置格式无效")
            if not secure_configuration:
                return invalid("请通过 HTTPS 或本机 SSH 隧道打开 Monitor，再保存宿主机凭据", 403)
            try:
                previous = web
                if body.get("use_draft") is True:
                    draft = read_web_target(conn, settings, asset_id, prefix=WEB_DRAFT_PREFIX)
                    if draft and draft.get("host_ip") == (attrs.get("physical_host_ip") or ""):
                        previous = draft
                target = web_target_settings(asset, attrs, body, previous)
            except ValueError as exc:
                return invalid(str(exc))
            if not web or any(target[key] != web.get(key) for key in target):
                timestamp = now()
                conn.execute(
                    """INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                       ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                    (WEB_RECORD_PREFIX + asset_id, json.dumps({"secret": encrypt_secret(settings, target)}), timestamp))
                attrs.pop("vmware_recovery", None)
                conn.execute("UPDATE soc_assets SET attributes_json=?,updated_at=? WHERE id=?",
                             (json.dumps(attrs, ensure_ascii=False), timestamp, asset_id))
                audit(conn, g.identity.name, "configure", "vmware_recovery", asset_id, "保存 VMware 宿主机配置",
                      None, {"host_ip": target["host_ip"], "enabled": False})
            conn.execute("DELETE FROM runtime_settings WHERE name=?", (WEB_DRAFT_PREFIX + asset_id,))
            return ok({"saved": True})

    @app.post("/api/v1/assets/network-inventory")
    @require_role("admin")
    def assets_network_inventory_import():
        body = body_json()
        rows = body.get("rows", [])
        if not isinstance(rows, list) or not rows or len(rows) > 1000:
            return invalid("网络资产清单必须包含 1-1000 条记录")
        timestamp = now(); normalized = []
        for item in rows:
            if not isinstance(item, dict):
                return invalid("网络资产清单记录格式无效")
            try:
                ip = str(ipaddress.ip_address(str(item.get("ip", "")).strip()))
                parent = (str(ipaddress.ip_address(str(item["physical_host_ip"]).strip()))
                          if item.get("physical_host_ip") else "")
            except ValueError:
                return invalid("网络资产清单中存在无效 IP")
            compact_mac = re.sub(r"[^0-9a-fA-F]", "", str(item.get("mac_address", "")))
            if compact_mac and len(compact_mac) != 12:
                return invalid(f"{ip} 的 MAC 地址格式无效")
            mac = ":".join(compact_mac[i:i + 2] for i in range(0, 12, 2)).lower() if compact_mac else ""
            normalized.append({
                "ip": ip, "mac_address": mac, "physical_host_ip": parent,
                "vlan": str(item.get("vlan", ""))[:30], "interface": str(item.get("interface", ""))[:100],
                "arp_type": str(item.get("arp_type", ""))[:30],
                "source": str(item.get("source", body.get("source", "manual-network-inventory")))[:200],
                "observed_at": str(item.get("observed_at", body.get("observed_at", timestamp)))[:40],
            })
        matched = 0; matched_ips = set()
        with db.transaction(immediate=True) as conn:
            for item in normalized:
                conn.execute("""INSERT INTO asset_network_inventory(ip,mac_address,physical_host_ip,vlan,interface,
                             arp_type,source,observed_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)
                             ON CONFLICT(ip) DO UPDATE SET
                             mac_address=CASE WHEN excluded.mac_address<>'' THEN excluded.mac_address ELSE mac_address END,
                             physical_host_ip=CASE WHEN excluded.physical_host_ip<>'' THEN excluded.physical_host_ip ELSE physical_host_ip END,
                             vlan=CASE WHEN excluded.vlan<>'' THEN excluded.vlan ELSE vlan END,
                             interface=CASE WHEN excluded.interface<>'' THEN excluded.interface ELSE interface END,
                             arp_type=CASE WHEN excluded.arp_type<>'' THEN excluded.arp_type ELSE arp_type END,
                             source=excluded.source,observed_at=excluded.observed_at,updated_at=excluded.updated_at""",
                             (item["ip"], item["mac_address"], item["physical_host_ip"], item["vlan"],
                              item["interface"], item["arp_type"], item["source"], item["observed_at"], timestamp))
                assets = conn.execute("SELECT id,attributes_json FROM soc_assets WHERE ip=?", (item["ip"],)).fetchall()
                if assets:
                    matched_ips.add(item["ip"])
                for asset in assets:
                    try:
                        attrs = json.loads(asset["attributes_json"] or "{}")
                    except json.JSONDecodeError:
                        attrs = {}
                    if item["mac_address"]:
                        attrs["mac_address"] = item["mac_address"]
                    if item["physical_host_ip"]:
                        attrs["physical_host_ip"] = item["physical_host_ip"]
                    attrs["network_inventory_source"] = item["source"]
                    attrs["network_inventory_observed_at"] = item["observed_at"]
                    conn.execute("UPDATE soc_assets SET attributes_json=?,updated_at=? WHERE id=?",
                                 (json.dumps(attrs, ensure_ascii=False), timestamp, asset["id"]))
                    matched += 1
            audit(conn, g.identity.name, "import", "asset_network_inventory", "bulk",
                  str(body.get("reason", "导入现网 ARP/MAC 与虚拟机宿主关系")), None,
                  {"records": len(normalized), "matched_assets": matched})
        return ok({"imported": len(normalized), "matched_assets": matched,
                   "unmatched_inventory": len(normalized) - len(matched_ips)})

    @app.post("/api/v1/assets")
    @require_role("operator")
    def assets_create():
        body = body_json(); ws = workspace_id()
        name = str(body.get("name", "")).strip(); asset_type = str(body.get("asset_type", "")).strip()
        criticality = str(body.get("criticality", "medium"))
        try:
            ip = str(ipaddress.ip_address(str(body["ip"]))) if body.get("ip") else None
        except ValueError:
            return invalid("资产 IP 地址无效")
        if not workspace_exists(ws) or not name or not asset_type or criticality not in SEVERITIES:
            return invalid("资产名称、类型、重要性或工作空间无效")
        item_id, timestamp = str(uuid.uuid4()), now()
        attributes = body.get("attributes", {}) if isinstance(body.get("attributes", {}), dict) else {}
        attributes.pop("vmware_recovery", None)
        tags = body.get("tags", attributes.get("tags", []))
        if isinstance(tags, str):
            tags = [item.strip() for item in re.split(r"[,，]", tags) if item.strip()]
        attributes["tags"] = list(dict.fromkeys(str(item)[:50] for item in tags))[:20]
        compact_mac = re.sub(r"[^0-9a-fA-F]", "", str(body.get("mac_address", attributes.get("mac_address", ""))))
        if compact_mac and len(compact_mac) != 12:
            return invalid("MAC 地址格式无效")
        if compact_mac:
            attributes["mac_address"] = ":".join(compact_mac[i:i + 2] for i in range(0, 12, 2)).lower()
        try:
            parent_value = str(body.get("physical_host_ip", attributes.get("physical_host_ip", ""))).strip()
            parent_ip = str(ipaddress.ip_address(parent_value)) if parent_value else ""
        except ValueError:
            return invalid("归属物理机 IP 无效")
        if parent_ip:
            attributes["physical_host_ip"] = parent_ip
        monitor_enabled = bool(body.get("monitor_enabled", attributes.get("monitor_enabled", False)))
        probe = body.get("probe", attributes.get("probe", {}))
        probe = probe if isinstance(probe, dict) else {}
        methods = [item for item in probe.get("methods", ["icmp"]) if item in {"icmp", "tcp"}]
        try:
            ports = sorted(set(int(item) for item in probe.get("ports", [])))
        except (TypeError, ValueError):
            return invalid("TCP 探测端口格式无效")
        if any(port < 1 or port > 65535 for port in ports) or len(ports) > 10:
            return invalid("TCP 探测端口必须在 1-65535，最多 10 个")
        if monitor_enabled and (not ip or not methods or ("tcp" in methods and not ports)):
            return invalid("启用在线监控时必须配置有效 IP 和探测方式")
        probe.update({"methods": methods, "ports": ports,
                      "success_policy": "any",
                      "failures": max(2, min(20, int(probe.get("failures", 4))))})
        attributes.update({"monitor_enabled": monitor_enabled, "probe": probe})
        if monitor_enabled:
            result = _probe_asset(ip, probe)
            if not result["online"]:
                return invalid("连通性校验未通过，未启用持续监控：" + result["detail"], 409)
        with db.transaction(immediate=True) as conn:
            try:
                conn.execute("""INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,hostname,site,owner,criticality,
                          status,source,attributes_json,last_seen_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (item_id, ws, name, asset_type, ip, body.get("hostname"),
                          str(body.get("site", ""))[:200], str(body.get("owner", ""))[:200], criticality,
                          "online" if monitor_enabled else str(body.get("status", "unknown"))[:30],
                          "host-monitor" if monitor_enabled else str(body.get("source", "manual"))[:100],
                          json.dumps(attributes, ensure_ascii=False), body.get("last_seen_at"), timestamp, timestamp))
            except Exception as exc:
                if "UNIQUE" in str(exc).upper():
                    return invalid("该工作空间中已存在相同 IP 的资产", 409)
                raise
            if monitor_enabled:
                conn.execute("""INSERT INTO hosts(ip,name,kind,site,status,consecutive_failures,last_checked_at,last_changed_at)
                    VALUES(?,?,?,?, 'online',0,?,?) ON CONFLICT(ip) DO UPDATE SET name=excluded.name,
                    kind=excluded.kind,site=excluded.site""",
                    (ip, name, asset_type, str(body.get("site", ""))[:200], timestamp, timestamp))
            audit(conn, g.identity.name, "create", "asset", item_id, str(body.get("reason", "新增资产")), None, body)
        return ok({"id": item_id})

    @app.put("/api/v1/assets/<item_id>")
    @require_role("operator")
    def assets_update(item_id):
        body = body_json(); ws = workspace_id()
        name, asset_type = str(body.get("name", "")).strip(), str(body.get("asset_type", "")).strip()
        criticality = str(body.get("criticality", "medium"))
        if not name or not asset_type or criticality not in SEVERITIES:
            return invalid("资产名称、类型或重要性无效")
        with db.connect() as conn:
            before = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?", (item_id, ws)).fetchone()
        if not before:
            return invalid("资产不存在", 404)
        attrs = json.loads(before["attributes_json"] or "{}")
        tags = body.get("tags", attrs.get("tags", [])); tags = [x.strip() for x in re.split(r"[,，]", tags)] if isinstance(tags, str) else list(tags)
        attrs["tags"] = list(dict.fromkeys(str(x)[:50] for x in tags if str(x).strip()))[:20]
        compact_mac = re.sub(r"[^0-9a-fA-F]", "", str(body.get("mac_address", attrs.get("mac_address", ""))))
        if compact_mac and len(compact_mac) != 12:
            return invalid("MAC 地址格式无效")
        if compact_mac:
            attrs["mac_address"] = ":".join(compact_mac[i:i + 2] for i in range(0, 12, 2)).lower()
        elif "mac_address" in body:
            attrs.pop("mac_address", None)
        try:
            parent_value = str(body.get("physical_host_ip", attrs.get("physical_host_ip", ""))).strip()
            parent_ip = str(ipaddress.ip_address(parent_value)) if parent_value else ""
        except ValueError:
            return invalid("归属物理机 IP 无效")
        if parent_ip:
            attrs["physical_host_ip"] = parent_ip
        elif "physical_host_ip" in body:
            attrs.pop("physical_host_ip", None)
        monitor_enabled = bool(body.get(
            "monitor_enabled", attrs.get("monitor_enabled", before["source"] == "host-monitor")
        ))
        probe = body.get("probe", attrs.get("probe", {}))
        probe = probe if isinstance(probe, dict) else {}
        methods = list(dict.fromkeys(item for item in probe.get("methods", ["icmp"])
                                     if item in {"icmp", "tcp"}))
        try:
            ports = sorted(set(int(item) for item in probe.get("ports", [])))
            failures = max(2, min(20, int(probe.get("failures", 4))))
            timeout = max(1, min(15, float(probe.get("timeout_seconds", 5))))
        except (TypeError, ValueError):
            return invalid("TCP 探测端口或超时时间无效")
        if any(port < 1 or port > 65535 for port in ports) or len(ports) > 10:
            return invalid("TCP 探测端口必须在 1-65535，最多 10 个")
        if monitor_enabled and (not before["ip"] or not methods or ("tcp" in methods and not ports)):
            return invalid("启用在线监控时必须配置有效 IP 和探测方式")
        probe = {**probe, "methods": methods, "ports": ports,
                 "success_policy": "any",
                 "failures": failures, "timeout_seconds": timeout}
        attrs.update({"monitor_enabled": monitor_enabled, "probe": probe})
        probe_result = _probe_asset(before["ip"], probe) if monitor_enabled else None
        if probe_result and not probe_result["online"]:
            return invalid("连通性校验未通过，未更新持续监控：" + probe_result["detail"], 409)
        with db.transaction(immediate=True) as conn:
            current = conn.execute("SELECT * FROM soc_assets WHERE id=? AND workspace_id=?", (item_id, ws)).fetchone()
            if not current:
                return invalid("资产不存在", 404)
            current_attrs = json.loads(current["attributes_json"] or "{}")
            attrs.pop("vmware_recovery", None)
            if (current_attrs.get("vmware_recovery") and monitor_enabled and asset_type == "virtual"
                    and attrs.get("physical_host_ip") == current_attrs.get("physical_host_ip")):
                attrs["vmware_recovery"] = current_attrs["vmware_recovery"]
            timestamp = now()
            source = "host-monitor" if monitor_enabled else current["source"]
            status = "online" if monitor_enabled else current["status"]
            conn.execute("""UPDATE soc_assets SET name=?,asset_type=?,hostname=?,site=?,owner=?,criticality=?,
                         status=?,source=?,attributes_json=?,last_seen_at=CASE WHEN ? THEN ? ELSE last_seen_at END,
                         updated_at=? WHERE id=?""",
                         (name, asset_type, body.get("hostname", current["hostname"]), str(body.get("site", current["site"] or ""))[:200],
                          str(body.get("owner", current["owner"] or ""))[:200], criticality,
                          status, source, json.dumps(attrs, ensure_ascii=False), int(monitor_enabled), timestamp,
                          timestamp, item_id))
            if monitor_enabled:
                conn.execute("""INSERT INTO hosts(ip,name,kind,site,status,consecutive_failures,last_checked_at,last_changed_at)
                    VALUES(?,?,?,?, 'online',0,?,?) ON CONFLICT(ip) DO UPDATE SET name=excluded.name,
                    kind=excluded.kind,site=excluded.site,status='online',consecutive_failures=0,
                    last_checked_at=excluded.last_checked_at,
                    last_changed_at=CASE WHEN hosts.status<>'online' THEN excluded.last_changed_at ELSE hosts.last_changed_at END""",
                    (current["ip"], name, asset_type, str(body.get("site", current["site"] or ""))[:200],
                     timestamp, timestamp))
            elif current["source"] == "host-monitor":
                conn.execute("UPDATE hosts SET name=?,kind=?,site=? WHERE ip=?",
                             (name, asset_type, str(body.get("site", current["site"] or ""))[:200], current["ip"]))
            audit(conn, g.identity.name, "update", "asset", item_id, str(body.get("reason", "编辑资产")),
                  dict(current), {"name": name, "asset_type": asset_type,
                                 "monitor_enabled": monitor_enabled, "probe": probe})
        return ok({"id": item_id, "monitor_enabled": monitor_enabled,
                   "probe": probe_result or {"online": False, "detail": "monitor disabled"}})

    def _probe_asset(ip: str, probe: dict) -> dict:
        results, details, tcp_results = [], [], {}
        icmp_result = None
        if "icmp" in probe.get("methods", []):
            online, loss, latency, detail = ping(ip, count=2, timeout_seconds=1, loss_threshold=.75)
            if not online:
                online, loss, latency, detail = ping(ip, count=2, timeout_seconds=1, loss_threshold=.75)
            results.append(online); details.append(f"ICMP={'成功' if online else '失败'}" +
                                                   (f" {latency:.1f}ms" if latency is not None else ""))
            icmp_result = {"online": online, "loss_rate": loss, "latency_ms": latency}
            if online:
                ttl = re.search(r"\bttl\s*[=:]\s*(\d{1,3})\b",detail or "",re.I)
                if ttl and 1 <= int(ttl[1]) <= 255:
                    icmp_result["ttl"] = int(ttl[1])
        if "tcp" in probe.get("methods", []):
            for port in probe.get("ports", []):
                online, detail = tcp_connect(ip, port, float(probe.get("timeout_seconds", 5)))
                results.append(online); details.append(detail)
                tcp_results[str(port)] = online
        online = any(results)
        return {"online": bool(results) and online, "detail": "; ".join(details),
                "icmp": icmp_result, "tcp": tcp_results}

    @app.post("/api/v1/assets/probe")
    @require_role("operator")
    def assets_probe():
        body = body_json()
        try:
            ip = str(ipaddress.ip_address(str(body.get("ip", ""))))
            ports = [int(item) for item in body.get("ports", [])]
        except (ValueError, TypeError):
            return invalid("IP 或 TCP 端口无效")
        methods = [item for item in body.get("methods", []) if item in {"icmp", "tcp"}]
        if not methods or any(port < 1 or port > 65535 for port in ports):
            return invalid("至少选择一种探测方式，并使用有效端口")
        return ok(_probe_asset(ip, {"methods": methods, "ports": ports,
                                    "success_policy": body.get("success_policy", "any")}))

    def save_discovery(conn,body,ws,actor,result):
        created=existing=0;stamp=now();site=str(body.get('site',''))[:200]
        tags=body.get('tags',['自动探测'])
        if isinstance(tags,str):tags=[x.strip() for x in re.split('[,，]',tags) if x.strip()]
        for item in result['assets']:
            if conn.execute('SELECT id FROM soc_assets WHERE workspace_id=? AND ip=?',(ws,item['ip'])).fetchone():
                existing+=1;continue
            attrs={'tags':list(dict.fromkeys([*tags,item['os_guess']]))[:20],'os_guess':item['os_guess'],
                'discovered_network':body['network'],'monitor_enabled':True,
                'probe':{**body['_probe'],'failures':4,'recovery_successes':2,'icmp_attempts':2}}
            attrs["ttl"] = item.get("ttl")
            kind = item.get("asset_type","server")
            name = f"网络设备 {item['ip']}" if kind == "network" else f"{item['os_guess']}主机 {item['ip']}"
            conn.execute('''INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,site,criticality,status,source,attributes_json,last_seen_at,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'medium','online','host-monitor',?,?,?,?)''',
                (str(uuid.uuid4()),ws,name,kind,item['ip'],site,json.dumps(attrs,ensure_ascii=False),stamp,stamp,stamp))
            conn.execute("INSERT INTO hosts(ip,name,kind,site,status,consecutive_failures,last_checked_at,last_changed_at) VALUES(?,?,?,?,'online',0,?,?) ON CONFLICT(ip) DO NOTHING",(item['ip'],name,kind,site,stamp,stamp))
            created+=1
        result={**result,'created':created,'existing':existing}
        conn.execute('''INSERT INTO audit_logs(actor,action,target_type,target_id,reason,after_json,created_at)
            VALUES(?,'discover','asset_network',?,?,?,?)''',(actor,body['network'],str(body.get('reason','Web网段探测')),json.dumps(result),stamp))
        return result

    discovery_jobs=DiscoveryJobs(db,_probe_asset,save_discovery)
    app.extensions['discovery_jobs']=discovery_jobs

    @app.get('/api/v1/assets/discovery-jobs/<job_id>')
    @require_role('operator')
    def discovery_job_status(job_id):
        job=discovery_jobs.get(job_id,workspace_id())
        return ok(job) if job else invalid('任务不存在',404)

    @app.post('/api/v1/assets/discovery-jobs/<job_id>/retry-save')
    @require_role('operator')
    def discovery_job_retry(job_id):
        try:return ok(discovery_jobs.retry(job_id,workspace_id()))
        except ValueError as exc:return invalid(str(exc),409)

    @app.post("/api/v1/assets/discover")
    @require_role("operator")
    def assets_discover():
        body = body_json(); ws = workspace_id()
        if not workspace_exists(ws):return invalid('工作空间不存在',404)
        try:
            network = validate_network(body.get('network',''))
        except ValueError:
            return invalid("请输入 RFC1918 内网 /24 或更小网段，最多256个地址")
        if body.get('async'):
            try:return ok(discovery_jobs.submit(body,ws,g.identity.name)),202
            except (ValueError,TypeError) as exc:return invalid(str(exc))
        if network.version != 4 or not network.is_private:
            return invalid("自动探测仅允许 RFC1918 内部 IPv4 网段")
        hosts = [str(ip) for ip in network.hosts()]
        if not hosts or len(hosts) > 256:
            return invalid("单次探测最多 256 个主机地址，请使用 /24 或更小网段")
        ping_enabled = bool(body.get("ping", True))
        ports = []
        if body.get("ssh", True): ports.append(22)
        if body.get("rdp", True): ports.append(3389)
        methods = (["icmp"] if ping_enabled else []) + (["tcp"] if ports else [])
        if not methods:
            return invalid("请至少选择 Ping、SSH 22 或 RDP 3389 中的一项")
        try:
            workers = max(1, min(64, int(body.get("workers", 32))))
            timeout = max(.5, min(5.0, float(body.get("timeout_seconds", 1.5))))
        except (TypeError, ValueError):
            return invalid("探测并发数或超时时间无效")
        probe = {"methods": methods, "ports": ports, "success_policy": "any",
                 "timeout_seconds": timeout}
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(hosts))) as pool:
            results = list(pool.map(lambda ip: (ip, _probe_asset(ip, probe)), hosts))
        online = []
        for ip, result in results:
            if not result["online"]:
                continue
            tcp = result.get("tcp", {})
            online.append(discovered_asset(ip, result))
        created, existing = 0, 0
        timestamp = now(); site = str(body.get("site", ""))[:200]
        tags = body.get("tags", ["自动探测"])
        if isinstance(tags, str):
            tags = [item.strip() for item in re.split(r"[,，]", tags) if item.strip()]
        with db.transaction(immediate=True, retries=8) as conn:
            for item in online:
                row = conn.execute("SELECT id FROM soc_assets WHERE workspace_id=? AND ip=?", (ws, item["ip"])).fetchone()
                if row:
                    existing += 1
                    continue
                item_id = str(uuid.uuid4())
                attributes = {"tags": list(dict.fromkeys([*tags, item["os_guess"]]))[:20],
                              "os_guess": item["os_guess"], "discovered_network": str(network),
                              "monitor_enabled": True,
                              "probe": {**probe, "failures": 4, "recovery_successes": 2,
                                        "icmp_attempts": 2}}
                attributes["ttl"] = item.get("ttl")
                name = f"网络设备 {item['ip']}" if item["asset_type"] == "network" else f"{item['os_guess']}主机 {item['ip']}" if item["os_guess"] != "未知" else f"待识别主机 {item['ip']}"
                conn.execute("""INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,site,criticality,
                             status,source,attributes_json,last_seen_at,created_at,updated_at)
                             VALUES(?,?,?,?,?,?,'medium','online','host-monitor',?,?,?,?)""",
                             (item_id, ws, name, item["asset_type"], item["ip"], site,
                              json.dumps(attributes, ensure_ascii=False), timestamp, timestamp, timestamp))
                conn.execute("""INSERT INTO hosts(ip,name,kind,site,status,consecutive_failures,last_checked_at,last_changed_at)
                             VALUES(?,?,?,?,'online',0,?,?) ON CONFLICT(ip) DO NOTHING""",
                             (item["ip"], name, item["asset_type"], site, timestamp, timestamp))
                created += 1
            audit(conn, g.identity.name, "discover", "asset_network", str(network),
                  str(body.get("reason", "Web 网段自动探测")), None,
                  {"scanned": len(hosts), "online": len(online), "created": created, "existing": existing,
                   "methods": methods, "ports": ports})
        return ok({"network": str(network), "scanned": len(hosts), "online": len(online),
                   "created": created, "existing": existing, "assets": online})

    @app.get("/api/v1/assets/template.csv")
    @require_role("viewer")
    def assets_template():
        output = io.StringIO(); writer = csv.writer(output)
        writer.writerow(["name", "ip", "asset_type", "site", "criticality", "tags",
                         "monitor_enabled", "probe_methods", "tcp_ports"])
        writer.writerow(["示例业务服务器", "192.168.10.10", "virtual", "示例机房", "medium",
                         "业务系统,数据库", "false", "icmp", ""])
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=monitor3-assets-template.csv"})

    @app.post("/api/v1/assets/import")
    @require_role("operator")
    def assets_import():
        upload = request.files.get("file")
        if not upload:
            return invalid("请选择 CSV 资产模板文件")
        try:
            rows = list(csv.DictReader(io.StringIO(upload.read().decode("utf-8-sig"))))
        except (UnicodeDecodeError, csv.Error):
            return invalid("CSV 文件编码或格式无效")
        if len(rows) > 2000:
            return invalid("单次最多导入 2000 条资产")
        created, errors = 0, []
        timestamp, ws = now(), workspace_id()
        with db.transaction(immediate=True) as conn:
            for index, row in enumerate(rows, 2):
                try:
                    ip = str(ipaddress.ip_address(row.get("ip", ""))) if row.get("ip") else None
                    name = str(row.get("name", "")).strip(); asset_type = str(row.get("asset_type", "")).strip()
                    if not name or not asset_type:
                        raise ValueError("名称和类型不能为空")
                    tags = [item.strip() for item in re.split(r"[,，]", row.get("tags", "")) if item.strip()]
                    attributes = {"tags": tags[:20], "monitor_enabled": False,
                                  "imported_probe": {"methods": row.get("probe_methods", "icmp").split(","),
                                                     "ports": row.get("tcp_ports", "").split(",")}}
                    conn.execute("""INSERT INTO soc_assets(id,workspace_id,name,asset_type,ip,site,criticality,
                        status,source,attributes_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'unknown','template-import',?,?,?)""",
                        (str(uuid.uuid4()), ws, name, asset_type, ip, row.get("site", "")[:200],
                         row.get("criticality", "medium"), json.dumps(attributes, ensure_ascii=False), timestamp, timestamp))
                    created += 1
                except Exception as exc:
                    errors.append({"row": index, "error": str(exc)[:160]})
        return ok({"created": created, "failed": len(errors), "errors": errors[:50]})

    @app.get("/api/v1/vulnerabilities")
    @require_role("viewer")
    def vulnerabilities_list():
        clauses, params = ["v.workspace_id=?"], [workspace_id()]
        add_like_filter(clauses, params, "a.ip", "ip")
        add_like_filter(clauses, params, "a.name", "asset")
        add_exact_filter(clauses, params, "v.severity", "severity")
        add_exact_filter(clauses, params, "v.status", "status")
        add_time_filters(clauses, params, "v.discovered_at")
        add_text_search(clauses, params, ("v.cve", "v.title", "a.name", "a.ip", "v.source"))
        return paged_query("""SELECT v.*,a.name AS asset_name,a.ip AS asset_ip FROM vulnerabilities v
                           LEFT JOIN soc_assets a ON a.id=v.asset_id""" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           """ ORDER BY CASE v.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 ELSE 3 END,
                           v.discovered_at DESC""", tuple(params))

    @app.post("/api/v1/vulnerabilities")
    @require_role("operator")
    def vulnerabilities_create():
        body = body_json(); ws = workspace_id(); title = str(body.get("title", "")).strip()
        severity = str(body.get("severity", "medium"))
        if not title or severity not in SEVERITIES or not workspace_exists(ws):
            return invalid("漏洞标题、等级或工作空间无效")
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO vulnerabilities(id,workspace_id,asset_id,cve,title,severity,cvss,status,
                          remediation,source,discovered_at,due_at,updated_at) VALUES(?,?,?,?,?,?,?,'open',?,?,?,?,?)""",
                         (item_id, ws, body.get("asset_id"), body.get("cve"), title, severity, body.get("cvss"),
                          str(body.get("remediation", ""))[:2000], str(body.get("source", "manual"))[:100],
                          timestamp, body.get("due_at"), timestamp))
            audit(conn, g.identity.name, "create", "vulnerability", item_id,
                  str(body.get("reason", "录入漏洞")), None, body)
        return ok({"id": item_id})

    @app.get("/api/v1/baselines")
    @require_role("viewer")
    def baselines_list():
        clauses, params = ["b.workspace_id=?"], [workspace_id()]
        add_like_filter(clauses, params, "a.ip", "ip")
        add_like_filter(clauses, params, "a.name", "asset")
        add_exact_filter(clauses, params, "b.severity", "severity")
        add_exact_filter(clauses, params, "b.status", "status")
        add_like_filter(clauses, params, "b.standard", "standard")
        add_time_filters(clauses, params, "b.checked_at")
        add_text_search(clauses, params, ("b.title", "b.standard", "b.control_id", "a.name", "a.ip"))
        return paged_query("""SELECT b.*,a.name AS asset_name,a.ip AS asset_ip FROM baseline_findings b
                           LEFT JOIN soc_assets a ON a.id=b.asset_id""" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY b.checked_at DESC", tuple(params))

    @app.post("/api/v1/baselines")
    @require_role("operator")
    def baselines_create():
        body = body_json(); ws = workspace_id()
        severity, status = str(body.get("severity", "medium")), str(body.get("status", "failed"))
        if (not all(str(body.get(key, "")).strip() for key in ("standard", "control_id", "title"))
                or severity not in SEVERITIES or status not in {"passed", "failed", "waived", "unknown"}
                or not workspace_exists(ws)):
            return invalid("合规标准、检查项和标题不能为空")
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO baseline_findings(id,workspace_id,asset_id,standard,control_id,title,severity,
                          status,evidence,recommendation,checked_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (item_id, ws, body.get("asset_id"), str(body["standard"])[:100], str(body["control_id"])[:100],
                          str(body["title"])[:300], severity, status,
                          str(body.get("evidence", ""))[:4000], str(body.get("recommendation", ""))[:4000], timestamp, timestamp))
            audit(conn, g.identity.name, "create", "baseline", item_id,
                  str(body.get("reason", "录入基线检查结果")), None, body)
        return ok({"id": item_id})

    @app.get("/api/v1/alerts")
    @require_role("viewer")
    def alerts_list():
        clauses, params = ["a.workspace_id=?"], [workspace_id()]
        try:
            add_time_filters(clauses, params, "a.occurred_at", beijing_dates=True)
        except (ValueError, OverflowError):
            return invalid("请输入有效的告警日期")
        add_like_filter(clauses, params, "a.src_ip", "src_ip")
        add_like_filter(clauses, params, "a.dst_ip", "dst_ip")
        add_like_filter(clauses, params, "a.source", "source")
        add_like_filter(clauses, params, "a.title", "title")
        add_exact_filter(clauses, params, "a.severity", "severity")
        status = query_text("status")
        if status == "not_closed":
            clauses.append("a.status <> 'closed'")
        elif status and status != "all":
            add_exact_filter(clauses, params, "a.status", "status")
        add_like_filter(clauses, params, "a.mitre_technique", "mitre")
        add_text_search(clauses, params, ("a.title", "a.source", "a.src_ip", "a.dst_ip", "a.mitre_tactic", "a.mitre_technique"))
        return paged_query(
            """SELECT a.*,
            json_extract(e.attributes_json,'$.source_location') AS source_location,
              json_extract(e.attributes_json,'$.src_location') AS legacy_source_location,
              (SELECT d.location FROM policy_decisions d
               WHERE d.event_id=a.event_id ORDER BY d.created_at DESC LIMIT 1) AS decision_source_location
            FROM soc_alerts a LEFT JOIN security_events e ON e.id=a.event_id
            """ + where_clause(clauses) + " ORDER BY a.occurred_at DESC", tuple(params), source_locations=True,  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
            count_sql="SELECT COUNT(*) FROM soc_alerts a" + where_clause(clauses),  # nosec B608 # Fixed alert columns, filter values bound via params.
        )

    @app.get("/api/v1/alerts/<item_id>/investigation")
    @require_role("viewer")
    def alert_investigation(item_id):
        ws = workspace_id()
        with db.connect() as conn:
            conn.execute("BEGIN")
            alert = conn.execute("""SELECT id, title, source, src_ip, dst_ip, severity, status,
                assignee, resolution, occurred_at, event_id, mitre_technique
                FROM soc_alerts WHERE id=? AND workspace_id=?""", (item_id, ws)).fetchone()
            if not alert:
                return invalid("告警不存在", 404)
            event = conn.execute("""SELECT id, device_id, source, category, vendor_category,
                occurred_at, received_at FROM security_events WHERE id=?""", (alert["event_id"],)).fetchone()
            decisions = [dict(row) for row in conn.execute("""SELECT decision, rule_id, rule_version,
                reason, window_count, location, created_at FROM policy_decisions
                WHERE event_id=? ORDER BY created_at DESC, id DESC LIMIT 20""", (alert["event_id"],))]
            history = [dict(row) for row in conn.execute("""SELECT actor, action, substr(reason,1,1000) AS reason,
                CASE WHEN json_valid(after_json) THEN json_extract(after_json,'$.status') END AS status,
                created_at FROM audit_logs WHERE target_type='alert' AND target_id=?
                ORDER BY id DESC LIMIT 50""", (item_id,))]
            related = []
            source_ip = alert["src_ip"]
            try:
                ipaddress.ip_address(source_ip or "")
                occurred_at = datetime.fromisoformat(alert["occurred_at"])
            except ValueError:
                source_ip = None
            if source_ip:
                window = timedelta(hours=24)
                related = [dict(row) for row in conn.execute("""SELECT id, title, source, dst_ip,
                    severity, status, occurred_at FROM soc_alerts
                    WHERE workspace_id=? AND occurred_at BETWEEN ? AND ? AND src_ip=? AND id<>?
                    ORDER BY occurred_at DESC, id DESC LIMIT 20""",
                    (ws, (occurred_at - window).isoformat(), (occurred_at + window).isoformat(),
                     source_ip, item_id))]
        return ok({"alert": dict(alert), "event": dict(event) if event else None, "decisions": decisions,
                   "history": history, "related_alerts": related})

    @app.post("/api/v1/alerts/<item_id>/investigation/notes")
    @require_role("operator")
    def add_alert_investigation_note(item_id):
        body = body_json()
        note = body.get("note") if isinstance(body, dict) else None
        if not isinstance(note, str) or not 1 <= len(note.strip()) <= 1000:
            return invalid("请输入 1–1000 字的研判备注")
        with db.transaction(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM soc_alerts WHERE id=? AND workspace_id=?",
                                (item_id, workspace_id())).fetchone():
                return invalid("告警不存在", 404)
            audit(conn, g.identity.name, "investigation_note", "alert", item_id, note.strip())
        return ok({"id": item_id})

    @app.post("/api/v1/alerts/batch-status")
    @require_role("operator")
    def alerts_batch_status():
        body = body_json(); status = str(body.get("status", "")); reason = str(body.get("reason", "")).strip()
        ids = list(dict.fromkeys(str(item) for item in body.get("ids", []) if str(item).strip()))
        if status not in {"open", "investigating", "closed", "suppressed"} or not reason:
            return invalid("告警状态和操作原因无效")
        if not ids or len(ids) > 200:
            return invalid("请选择 1-200 条告警")
        placeholders = ",".join("?" for _ in ids)
        with db.transaction(immediate=True) as conn:
            rows = [dict(row) for row in conn.execute(
                f"SELECT * FROM soc_alerts WHERE workspace_id=? AND id IN ({placeholders})",  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                (workspace_id(), *ids),
            )]
            timestamp = now()
            for before in rows:
                conn.execute("UPDATE soc_alerts SET status=?,assignee=?,resolution=?,updated_at=? WHERE id=?",
                             (status, g.identity.name, reason[:1000], timestamp, before["id"]))
                audit(conn, g.identity.name, "status", "alert", before["id"], reason,
                      before, {"status": status, "batch": True})
        return ok({"requested": len(ids), "updated": len(rows), "status": status})

    @app.post("/api/v1/alerts/<item_id>/status")
    @require_role("operator")
    def alert_status(item_id):
        body = body_json(); status = str(body.get("status", ""))
        if status not in {"open", "investigating", "closed", "suppressed"} or not str(body.get("reason", "")).strip():
            return invalid("告警状态和操作原因无效")
        with db.transaction(immediate=True) as conn:
            before = conn.execute("SELECT * FROM soc_alerts WHERE id=? AND workspace_id=?", (item_id, workspace_id())).fetchone()
            if not before:
                return invalid("告警不存在", 404)
            conn.execute("UPDATE soc_alerts SET status=?,assignee=?,resolution=?,updated_at=? WHERE id=?",
                         (status, g.identity.name, str(body.get("reason"))[:1000], now(), item_id))
            audit(conn, g.identity.name, "status", "alert", item_id, str(body["reason"]), dict(before), {"status": status})
        return ok({"id": item_id, "status": status})

    @app.get("/api/v1/threat-models/correlations")
    @require_role("viewer")
    def threat_correlations_preview():
        from monitor.services.threat_correlations import preview_correlations

        with db.connect() as conn:
            return ok(preview_correlations(conn, workspace_id()))

    @app.get("/api/v1/threat-models")
    @require_role("viewer")
    def threat_models_list():
        clauses, params = ["workspace_id=?"], [workspace_id()]
        add_exact_filter(clauses, params, "enabled", "enabled")
        add_exact_filter(clauses, params, "severity", "severity")
        add_like_filter(clauses, params, "mitre_technique", "mitre")
        add_text_search(clauses, params, ("name", "description", "mitre_tactic", "mitre_technique"))
        return paged_query("SELECT * FROM threat_models" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY enabled DESC,name", tuple(params))

    @app.post("/api/v1/threat-models")
    @require_role("operator")
    def threat_models_create():
        body = body_json(); ws = workspace_id(); name = str(body.get("name", "")).strip()
        query = body.get("query", {})
        if not name or not isinstance(query, dict) or not query or not workspace_exists(ws):
            return invalid("模型名称、规则或工作空间无效")
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO threat_models(id,workspace_id,name,description,severity,mitre_tactic,
                          mitre_technique,query_json,enabled,created_by,created_at,updated_at)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (item_id, ws, name, str(body.get("description", ""))[:1000], str(body.get("severity", "high")),
                          str(body.get("mitre_tactic", ""))[:100], str(body.get("mitre_technique", ""))[:100],
                          json.dumps(query, ensure_ascii=False), 1 if body.get("enabled") else 0,
                          g.identity.name, timestamp, timestamp))
            audit(conn, g.identity.name, "create", "threat_model", item_id,
                  str(body.get("reason", "创建威胁模型")), None, body)
        return ok({"id": item_id})

    @app.post("/api/v1/threat-models/<item_id>/toggle")
    @require_role("operator")
    def threat_model_toggle(item_id):
        body = body_json()
        if not isinstance(body.get("enabled"), bool) or not str(body.get("reason", "")).strip():
            return invalid("必须明确启用状态和操作原因")
        with db.transaction(immediate=True) as conn:
            before = conn.execute("SELECT * FROM threat_models WHERE id=? AND workspace_id=?", (item_id, workspace_id())).fetchone()
            if not before: return invalid("威胁模型不存在", 404)
            conn.execute("UPDATE threat_models SET enabled=?,updated_at=? WHERE id=?", (1 if body["enabled"] else 0, now(), item_id))
            audit(conn, g.identity.name, "toggle", "threat_model", item_id, body["reason"], dict(before), {"enabled": body["enabled"]})
        return ok({"id": item_id, "enabled": body["enabled"]})

    @app.get("/api/v1/mitre/coverage")
    @require_role("viewer")
    def mitre_coverage():
        with db.connect() as conn:
            rows = [dict(row) for row in conn.execute("""SELECT mitre_tactic,mitre_technique,COUNT(*) alert_count,
                     COUNT(DISTINCT src_ip) source_count FROM soc_alerts WHERE workspace_id=? AND mitre_technique<>''
                     GROUP BY mitre_tactic,mitre_technique ORDER BY alert_count DESC""", (workspace_id(),))]
        return ok(rows)

    @app.get("/api/v1/governance/frameworks")
    @require_role("viewer")
    def governance_frameworks():
        return paged_query("SELECT * FROM governance_frameworks WHERE workspace_id=? ORDER BY name", (workspace_id(),))

    @app.get("/api/v1/data/connectors")
    @require_role("viewer")
    def connectors_list():
        return paged_query("SELECT * FROM data_connectors WHERE workspace_id=? ORDER BY direction,name", (workspace_id(),))

    @app.post("/api/v1/data/connectors")
    @require_role("admin")
    def connectors_create():
        body = body_json(); ws = workspace_id(); kind = str(body.get("connector_type", "")); direction = str(body.get("direction", ""))
        name = str(body.get("name", "")).strip(); config = body.get("config", {})
        if kind not in {"syslog", "api", "logstash", "kafka", "webhook", "file"} or direction not in {"ingest", "delivery"}:
            return invalid("连接器类型或方向无效")
        if not name or not isinstance(config, dict) or not workspace_exists(ws):
            return invalid("连接器名称、配置或工作空间无效")
        forbidden = {key for key in config if any(word in key.casefold() for word in ("password", "secret", "token", "api_key"))}
        if forbidden:
            return invalid("连接器配置不得直接保存密钥，请使用环境变量引用")
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO data_connectors(id,workspace_id,name,connector_type,direction,status,
                          config_json,created_by,created_at,updated_at) VALUES(?,?,?,?,?,'disabled',?,?,?,?)""",
                         (item_id, ws, name, kind, direction, json.dumps(config, ensure_ascii=False),
                          g.identity.name, timestamp, timestamp))
            audit(conn, g.identity.name, "create", "data_connector", item_id,
                  str(body.get("reason", "创建数据连接器")), None, {"type": kind, "direction": direction})
        return ok({"id": item_id, "status": "disabled"})

    def report_metrics(ws: str, start: str, end: str):
        with db.connect() as conn:
            events = conn.execute("""SELECT COUNT(*) total,COUNT(DISTINCT src_ip) sources FROM soc_alerts
                                  WHERE workspace_id=? AND occurred_at>=? AND occurred_at<?""", (ws, start, end)).fetchone()
            top = [dict(row) for row in conn.execute("""SELECT title,COUNT(*) count FROM soc_alerts
                   WHERE workspace_id=? AND occurred_at>=? AND occurred_at<? GROUP BY title ORDER BY count DESC LIMIT 10""",
                                                        (ws, start, end))]
            severity = [dict(row) for row in conn.execute("""SELECT severity,COUNT(*) count FROM soc_alerts
                        WHERE workspace_id=? AND occurred_at>=? AND occurred_at<? GROUP BY severity""", (ws, start, end))]
            closed = conn.execute("""SELECT COUNT(*) FROM soc_alerts WHERE workspace_id=? AND occurred_at>=? AND
                                  occurred_at<? AND status='closed'""", (ws, start, end)).fetchone()[0]
        return {"events": events["total"], "unique_sources": events["sources"], "closed": closed,
                "top_threats": top, "severity": severity}

    @app.get("/api/v1/reports")
    @require_role("viewer")
    def reports_list():
        clauses, params = ["workspace_id=?"], [workspace_id()]
        add_exact_filter(clauses, params, "report_type", "report_type")
        add_like_filter(clauses, params, "created_by", "created_by")
        add_time_filters(clauses, params, "created_at")
        add_text_search(clauses, params, ("title", "summary", "created_by", "report_type"))
        return paged_query("SELECT * FROM operation_reports" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY created_at DESC", tuple(params))

    @app.get("/api/v1/report-templates")
    @require_role("viewer")
    def report_templates_list():
        clauses, params = ["workspace_id=?"], [workspace_id()]
        add_exact_filter(clauses, params, "report_type", "report_type")
        add_text_search(clauses, params, ("name", "description", "report_type"))
        return paged_query("SELECT * FROM report_templates" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY is_default DESC,name", tuple(params))

    @app.post("/api/v1/report-templates")
    @require_role("operator")
    def report_templates_create():
        body = body_json(); ws = workspace_id(); name = str(body.get("name", "")).strip(); kind = str(body.get("report_type", "daily")); sections = body.get("sections", [])
        if not name or kind not in {"daily","weekly","monthly","custom"} or not isinstance(sections, list) or not 2 <= len(sections) <= 12:
            return invalid("模板名称、周期或章节无效")
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("INSERT INTO report_templates(id,workspace_id,name,description,report_type,sections_json,is_default,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,0,?,?,?)",
                         (item_id, ws, name, str(body.get("description", ""))[:500], kind, json.dumps([str(x)[:100] for x in sections], ensure_ascii=False), g.identity.name, timestamp, timestamp))
            audit(conn, g.identity.name, "create", "report_template", item_id, str(body.get("reason", "创建报告模板")), None, body)
        return ok({"id": item_id})

    @app.post("/api/v1/reports/generate")
    @require_role("operator")
    def reports_generate():
        body = body_json(); ws = workspace_id(); kind = str(body.get("report_type", "daily"))
        days = {"daily": 1, "weekly": 7, "monthly": 30, "custom": 1}.get(kind)
        if days is None or not workspace_exists(ws):
            return invalid("报告类型或工作空间无效")
        end_dt = datetime.now(timezone.utc); start_dt = end_dt - timedelta(days=days)
        if kind == "custom" and body.get("period_start") and body.get("period_end"):
            try:
                start_dt, end_dt = datetime.fromisoformat(body["period_start"]), datetime.fromisoformat(body["period_end"])
            except (TypeError, ValueError):
                return invalid("自定义报告时间范围无效")
            if start_dt >= end_dt:
                return invalid("报告开始时间必须早于结束时间")
        metrics = report_metrics(ws, start_dt.isoformat(), end_dt.isoformat())
        template_id = str(body.get("template_id", "")).strip()
        template = None
        if template_id:
            with db.connect() as conn:
                template = conn.execute("SELECT * FROM report_templates WHERE id=? AND workspace_id=?", (template_id, ws)).fetchone()
            if not template:
                return invalid("报告模板不存在", 404)
            if template["report_type"] != kind and template["report_type"] != "custom":
                return invalid("报告模板周期与报告类型不匹配")
        title = str(body.get("title") or (template["name"] if template else f"{kind} 安全运营报告"))[:300]
        summary = f"期间汇聚 {metrics['events']} 条告警，涉及 {metrics['unique_sources']} 个来源，已关闭 {metrics['closed']} 条。"
        if template:
            metrics["template"] = {"id": template["id"], "name": template["name"], "sections": json.loads(template["sections_json"] or "[]")}
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO operation_reports(id,workspace_id,report_type,period_start,period_end,title,
                          summary,content_json,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                         (item_id, ws, kind, start_dt.isoformat(), end_dt.isoformat(), title, summary,
                          json.dumps(metrics, ensure_ascii=False), g.identity.name, timestamp))
            audit(conn, g.identity.name, "generate", "operation_report", item_id,
                  str(body.get("reason", "生成运营报告")), None, {"report_type": kind})
        return ok({"id": item_id, "title": title, "summary": summary, "content": metrics, "created_at": timestamp, "created_by": g.identity.name, "period_start": start_dt.isoformat(), "period_end": end_dt.isoformat()})

    @app.get("/api/v1/data/export/events.csv")
    @require_role("operator")
    def export_events():
        ws = workspace_id()
        try:
            limit = min(max(int(request.args.get("limit", 5000)), 1), 10000)
        except (TypeError, ValueError):
            return invalid("导出条数必须为整数")
        with db.connect() as conn:
            rows = conn.execute("""SELECT occurred_at,title,source,src_ip,dst_ip,severity,status,mitre_tactic,mitre_technique
                                 FROM soc_alerts WHERE workspace_id=? ORDER BY occurred_at DESC LIMIT ?""", (ws, limit)).fetchall()
            audit(conn, g.identity.name, "export", "security_data", ws,
                  f"导出安全告警 CSV，最多 {limit} 条", None, {"rows": len(rows)})
        output = io.StringIO(); writer = csv.writer(output)
        writer.writerow(["时间", "告警", "数据源", "源IP", "目的IP", "等级", "状态", "MITRE战术", "MITRE技术"])
        writer.writerows([tuple(row) for row in rows])
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=monitor3-alerts.csv"})

    @app.get("/api/v1/data/retention")
    @require_role("viewer")
    def retention_status():
        with db.connect() as conn:
            return ok(effective_retention(settings, conn))

    @app.put("/api/v1/data/retention")
    @require_role("admin")
    def retention_update():
        body = body_json()
        if not isinstance(body, dict):
            return invalid("请求必须是对象")
        values = body.get("retention")
        reason = str(body.get("reason", "")).strip()
        if not isinstance(values, dict) or not values or set(values) - set(RETENTION_DEFAULTS):
            return invalid("请选择支持的数据保留项目")
        if any(type(v) is not int or not 1 <= v <= 3650 for v in values.values()):
            return invalid("保留天数须为 1–3650 的整数")
        if not reason or len(reason) > 500:
            return invalid("请填写 1–500 字的修改原因")
        with db.transaction(immediate=True) as conn:
            before = effective_retention(settings, conn)
            if any(v < before[k] for k, v in values.items()) and body.get("confirm_shortening") is not True:
                return invalid("缩短期限将由维护任务清理过期数据，请确认后保存", 409)
            after = {k: values.get(k, before[k]) for k in RETENTION_DEFAULTS}
            conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES('retention',?,?)
                         ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                         (json.dumps(after), now()))
            audit(conn, g.identity.name, "configure", "retention", "global", reason,
                  {k: before[k] for k in RETENTION_DEFAULTS}, after)
        return ok({**after, "effective": "next_maintenance_cycle"})

    def persist_log_inputs(conn, overrides):
        conn.execute(
            """INSERT INTO runtime_settings(name,value_json,updated_at) VALUES('log_inputs',?,?)
            ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
            (json.dumps(overrides, ensure_ascii=False), now()),
        )

    def discovery_log_devices(conn):
        return [dict(row) for row in conn.execute(
            """SELECT id,source_ip,name,source,parser,log_glob,last_seen_at,status
               FROM discovered_devices WHERE parser IS NOT NULL AND """
            + CONFIGURED_DISCOVERY + " AND " + VISIBLE_DISCOVERY)]  # nosec B608 # Fixed discovery predicates.

    def available_source_path(conn, current, overrides, device, *, importing=False):
        key = device["id"]
        source_ip = directory_source_ip(device["log_glob"])
        active = [effective_input(item, overrides) for item in current.values()
                  if item["id"] != key and not disabled_log_device(overrides, item["id"])
                  and is_vpn_device(item) == is_vpn_device(device)]
        discovered = [] if is_vpn_device(device) else discovery_log_devices(conn)
        for candidate in discovered:
            if importing and key == portable_discovery_id(candidate["source_ip"]) and (
                candidate["parser"] == device["parser"] and candidate["log_glob"] == device["log_glob"]
            ):
                return False
            if source_ip and candidate["source_ip"] == source_ip:
                raise ValueError(f"该 IP 已通过设备接入采集：{source_ip}，请先移除旧来源")
        if any(overlapping_patterns(pattern, other)
               for item in active + discovered
               for pattern in device_patterns(device) for other in device_patterns(item)):
            raise ValueError(f"日志文件路径与现有采集源重叠：{key}")
        return True

    def portable_discovery_id(source_ip):
        return "auto-" + source_ip.replace(".", "-").replace(":", "-")

    def exclude_auto_discovery(overrides, address):
        if address:
            overrides["ignored_discovery"] = sorted({*overrides.get("ignored_discovery", []), address})

    def register_source(conn, overrides, definition, mappings=None, *, importing=False):
        current = registered_log_devices(settings, overrides)
        key = definition.get("id") if isinstance(definition, dict) else None
        before = current.get(key) if isinstance(key, str) else None
        roots = registration_roots(settings)
        if before and not before.get("registered_in_web"):
            roots = sorted(set(roots) | set(log_input_roots(settings, before)))
        device = source_definition(definition, roots, mappings)
        source_ip = directory_source_ip(device["log_glob"])
        if before and not importing and not disabled_log_device(overrides, key):
            raise ValueError(f"采集源 ID 已存在：{key}")
        if before and (is_vpn_device(before) != is_vpn_device(device) or
                       (not is_vpn_device(device) and before["parser"] != device["parser"])):
            raise ValueError(f"采集类型与现有来源不一致：{key}")

        if not before or disabled_log_device(overrides, key) or (
            device_patterns(effective_input(before, overrides)) != device_patterns(device)
        ):
            if not available_source_path(conn, current, overrides, device, importing=importing):
                return key

        if before and not before.get("registered_in_web"):
            saved = export_source(device)
            baseline = export_source(before)
            changed = {field: value for field, value in saved.items() if field not in {"id", "parser"}
                       and value != baseline.get(field)}
            overrides.setdefault("devices", {})[key] = changed
        else:
            if not before or disabled_log_device(overrides, key):
                overrides.get("collection_modes", {}).pop(key, None)
            overrides.setdefault("registered_devices", {})[key] = device
            overrides.setdefault("devices", {}).pop(key, None)
        overrides["disabled_devices"] = [item for item in overrides.get("disabled_devices", []) if item != key]
        if not is_vpn_device(device):
            exclude_auto_discovery(overrides, source_ip)
        return key

    def active_inputs(conn, overrides):
        sources = {key: effective_input(raw, overrides)
                   for key, raw in registered_log_devices(settings, overrides).items()
                   if raw.get("enabled", True) and not disabled_log_device(overrides, key)}
        for row in discovery_log_devices(conn):
            key = "discovery:" + row["id"]
            sources[key] = {**row, "id": key}
        return sources

    @app.get("/api/v1/log-inputs/fleet")
    @require_role("viewer")
    def input_fleet():
        from monitor.parsers.labels import PARSER_LABELS
        from monitor.services.syslog_audit import LABELS
        audit = {}
        with db.connect() as conn:
            overrides = input_settings(conn)
            devices = active_inputs(conn, overrides)
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()[:13]
            for r in conn.execute("""SELECT device_id,kind,SUM(lines) AS total,MAX(last_seen_at) AS seen
                    FROM syslog_audit_hourly WHERE hour>? GROUP BY device_id,kind""", (cutoff,)):
                audit.setdefault(r["device_id"], []).append({
                    "kind": r["kind"], "lines": r["total"], "seen": r["seen"]})
            stats = dict(conn.execute("""SELECT device_id,SUM(event_count) FROM source_hourly_stats
                WHERE hour>? GROUP BY device_id""", (cutoff,)))
            traffic = {r["device_id"]: r for r in conn.execute("""SELECT device_id,
                SUM(CASE WHEN hour>? THEN line_count ELSE 0 END) AS lines, MAX(last_seen_at) AS seen
                FROM ingestion_hourly_stats GROUP BY device_id""", (cutoff,))}
            beats = {r["service"]: r for r in conn.execute(
                "SELECT service,status,updated_at FROM service_heartbeats")}
        items = []
        admin = g.identity.permits("admin")
        for key, device in devices.items():
            discovered = key.startswith("discovery:")
            vpn = is_vpn_device(device)
            ip = device.get("source_ip") if discovered else directory_source_ip(device["log_glob"])
            reader = portable_discovery_id(ip) if discovered else key
            service = ("vpn:" if vpn else "collector:") + reader
            beat = beats.get("discovery-worker" if discovered else service)
            info = traffic.get(service if vpn else reader, {})
            if vpn:
                mode = "vpn"
            elif discovered:
                mode = device["status"]
            else:
                mode = "observing" if observes_only(device, overrides) else "active"
            origin = "discovered" if discovered else ("web" if device.get("registered_in_web") else "server")
            worker = beat["status"] if beat else "waiting"
            if beat and beat["updated_at"] < (datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat():
                worker = "stale"
            items.append({"id": key, "name": device.get("name") or ip or key, "source_ip": ip,
                          "origin": origin, "mode": mode, "status": worker,
                          "parser": "huawei_vpn" if vpn else device["parser"],
                          "lines": info["lines"] if info else 0,
                          "seen": info["seen"] if info else None,
                          "audit": [] if vpn else audit.get(reader, []),
                          "events": None if vpn else stats.get(reader, 0),
                          "can_switch": not vpn and mode in ("active", "observing") and
                              (admin or (discovered and g.identity.permits("operator")))})
        return ok({"items": items, "admin": admin, "audit_labels": LABELS,
                   "parser_labels": {**PARSER_LABELS, "huawei_vpn": "华为 SSL VPN"}})

    @app.get("/api/v1/log-inputs/quality")
    @require_role("viewer")
    def source_quality():
        keys = list(dict.fromkeys(request.args.getlist("id")))
        if not 1 <= len(keys) <= 25:
            return invalid("每次抽样 1 至 25 条配置")
        with db.connect() as conn:
            devices = active_inputs(conn, input_settings(conn))
        return ok({key: sample_source(devices[key], settings) for key in keys if key in devices})

    @app.post("/api/v1/log-inputs/devices/<device_id>/mode")
    @require_role("admin")
    def set_input_mode(device_id):
        data = body_json()
        if not isinstance(data, dict) or data.get("mode") not in ("observing", "active"):
            return invalid("请选择观察或正式启用")
        reason = data.get("reason")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300:
            return invalid("请填写 1 至 300 字的操作原因")
        with db.connect() as conn:
            overrides = input_settings(conn)
            device = active_inputs(conn, overrides).get(device_id)
        if not device or device_id.startswith("discovery:") or is_vpn_device(device):
            return invalid("该来源不支持此操作", 404)
        active = data["mode"] == "active"
        if active != observes_only(device, overrides):
            return invalid("当前模式已变化，请刷新后再操作", 409)
        quality = None
        if active:
            quality = sample_source(device, settings)
            cfg = settings.section("discovery")
            limits = (int(cfg.get("promote_min_parsed", 20)), float(cfg.get("promote_min_success_rate", .9)),
                      float(cfg.get("promote_min_field_completeness", .75)))
            if (quality.get("error") or not quality.get("parsed_count") or quality["parsed_count"] < limits[0]
                    or quality["parse_success_rate"] < limits[1] or quality["field_completeness"] < limits[2]):
                return invalid(f"仍为观察模式。解析成功 {quality.get('parsed_count', 0)} 条，"
                               f"要求至少 {limits[0]} 条、成功率 {limits[1]:.0%}、字段完整率 {limits[2]:.0%}", 409)
        with db.transaction(immediate=True) as conn:
            current = input_settings(conn)
            if (active_inputs(conn, current).get(device_id) != device
                    or observes_only(device, current) != active):
                return invalid("采集配置已变化，请刷新后再操作", 409)
            current.setdefault("collection_modes", {})[device_id] = (
                {"active": True, "parser": device["parser"], "log_glob": device["log_glob"]}
                if active else {"active": False})
            persist_log_inputs(conn, current)
            audit(conn, g.identity.name, "promote" if active else "observe", "log_input", device_id,
                  reason.strip(), {"mode": "observing" if active else "active"},
                  {"mode": data["mode"], "quality": quality})
        return ok({"id": device_id, "mode": data["mode"]})

    @app.get("/api/v1/log-inputs/connected")
    @require_role("viewer")
    def connected_inputs():
        # These sources already have a collector. Do not start a second discovery reader.
        with db.connect() as conn:
            overrides = input_settings(conn)
            beats = {r["service"]: r for r in conn.execute(
                "SELECT service,status,details_json,updated_at FROM service_heartbeats")}
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()[:13]
            stats = dict(conn.execute("""SELECT device_id,SUM(event_count) FROM source_hourly_stats
                                        WHERE hour>? GROUP BY device_id""", (cutoff,)))
        result = []
        for key, raw in registered_log_devices(settings, overrides).items():
            if disabled_log_device(overrides, key) or not raw.get("enabled", True):
                continue
            device = effective_input(raw, overrides)
            vpn = is_vpn_device(device)
            beat = beats.get(("vpn:" if vpn else "collector:") + key)
            details = json.loads(beat["details_json"]) if beat else {}
            applied = any(item.get("pattern") == device["log_glob"] for item in details.get("sources", [])) if vpn else (
                details.get("pattern") == device["log_glob"] and details.get("parser") == device["parser"])
            result.append({"name": device.get("name") or key, "source_ip": directory_source_ip(device["log_glob"]),
                           "parser": "huawei_vpn" if vpn else device["parser"], "status": beat["status"] if beat else None,
                           "last_seen_at": beat["updated_at"] if beat else None, "applied": applied,
                           "mode": "VPN 审计" if vpn else ("观察采集" if observes_only(device, overrides) else ("正式启用" if raw.get("registered_in_web") else "服务器配置")),
                           "events": None if vpn else stats.get(key, 0)})
        return ok(result)

    @app.get("/api/v1/log-inputs")
    @require_role("admin")
    def list_log_inputs():
        with db.connect() as conn:
            overrides = input_settings(conn)
            discovered = discovery_log_devices(conn)
            beats = {row["service"]: row for row in conn.execute(
                """SELECT service,status,details_json,updated_at FROM service_heartbeats
                WHERE service LIKE 'collector:%' OR service LIKE 'vpn:%'"""
            )}
        items = []
        for device in registered_log_devices(settings, overrides).values():
            if disabled_log_device(overrides, device["id"]):
                continue
            effective = effective_input(device, overrides)
            path = Path(effective["log_glob"])
            vpn = is_vpn_device(device)
            item = {"id": device["id"], "name": effective.get("name") or device["id"],
                    "parser": effective.get("parser") or "VPN", "vpn": vpn,
                    "parser_options": [] if vpn else sorted(PARSER_SOURCES),
                    "directory": str(path.parent), "log_mask": path.name,
                    "web_managed": effective["web_managed"],
                    "origin": "web" if device.get("registered_in_web") else "server",
                    "allowed_roots": [str(root) for root in log_input_roots(settings, device)]}
            beat = beats.get(("vpn:" if vpn else "collector:") + device["id"])
            if beat:
                details = json.loads(beat["details_json"] or "{}")
                reported = details.get("sources", []) if vpn else [details]
                patterns = {source.get("pattern") for source in reported}
                item.update({"worker_status": beat["status"], "worker_seen_at": beat["updated_at"],
                             "pattern_applied": effective["log_glob"] in patterns and (
                                 vpn or details.get("parser") == effective.get("parser")
                             ) and (
                                 not vpn or audit_pattern(effective) in patterns
                             )})
            if vpn:
                login = Path(audit_pattern(effective))
                item.update({"audit_directory": str(login.parent), "audit_mask": login.name})
            items.append(item)
        for row in discovered:
            path = Path(row["log_glob"])
            items.append({"id": "discovery:" + row["id"], "name": row["name"] or row["source_ip"],
                          "parser": row["parser"], "directory": str(path.parent), "log_mask": path.name,
                          "vpn": False, "origin": "discovered", "parser_options": sorted(PARSER_SOURCES), "worker_seen_at": row["last_seen_at"],
                          "pattern_applied": True, "allowed_roots": []})
        from monitor.parsers.labels import PARSER_LABELS
        return ok({"devices": items, "parser_labels": {**PARSER_LABELS, "huawei_vpn": "华为 SSL VPN"},
                   "drafts": list(overrides.get("drafts", {}).values()), "vpn_window_seconds": vpn_window_seconds(settings, overrides),
                   "vpn_window_presets": VPN_WINDOW_PRESETS,
                   "registration_roots": [str(root) for root in registration_roots(settings)]})

    @app.post("/api/v1/log-inputs/drafts")
    @require_role("admin")
    def save_source_draft():
        data = body_json()
        if not isinstance(data, dict):
            return invalid("暂存配置格式无效")
        key = data.get("draft_id") or "web-" + uuid.uuid4().hex
        try:
            raw = source_definition({**data, "id": key}, registration_roots(settings), draft=True)
            draft = export_source(raw)
            with db.transaction(immediate=True) as conn:
                overrides = input_settings(conn)
                drafts = overrides.setdefault("drafts", {})
                if data.get("draft_id") and key not in drafts:
                    return invalid("草稿已移除或已启用，请刷新页面", 409)
                if key not in drafts and len(drafts) >= 100:
                    return invalid("已暂存 100 条，请先清理不需要的草稿")
                drafts[key] = draft
                persist_log_inputs(conn, overrides)
                audit(conn, g.identity.name, "configure", "log_input_draft", key, "暂存采集源，未启用")
        except ValueError as error:
            return invalid(str(error))
        return ok(draft)

    @app.delete("/api/v1/log-inputs/drafts/<key>")
    @require_role("admin")
    def delete_source_draft(key):
        with db.transaction(immediate=True) as conn:
            overrides = input_settings(conn)
            if not overrides.get("drafts", {}).pop(key, None):
                return invalid("未找到草稿", 404)
            persist_log_inputs(conn, overrides)
            audit(conn, g.identity.name, "delete", "log_input_draft", key, "删除未启用草稿")
        return ok({"id": key})

    @app.post("/api/v1/log-inputs/devices")
    @require_role("admin")
    def create_log_input():
        try:
            with db.transaction(immediate=True) as conn:
                overrides = input_settings(conn)
                definition = body_json()
                if isinstance(definition, dict) and "draft_id" in definition:
                    draft_id = definition.pop("draft_id")
                    if not isinstance(draft_id, str) or not overrides.get("drafts", {}).pop(draft_id, None):
                        return invalid("草稿已移除或已启用，请刷新页面", 409)
                    definition["id"] = draft_id
                if isinstance(definition, dict) and not definition.get("id"):
                    definition["id"] = "web-" + uuid.uuid4().hex
                key = register_source(conn, overrides, definition)
                persist_log_inputs(conn, overrides)
                audit(conn, g.identity.name, "create", "log_input", key, "新增日志采集源")
        except ValueError as error:
            return invalid(str(error))
        return ok({"device_id": key})

    @app.delete("/api/v1/log-inputs/devices/<device_id>")
    @require_role("admin")
    def remove_log_input(device_id):
        with db.transaction(immediate=True) as conn:
            overrides = input_settings(conn)
            if device_id.startswith("discovery:"):
                row = conn.execute("SELECT source_ip FROM discovered_devices WHERE id=? AND "
                                   + CONFIGURED_DISCOVERY, (device_id.split(":", 1)[1],)).fetchone()  # nosec B608 # Fixed discovery predicate; device ID is bound.
                if not row:
                    return invalid("采集设备不存在", 404)
                exclude_auto_discovery(overrides, row["source_ip"])
            else:
                device = registered_log_devices(settings, overrides).get(device_id)
                disabled = set(overrides.get("disabled_devices", []))
                if not device and device_id not in disabled:
                    return invalid("采集设备不存在", 404)
                # Keep a stop marker for a still-running reader. Existing logs,
                # sessions and checkpoints are separate from registration state.
                disabled.add(device_id)
                overrides["disabled_devices"] = sorted(disabled)
                overrides.setdefault("registered_devices", {}).pop(device_id, None)
                overrides.get("collection_modes", {}).pop(device_id, None)
                overrides.setdefault("devices", {}).pop(device_id, None)
            persist_log_inputs(conn, overrides)
            audit(conn, g.identity.name, "remove", "log_input", device_id, "移除采集源并停止后续采集")
        return ok({"device_id": device_id})

    @app.get("/api/v1/log-inputs/configuration")
    @require_role("admin")
    def export_log_inputs():
        with db.connect() as conn:
            overrides = input_settings(conn)
            devices = [export_source(effective_input(device, overrides))
                       for device in registered_log_devices(settings, overrides).values()
                       if not disabled_log_device(overrides, device["id"])]
            ids = {device["id"] for device in devices}
            for row in discovery_log_devices(conn):
                key = portable_discovery_id(row["source_ip"])
                if key not in ids:
                    devices.append(export_source({**row, "id": key, "name": row["name"] or row["source_ip"]}))
            document = {"version": 1, "vpn_window_minutes": vpn_window_seconds(settings, overrides) // 60,
                        "devices": devices}
        return ok(document)

    @app.post("/api/v1/log-inputs/configuration")
    @require_role("admin")
    def import_log_inputs():
        body = body_json()
        document = body.get("configuration") if isinstance(body, dict) else None
        if not isinstance(document, dict) or type(document.get("version")) is not int or document["version"] != 1:
            return invalid("采集配置文件版本不支持")
        devices, minutes = document.get("devices"), document.get("vpn_window_minutes")
        if not isinstance(devices, list) or type(minutes) is not int or minutes not in VPN_WINDOW_PRESETS:
            return invalid("设备清单或 VPN 活跃窗口无效")
        old_root, new_root = body.get("old_root", ""), body.get("new_root", "")
        if not all(isinstance(root, str) and len(root) <= 500 for root in (old_root, new_root)):
            return invalid("目录映射无效")
        old_root, new_root = old_root.strip().replace("\\", "/").rstrip("/"), new_root.strip()
        if bool(old_root) != bool(new_root):
            return invalid("请同时填写原日志根目录和目标根目录")
        mappings = (old_root, Path(new_root)) if old_root else None
        try:
            with db.transaction(immediate=True) as conn:
                overrides = input_settings(conn)
                keys = set()
                for definition in devices:
                    key = register_source(conn, overrides, definition, mappings, importing=True)
                    if key in keys:
                        raise ValueError(f"导入文件包含重复采集源 ID：{key}")
                    keys.add(key)
                overrides["vpn_window_minutes"] = minutes
                persist_log_inputs(conn, overrides)
                audit(conn, g.identity.name, "import", "log_input", "configuration", "导入采集配置",
                      after={"devices": sorted(keys)})
        except ValueError as error:
            return invalid(str(error))
        return ok({"devices": len(keys)})

    @app.put("/api/v1/log-inputs/devices/<device_id>")
    @require_role("admin")
    def update_log_input(device_id):
        if device_id.startswith("discovery:"):
            data = body_json()
            if not isinstance(data, dict):
                return invalid("日志配置格式无效")
            name, parser = data.get("name"), data.get("parser")
            if not isinstance(name, str) or not name.strip() or len(name) > 80 or not name.isprintable():
                return invalid("请填写 1 至 80 个可显示字符的设备名")
            if not isinstance(parser, str) or parser not in PARSER_SOURCES:
                return invalid("不支持的日志解析规则")
            name = name.strip()
            with db.transaction(immediate=True) as conn:
                row = conn.execute("SELECT * FROM discovered_devices WHERE id=? AND status IN ('active','observing') AND "
                                   + CONFIGURED_DISCOVERY + " AND " + VISIBLE_DISCOVERY,  # nosec B608 # Static predicates; device ID is a parameter.
                                   (device_id.split(":", 1)[1],)).fetchone()
                if not row:
                    return invalid("采集设备不存在", 404)
                path = Path(row["log_glob"])
                if (data.get("log_directory", str(path.parent)) != str(path.parent)
                        or data.get("log_mask", path.name) != path.name):
                    return invalid("Syslog 接收器管理的路径不可修改，请刷新页面")
                changes = {"name": name, "parser": parser, "source": PARSER_SOURCES[parser]}
                config = json.loads(row["config_json"] or "{}")
                config.update(changes)
                conn.execute("""UPDATE discovered_devices SET name=?,parser=?,source=?,config_json=?,
                                confirmed_by=?,confirmed_at=? WHERE id=?""",
                             (name, parser, changes["source"], json.dumps(config, ensure_ascii=False),
                              g.identity.name, datetime.now(timezone.utc).isoformat(), row["id"]))
                audit(conn, g.identity.name, "configure", "log_input", device_id, "更新 Syslog 解析规则",
                      {key: row[key] for key in changes}, changes)
            return ok(changes)
        with db.connect() as conn:
            current = input_settings(conn)
        device = registered_log_devices(settings, current).get(device_id)
        if not device or disabled_log_device(current, device_id):
            return invalid("采集设备不存在", 404)
        body = body_json()
        if not isinstance(body, dict):
            return invalid("日志配置格式无效")
        changes = {}
        if "parser" in body:
            parser = body["parser"]
            if is_vpn_device(device) or not isinstance(parser, str) or parser not in PARSER_SOURCES:
                return invalid("不支持的解析规则，VPN 使用专用审计解析器")
            changes["parser"] = parser if parser != device.get("parser") else ""
        try:
            if "name" in body:
                name = body["name"]
                if not isinstance(name, str) or len(name) > 80 or (name and not name.isprintable()):
                    raise ValueError("设备名最多 80 个可显示字符")
                name = name.strip()
                changes["name"] = name if name != (device.get("name") or device_id) else ""
            roots = log_input_roots(settings, device)
            supported = {"log_mask": device["log_glob"]}
            if is_vpn_device(device):
                supported["audit_mask"] = audit_pattern(device)
            for key, original in supported.items():
                directory_key = key.removesuffix("_mask") + "_directory"
                if directory_key in body:
                    directory = body[directory_key]
                    if isinstance(directory, str):
                        directory = directory.strip()
                    if directory not in ("", str(Path(original).parent)):
                        directory = validate_log_directory(directory, roots)
                        changes[directory_key] = directory
                    else:
                        changes[directory_key] = ""
                if key in body:
                    mask = body[key]
                    if mask and mask != Path(original).name:
                        log_pattern(original, mask)
                    elif not isinstance(mask, str):
                        raise ValueError("日志文件匹配规则无效")
                    changes[key] = mask if mask != Path(original).name else ""
        except ValueError as error:
            return invalid(str(error))
        with db.transaction(immediate=True) as conn:
            overrides = input_settings(conn)
            if registered_log_devices(settings, overrides).get(device_id) != device or disabled_log_device(overrides, device_id):
                return invalid("采集源已变更，请刷新后再试", 409)
            devices = overrides.setdefault("devices", {})
            before = devices.pop(device_id, {})
            masks = {key: value for key, value in {**before, **changes}.items() if value}
            if masks:
                devices[device_id] = masks
            try:
                prior = effective_input(device, {"devices": {device_id: before}})
                updated = effective_input(device, overrides)
                if (prior.get("parser"), prior["log_glob"]) != (updated.get("parser"), updated["log_glob"]):
                    if device_id in overrides.get("collection_modes", {}):
                        overrides["collection_modes"][device_id] = {"active": False}
                if device_patterns(prior) != device_patterns(updated):
                    available_source_path(conn, registered_log_devices(settings, overrides), overrides, updated)
                    if not is_vpn_device(device):
                        exclude_auto_discovery(overrides, directory_source_ip(updated["log_glob"]))
            except ValueError as error:
                return invalid(str(error))
            persist_log_inputs(conn, overrides)
            audit(conn, g.identity.name, "configure", "log_input", device_id, "更新日志文件匹配规则", before, masks)
        return ok({"device_id": device_id, "web_managed": bool(masks)})

    @app.put("/api/v1/log-inputs/vpn-window")
    @require_role("admin")
    def update_vpn_window():
        body = body_json()
        minutes = body.get("minutes") if isinstance(body, dict) else None
        if type(minutes) is not int or minutes not in VPN_WINDOW_PRESETS:
            return invalid("VPN 近期活跃窗口只能选择 5、10 或 15 分钟")
        with db.transaction(immediate=True) as conn:
            overrides = input_settings(conn)
            before = vpn_window_seconds(settings, overrides)
            overrides["vpn_window_minutes"] = minutes
            persist_log_inputs(conn, overrides)
            audit(conn, g.identity.name, "configure", "vpn_window", "global", "更新 VPN 大屏活跃窗口",
                  {"seconds": before}, {"seconds": minutes * 60})
        return ok({"vpn_window_seconds": minutes * 60})

    @app.get("/api/v1/notification-templates")
    @require_role("admin")
    def notification_template_list():
        with db.connect() as conn:
            return ok([notification_templates.view_template(conn, kind) for kind in notification_templates.TEMPLATES])

    @app.put("/api/v1/notification-templates/<kind>")
    @app.delete("/api/v1/notification-templates/<kind>")
    @require_role("admin")
    def notification_template_update(kind):
        if kind not in notification_templates.TEMPLATES:
            return invalid("通知模板类型不存在", 404)
        key = notification_templates.PREFIX + kind
        text = None
        if request.method == "PUT":
            body = body_json()
            try:
                text = notification_templates.validate_template(kind, body.get("text") if isinstance(body, dict) else None)
            except ValueError as exc:
                return invalid(str(exc))
        with db.transaction(immediate=True) as conn:
            before = notification_templates.configured_template(conn, kind)
            if text is None:
                conn.execute("DELETE FROM runtime_settings WHERE name=?", (key,))
            else:
                conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                    ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                             (key, json.dumps(text, ensure_ascii=False), now()))
            audit(conn, g.identity.name, "configure" if text else "reset", "notification_template", kind,
                  "更新通知格式" if text else "恢复默认通知格式", {"text": before}, {"text": text})
            return ok(notification_templates.view_template(conn, kind))

    @app.post("/api/v1/notification-templates/<kind>/preview")
    @require_role("admin")
    def notification_template_preview(kind):
        if kind not in notification_templates.TEMPLATES:
            return invalid("通知模板类型不存在", 404)
        body = body_json()
        try:
            text = notification_templates.validate_template(kind, body.get("text") if isinstance(body, dict) else None)
        except ValueError as exc:
            return invalid(str(exc))
        return ok({"content": notification_templates.preview(kind, text)})

    @app.get("/api/v1/notification-channels")
    @require_role("admin")
    def notification_channels_list():
        with db.connect() as conn:
            rows = conn.execute("""SELECT id,provider,name,enabled,config_json,
                                  CASE WHEN secret_encrypted<>'' THEN 1 ELSE 0 END has_secret,updated_at
                                  FROM notification_channels WHERE workspace_id=? ORDER BY provider""",
                                (workspace_id(),)).fetchall()
        data = []
        for row in rows:
            item = dict(row); item["config"] = json.loads(item.pop("config_json") or "{}")
            data.append(item)
        return ok(data)

    @app.put("/api/v1/notification-channels/<provider>")
    @require_role("admin")
    def notification_channel_update(provider):
        if provider not in {"wechat", "smtp", "sms_webhook"}:
            return invalid("不支持的通知渠道")
        body = body_json(); ws = workspace_id(); config = body.get("config", {})
        if not isinstance(config, dict) or not isinstance(body.get("enabled", False), bool):
            return invalid("通知渠道配置格式无效")
        secret_fields = {"wechat": ("webhook",), "smtp": ("password",),
                         "sms_webhook": ("url", "token")}[provider]
        if any(not isinstance(body.get(key, ""), str) for key in secret_fields):
            return invalid("通知渠道密钥格式无效")
        secret = {key: body[key].strip() for key in secret_fields if body.get(key, "").strip()}
        enabled = body.get("enabled", False)
        if provider == "smtp":
            config = {key: config.get(key) for key in ("host", "port", "username", "from", "to", "ssl", "starttls", "subject") if key in config}
            recipients = config.get("to", [])
            if isinstance(recipients, str): config["to"] = [x.strip() for x in re.split(r"[,，;；]", recipients) if x.strip()]
        if provider == "sms_webhook":
            config = {key: config[key] for key in ("recipients", "timeout_seconds") if key in config}
            recipients = config.get("recipients", [])
            if isinstance(recipients, str): config["recipients"] = [x.strip() for x in re.split(r"[,，;；]", recipients) if x.strip()]
        if provider == "wechat":
            try:
                config = {"timeout_seconds": max(1, min(15, int(config.get("timeout_seconds", 5))))}
            except (TypeError, ValueError):
                return invalid("企业微信超时时间格式无效")
        if enabled and provider == "smtp":
            if not all(config.get(field) for field in ("host", "from", "to")):
                return invalid("启用邮件通知前请填写服务器、发件人和收件人")
            try:
                config["port"] = int(config.get("port", 465))
            except (TypeError, ValueError):
                return invalid("邮件服务器端口无效")
            if not 1 <= config["port"] <= 65535:
                return invalid("邮件服务器端口须在 1–65535 范围内")
        if enabled and provider == "sms_webhook" and not config.get("recipients"):
            return invalid("启用短信通知前请填写接收手机号")
        timestamp = now(); item_id = f"notify-{ws}-{provider}"
        with db.transaction(immediate=True) as conn:
            before = conn.execute("SELECT * FROM notification_channels WHERE workspace_id=? AND provider=?",
                                  (ws, provider)).fetchone()
            ciphertext = before["secret_encrypted"] if before else ""
            if secret:
                if provider == "sms_webhook" and ciphertext:
                    secret = {**decrypt_secret(settings, ciphertext), **secret}
                ciphertext = encrypt_secret(settings, secret)
            required_secret = {"wechat": "webhook", "sms_webhook": "url"}.get(provider)
            if enabled and required_secret and required_secret not in (
                secret or decrypt_secret(settings, ciphertext)
            ):
                return invalid("启用通知前请填写机器人 Webhook 或短信网关 URL")
            conn.execute("""INSERT INTO notification_channels(id,workspace_id,provider,name,enabled,config_json,
                         secret_encrypted,updated_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(workspace_id,provider) DO UPDATE SET name=excluded.name,enabled=excluded.enabled,
                         config_json=excluded.config_json,secret_encrypted=excluded.secret_encrypted,
                         updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                         (item_id, ws, provider, str(body.get("name", provider))[:100], int(bool(body.get("enabled"))),
                          json.dumps(config, ensure_ascii=False), ciphertext, g.identity.name, timestamp, timestamp))
            audit(conn, g.identity.name, "configure", "notification_channel", provider,
                  str(body.get("reason", "Web 更新通知渠道")),
                  {"enabled": bool(before["enabled"]) if before else False},
                  {"enabled": bool(body.get("enabled")), "config": config,
                   "secret_updated": bool(secret)})
        return ok({"provider": provider, "enabled": enabled,
                   "has_secret": bool(ciphertext), "updated_at": timestamp})

    @app.post("/api/v1/notification-channels/<provider>/test")
    @require_role("admin")
    def notification_channel_test(provider):
        if provider not in {"wechat", "smtp", "sms_webhook"}:
            return invalid("不支持的通知渠道")
        ws = workspace_id()
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM notification_channels WHERE workspace_id=? AND provider=?",
                               (ws, provider)).fetchone()
            if not row or not row["enabled"]:
                return invalid("请先保存并启用此通知渠道", 409)
            target_id = row["id"]
            recent = conn.execute(
                """SELECT 1 FROM audit_logs WHERE action='test_send' AND target_type='notification_channel'
                   AND target_id=? AND created_at>=? LIMIT 1""",
                (target_id, (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()),
            ).fetchone()
            if recent:
                return invalid("测试通知间隔为 30 秒，请稍后重试", 429)
            audit(conn, g.identity.name, "test_send", "notification_channel", target_id, "手动测试通知")
        try:
            notifier = build_channel_notifier(row, settings, create_registry())
            notice = notification_templates.payload("channel_test", {
                "channel": row["name"], "time": notification_templates.readable_time(now()),
            })
            notifier.send(notification_templates.render_delivery(db, notice))
        except Exception:
            # Provider errors can contain credentials or private destination addresses.
            return invalid("测试通知未确认成功，请检查渠道设置和服务器网络后重试", 502)
        return ok({"provider": provider, "status": "accepted", "tested_at": now()})

    @app.get("/api/v1/ai/status")
    @require_role("viewer")
    def ai_status():
        config = settings.section("ai")
        return ok({"enabled": bool(config.get("enabled", False)), "local_available": True, "provider": config.get("provider", "openai_compatible"),
                   "model": config.get("model", ""), "key_configured": bool(os.getenv("MONITOR_AI_API_KEY")),
                   "privacy_mode": config.get("privacy_mode", "aggregate_only")})

    @app.get("/api/v1/ai/analyses")
    @require_role("viewer")
    def ai_analyses_list():
        clauses, params = ["workspace_id=?"], [workspace_id()]
        add_exact_filter(clauses, params, "status", "status")
        add_exact_filter(clauses, params, "analysis_type", "analysis_type")
        add_time_filters(clauses, params, "created_at")
        add_text_search(clauses, params, ("analysis_type", "provider", "model", "status", "error"))
        return paged_query("""SELECT id,workspace_id,analysis_type,provider,model,status,result_text,error,
                           created_by,created_at,completed_at FROM ai_analyses""" +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           where_clause(clauses) + " ORDER BY created_at DESC", tuple(params))

    @app.post("/api/v1/ai/analyze")
    @require_role("operator")
    def ai_analyze():
        config = settings.section("ai"); ws = workspace_id(); body = body_json()
        api_key = os.getenv("MONITOR_AI_API_KEY", "")
        try:
            hours = min(max(int(body.get("hours", 24)), 1), 720)
        except (TypeError, ValueError):
            return invalid("分析时间范围必须为整数小时")
        end_dt = datetime.now(timezone.utc); start_dt = end_dt - timedelta(hours=hours)
        metrics = report_metrics(ws, start_dt.isoformat(), end_dt.isoformat())
        if not config.get("enabled", False) or not api_key:
            result = (f"本地规则研判（{hours} 小时）：汇聚 {metrics['events']} 条有效告警，涉及 {metrics['unique_sources']} 个来源，"
                      f"已关闭 {metrics['closed']} 条。\n主要威胁：" + "、".join(f"{x['title']}({x['count']})" for x in metrics['top_threats'][:5]) +
                      "\n处置建议：优先核查高等级来源，结合白名单、MITRE 映射和剧本回放确认；本结果基于聚合数据，不替代人工研判。")
            item_id, timestamp = str(uuid.uuid4()), now()
            with db.transaction(immediate=True) as conn:
                conn.execute("""INSERT INTO ai_analyses(id,workspace_id,analysis_type,provider,model,status,input_summary_json,result_text,created_by,created_at,completed_at)
                             VALUES(?,?,?,?,?,'succeeded',?,?,?,?,?)""", (item_id, ws, str(body.get("analysis_type", "trend"))[:50], "local", "rule-based-soc-v1", json.dumps(metrics, ensure_ascii=False), result, g.identity.name, timestamp, timestamp))
                audit(conn, g.identity.name, "analyze", "ai_analysis", item_id, str(body.get("reason", "生成本地聚合趋势研判")), None, {"privacy_mode": "aggregate_only"})
            return ok({"id": item_id, "analysis": result, "input": metrics, "provider": "local"})
        prompt = ("你是安全运营分析师。仅依据下面的聚合统计生成中文研判，输出：态势摘要、异常变化、"
                  "主要攻击链推断、处置优先级、需人工核实事项。不得虚构资产或攻击事实。\n" +
                  json.dumps(metrics, ensure_ascii=False))
        provider = str(config.get("provider", "openai_compatible")); model = str(config.get("model", "gpt-5.6-terra"))
        item_id, timestamp = str(uuid.uuid4()), now()
        with db.transaction(immediate=True) as conn:
            conn.execute("""INSERT INTO ai_analyses(id,workspace_id,analysis_type,provider,model,status,
                          input_summary_json,created_by,created_at) VALUES(?,?,?,?,?,'running',?,?,?)""",
                         (item_id, ws, str(body.get("analysis_type", "trend"))[:50], provider, model,
                          json.dumps(metrics, ensure_ascii=False), g.identity.name, timestamp))
        try:
            api_mode = str(config.get("api_mode", "responses"))
            base_url = str(config.get("base_url", "https://api.openai.com/v1")).rstrip("/")
            if api_mode == "responses":
                endpoint = base_url + "/responses"
                payload = {"model": model, "input": prompt,
                           "instructions": "你是安全运营分析师。安全数据不得外推或臆测。",
                           "reasoning": {"effort": str(config.get("reasoning_effort", "medium"))}}
            else:
                endpoint = base_url + "/chat/completions"
                payload = {"model": model, "messages": [{"role": "system", "content": "安全数据不得外推或臆测。"},
                                                           {"role": "user", "content": prompt}]}
            request_timeout = min(max(int(config.get("timeout_seconds", 60)), 5), 180)
            response = requests.post(endpoint,
                                     headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                                     json=payload, timeout=request_timeout)
            response.raise_for_status(); document = response.json()
            if api_mode == "responses":
                result = "\n".join(content.get("text", "") for output in document.get("output", [])
                                   for content in output.get("content", []) if content.get("type") == "output_text").strip()
            else:
                result = document["choices"][0]["message"]["content"]
            if not result:
                raise ValueError("AI provider returned no output text")
            with db.transaction(immediate=True) as conn:
                conn.execute("UPDATE ai_analyses SET status='succeeded',result_text=?,completed_at=? WHERE id=?",
                             (str(result)[:20000], now(), item_id))
                audit(conn, g.identity.name, "analyze", "ai_analysis", item_id,
                      str(body.get("reason", "生成聚合趋势研判")), None, {"privacy_mode": "aggregate_only"})
            return ok({"id": item_id, "analysis": result, "input": metrics})
        except Exception as exc:
            with db.transaction(immediate=True) as conn:
                conn.execute("UPDATE ai_analyses SET status='failed',error=?,completed_at=? WHERE id=?",
                             (str(exc)[:1000], now(), item_id))
            return invalid("GPT 分析调用失败，请检查提供商配置", 502)
