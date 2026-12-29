from __future__ import annotations

import json
import os
import platform
import time
from importlib import resources
import uuid
import ipaddress
import sqlite3
import hashlib
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, Response, g, jsonify, request, send_file
from werkzeug.middleware.proxy_fix import ProxyFix

from monitor.common.logging import configure_logging
from monitor.common.errors import ExternalServiceError
from monitor.common.health import service_max_age
from monitor.common.log_inputs import disabled_log_device, effective_input, input_settings, registered_log_devices, vpn_window_seconds
from monitor.common.firewall_sync import (
    DEFAULT_SYNC_TARGET, ENFORCEMENT_SETTING, PROFILES_SETTING, SYNC_SETTING, enforcement_config, enforcement_targets,
    WEB_ENFORCEMENT_SETTING, enforcement_binding, enforcement_state, web_enforcement,
    public_sync_target, selected_enforcement_target_id, selected_sync_target_id, sync_password, sync_targets, web_firewall_profiles,
)
from monitor.domain.models import utc_now
from monitor.services.event_service import EventService
from monitor.services.review_controls import end_control, set_control
from monitor.services.whitelist_service import find_whitelist_match, internal_whitelist_pair
from monitor.workers.runtime import HEALTHY_STATUSES, build_runtime
from monitor.workers.firewall_sync_worker import store_verified_lists, sync_once
from monitor.api.auth import TokenAuthenticator
from monitor.api.rate_limit import SlidingWindowLimiter
from monitor.common.rules import RuleLoader
from monitor.common.playbooks import PlaybookLoader
from monitor.services.wall_map import wall_geography
from monitor.services import soc_center, operations
from monitor.discovery import CONFIGURED_DISCOVERY, PARSER_SOURCES, VISIBLE_DISCOVERY
from monitor.domain.playbook_engine import PlaybookContext, PlaybookEngine
from monitor.domain.playbook_fields import catalog as playbook_field_catalog
from monitor.services.firewall_profiles import public_firewall_profile, validated_firewall_profile
from monitor.services.firewall_lists import apply_change, destination, editable, public_item
from monitor.services.notification_templates import payload as notification_payload, readable_time
from monitor.infrastructure.event_geolocation import enrich_source_locations
from monitor.infrastructure.firewall import HuaweiFirewallClient
from monitor.domain.models import SecurityEvent
from monitor.repositories.event_repository import EventRepository
from monitor.simulation import simulate as simulate_policy
from monitor.api.soc_features import register_soc_features
from monitor.plugins.builtins import create_registry


MONITORED_HOST = """EXISTS (
    SELECT 1 FROM soc_assets a WHERE a.ip=hosts.ip AND a.source='host-monitor'
    AND COALESCE(json_extract(a.attributes_json,'$.monitor_enabled'),1)<>0
)"""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _alert_window_stats(conn, cutoff: str):
    """Use the same exact time window for console and wall totals and charts."""
    totals=conn.execute("""SELECT COUNT(*) AS events,
        COUNT(DISTINCT NULLIF(src_ip,'')) AS sources FROM soc_alerts WHERE occurred_at>=?""",
        (cutoff,)).fetchone()
    return dict(totals), _alert_hours(conn, cutoff)


def _alert_hours(conn, cutoff):
    return [dict(row) for row in conn.execute("""SELECT substr(occurred_at,1,13) AS hour,
        COUNT(*) AS events FROM soc_alerts WHERE occurred_at>=?
        GROUP BY substr(occurred_at,1,13) ORDER BY hour""", (cutoff,))]


def _source_summaries(conn, settings, cutoff: str) -> list[dict]:
    """Merge configured and auto-discovered devices using hourly ingestion rollups.

    The raw event table can contain millions of flow records per day.  Dashboard
    reads must never regroup that table.  ``source_hourly_stats`` is maintained
    incrementally by SQLite and keeps this read bounded to a few dozen rows.
    """
    raw_counts = {
        row["device_id"]: dict(row)
        for row in conn.execute(
            """SELECT device_id,source,SUM(event_count) AS raw_events
            FROM source_hourly_stats WHERE hour>=substr(?,1,13)
            GROUP BY device_id,source""",
            (cutoff,),
        )
    }
    for row in conn.execute(
        """SELECT device_id,source,SUM(event_count) AS events,
        COUNT(DISTINCT CASE WHEN src_ip<>'' THEN src_ip END) AS unique_sources
        FROM source_alert_hourly_stats WHERE hour>=substr(?,1,13)
        GROUP BY device_id,source""",
        (cutoff,),
    ):
        counts = raw_counts.setdefault(row["device_id"], {
            "device_id": row["device_id"], "source": "", "raw_events": 0,
        })
        counts.update({"events": row["events"], "unique_sources": row["unique_sources"]})

    overrides = input_settings(conn)
    removed = set(overrides.get("disabled_devices", [])) | {
        "auto-" + ip.replace(".", "-") for ip in overrides.get("ignored_discovery", [])
    }
    device_specs = {item.get("id"): item for item in getattr(settings, "raw", {}).get("devices", [])}
    device_specs.update(registered_log_devices(settings, overrides))
    configured_devices = [
        effective_input(item, overrides) for item in device_specs.values()
        if item.get("enabled", True) and item.get("parser") and not disabled_log_device(overrides, item.get("id"))
    ]
    sources: list[dict] = []
    for device in configured_devices:
        counts = raw_counts.pop(device.get("id"), {})
        log_glob = str(device.get("log_glob", ""))
        parts = log_glob.replace("\\", "/").split("/")
        device_ip = next((part for part in parts if _is_ip(part)), "")
        device_name = str(device.get("name") or device.get("source") or device.get("id"))
        sources.append({
            "device_id": device.get("id", ""), "device_ip": device_ip,
            "device_name": device_name,
            "display_name": f"{device_ip} · {device_name}" if device_ip else device_name,
            "source": device.get("source", counts.get("source", "")),
            "raw_events": int(counts.get("raw_events") or 0),
            "events": int(counts.get("events") or 0),
            "unique_sources": int(counts.get("unique_sources") or 0),
        })
    for device_id, counts in raw_counts.items():
        if device_id in removed:
            continue
        source = counts.get("source") or "UNKNOWN"
        sources.append({
            "device_id": device_id, "device_ip": "", "device_name": source,
            "display_name": f"{device_id} · {source}", "source": source,
            "raw_events": int(counts.get("raw_events") or 0),
            "events": int(counts.get("events") or 0),
            "unique_sources": int(counts.get("unique_sources") or 0),
        })

    known_device_ids = {item["device_id"] for item in sources}
    discovered = [dict(row) for row in conn.execute(
        "SELECT source_ip,name,status,parser,source,parsed_count,"  # nosec B608 # Fixed discovery predicates.
        "parse_success_rate,field_completeness,last_seen_at "
        "FROM discovered_devices WHERE status IN ('observing','active') AND " + CONFIGURED_DISCOVERY + " AND " + VISIBLE_DISCOVERY +
        " ORDER BY last_seen_at DESC"
    )]
    for device in discovered:
        device_id = "auto-" + device["source_ip"].replace(".", "-")
        device_name = str(device["name"] or device["source"] or device["parser"] or "待识别设备")
        if device_id in known_device_ids:
            current = next(item for item in sources if item["device_id"] == device_id)
            current.update({
                "device_ip": device["source_ip"], "device_name": device_name,
                "display_name": f"{device['source_ip']} · {device_name}",
                "lifecycle": device["status"],
                "sample_events": int(device["parsed_count"] or 0),
                "parse_success_rate": float(device["parse_success_rate"] or 0),
                "field_completeness": float(device["field_completeness"] or 0),
            })
            continue
        sources.append({
            "device_id": device_id, "device_ip": device["source_ip"],
            "device_name": device_name,
            "display_name": f"{device['source_ip']} · {device_name}",
            "source": device["source"] or "DISCOVERED", "raw_events": 0,
            "events": 0, "unique_sources": 0,
            "sample_events": int(device["parsed_count"] or 0),
            "lifecycle": device["status"],
            "parse_success_rate": float(device["parse_success_rate"] or 0),
            "field_completeness": float(device["field_completeness"] or 0),
        })
    ingestion = {r['device_id']: dict(r) for r in conn.execute(
        """SELECT device_id,SUM(line_count) AS processed_lines,MAX(last_seen_at) AS last_ingested_at
        FROM ingestion_hourly_stats WHERE hour>=substr(?,1,13) GROUP BY device_id""", (cutoff,))}
    for item in sources:
        item.update(ingestion.get(item['device_id'], {'processed_lines': 0, 'last_ingested_at': None}))
        last = item.get('last_ingested_at')
        item['data_age_seconds'] = max(0,int((utc_now()-datetime.fromisoformat(last)).total_seconds())) if last else None
        item['ingestion_state'] = 'unknown' if last is None else 'delayed' if item['data_age_seconds']>900 else 'recent'
    sources.sort(key=lambda item: (item["processed_lines"], item["raw_events"], item["events"], item.get("sample_events", 0)),
                 reverse=True)
    return sources


def _limit_source_summaries(sources: list[dict], limit: int) -> list[dict]:
    """Keep discovered live sensors visible even when historical sources are busier."""
    selected = list(sources[:limit])
    discovered = [item for item in sources if item.get("lifecycle") in ("observing", "active")]
    for item in discovered:
        if item in selected:
            continue
        replace = next((index for index in range(len(selected) - 1, -1, -1)
                        if not selected[index].get("lifecycle")), None)
        if replace is None:
            break
        selected[replace] = item
    return selected


def _service_max_age(settings, service: str) -> int:
    """Return a cadence-aware heartbeat threshold for one service."""
    return service_max_age(settings, service)


def _vpn_active_cutoff(settings, overrides=None) -> str:
    return (utc_now() - timedelta(seconds=vpn_window_seconds(settings, overrides or {}))).isoformat()


ACTIVE_LOG_SERVICE = """NOT EXISTS (
    SELECT 1 FROM runtime_settings AS ls, json_each(ls.value_json,'$.disabled_devices') AS removed
    WHERE ls.name='log_inputs' AND service_heartbeats.service IN ('collector:' || removed.value,'vpn:' || removed.value)
)"""
ACTIVE_VPN_SOURCE = """NOT EXISTS (
    SELECT 1 FROM runtime_settings AS ls, json_each(ls.value_json,'$.disabled_devices') AS removed
    WHERE ls.name='log_inputs' AND vpn_sessions.device_id=removed.value
)"""


def _vpn_traffic_only(conn, cutoff):
    return [dict(row) for row in conn.execute(
        """SELECT t.virtual_ip,MAX(t.last_seen_at) AS last_seen_at
        FROM vpn_tunnel_activity t WHERE t.last_seen_at>=?
        AND NOT EXISTS (
            SELECT 1 FROM runtime_settings AS ls, json_each(ls.value_json,'$.disabled_devices') AS removed
            WHERE ls.name='log_inputs' AND t.device_id=removed.value
        )
        AND NOT EXISTS (
            SELECT 1 FROM vpn_sessions s WHERE s.virtual_ip=t.virtual_ip
            AND (s.device_id=t.device_id OR s.device_id IS NULL)
            AND ((s.status='active' AND COALESCE(s.last_seen_at,s.login_at)>=?)
                OR (s.session_origin='logout' AND s.logout_at>=t.last_seen_at))
        )
        GROUP BY t.virtual_ip ORDER BY last_seen_at DESC""", (cutoff, cutoff),
    )]


def create_app(settings=None, db=None) -> Flask:
    if settings is None or db is None:
        settings, db, _ = build_runtime()
    app = Flask(__name__)
    api_config = settings.section("api")
    app.config["MAX_CONTENT_LENGTH"] = max(1024, int(api_config.get("max_request_bytes", 1048576)))
    proxy_hops = max(0, min(int(api_config.get("trusted_proxy_hops", 0)), 5))
    if proxy_hops:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_hops, x_proto=proxy_hops, x_host=proxy_hops)
    app.config["SETTINGS"] = settings
    app.config["DB"] = db
    authenticator = TokenAuthenticator(
        db, settings.admin_token, int(api_config.get("token_usage_update_seconds", 300))
    )
    auth_limiter = SlidingWindowLimiter(int(api_config.get("auth_rate_limit_per_minute", 120)))

    @app.before_request
    def request_context():
        supplied = request.headers.get("X-Request-ID", "").strip()
        g.request_id = supplied[:128] if supplied and all(31 < ord(char) < 127 for char in supplied) else str(uuid.uuid4())

    @app.after_request
    def security_headers(response):
        response.headers["X-Request-ID"] = g.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'"
        if request.path.startswith("/api/") or request.path.startswith("/health"):
            response.headers["Cache-Control"] = "no-store"
        elif request.path.endswith((".css", ".js")):
            # UI assets contain no user data. A short public cache removes the
            # largest part of repeat-navigation latency while ETags still
            # allow safe revalidation after deployment.
            response.headers["Cache-Control"] = "public, max-age=3600, must-revalidate"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.errorhandler(404)
    def route_not_found(_error):
        return jsonify({"error": {"code": "NOT_FOUND", "message": "resource not found"},
                        "meta": {"request_id": g.request_id}}), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return jsonify({"error": {"code": "METHOD_NOT_ALLOWED", "message": "method not allowed"},
                        "meta": {"request_id": g.request_id}}), 405

    @app.errorhandler(Exception)
    def unhandled_error(error):
        if isinstance(error, sqlite3.DatabaseError) and (
                (getattr(error, "sqlite_errorcode", 0) & 255) in (11, 26)
                or "database disk image is malformed" in str(error).lower()):
            app.logger.exception("database integrity error", extra={"request_id": g.request_id})
            return jsonify({"error": {"code": "DATABASE_INTEGRITY",
                "message": "数据库读取异常，请联系管理员检查数据完整性"},
                "meta": {"request_id": g.request_id}}), 503
        if isinstance(error, sqlite3.OperationalError) and any(
                word in str(error).lower() for word in ('locked', 'busy')):
            return jsonify({"error": {"code": "DATABASE_BUSY",
                "message": "数据库暂忙，本次操作未完成，请稍后重试"},
                "meta": {"request_id": g.request_id}}), 503, {"Retry-After": "3"}
        app.logger.exception("unhandled API error", extra={"request_id": g.request_id})
        return jsonify({"error": {"code": "INTERNAL_ERROR", "message": "internal server error"},
                        "meta": {"request_id": g.request_id}}), 500

    @app.errorhandler(413)
    def request_too_large(_error):
        return jsonify({"error": {"code": "PAYLOAD_TOO_LARGE", "message": "request body too large"},
                        "meta": {"request_id": getattr(g, "request_id", "")}}), 413

    def ok(data=None, **meta):
        return jsonify({"data": data, "meta": {"request_id": g.request_id, **meta}})

    def require_role(role):
        def decorator(fn):
            @wraps(fn)
            def wrapper(*args, **kwargs):
                if not auth_limiter.allow(request.remote_addr or "unknown"):
                    response = jsonify({"error": {"code": "RATE_LIMITED", "message": "too many authenticated requests"},
                                        "meta": {"request_id": g.request_id}})
                    response.headers["Retry-After"] = "60"
                    return response, 429
                supplied = request.headers.get("Authorization", "").removeprefix("Bearer ")
                identity = authenticator.authenticate(supplied)
                if not identity:
                    return jsonify({"error": {"code": "UNAUTHORIZED", "message": "需要身份认证"},
                                    "meta": {"request_id": g.request_id}}), 401
                if not identity.permits(role):
                    return jsonify({"error": {"code": "FORBIDDEN", "message": "权限不足"},
                                    "meta": {"request_id": g.request_id}}), 403
                g.identity = identity
                return fn(*args, **kwargs)
            return wrapper
        return decorator

    @app.get("/health/live")
    def live():
        return ok({"status": "alive"})

    @app.get("/")
    def dashboard():
        return send_file(resources.files("monitor.resources").joinpath("dashboard.html"))

    @app.get("/dashboard.css")
    def dashboard_css():
        return send_file(resources.files("monitor.resources").joinpath("dashboard.css"), mimetype="text/css")

    @app.get("/dashboard-batch.css")
    def dashboard_batch_css():
        return send_file(resources.files("monitor.resources").joinpath("dashboard-batch.css"), mimetype="text/css")

    @app.get("/dashboard.js")
    def dashboard_js():
        return send_file(resources.files("monitor.resources").joinpath("dashboard.js"), mimetype="application/javascript")

    @app.get("/dashboard-batch.js")
    def dashboard_batch_js():
        return send_file(resources.files("monitor.resources").joinpath("dashboard-batch.js"), mimetype="application/javascript")

    @app.get("/automation.css")
    def automation_css():
        return send_file(resources.files("monitor.resources").joinpath("automation.css"), mimetype="text/css")

    @app.get("/automation.js")
    def automation_js():
        return send_file(resources.files("monitor.resources").joinpath("automation.js"), mimetype="application/javascript")

    @app.get("/firewall-lists.js")
    def firewall_lists_js():
        return send_file(resources.files("monitor.resources").joinpath("firewall-lists.js"), mimetype="application/javascript")

    @app.get("/notification-templates.js")
    def notification_templates_js():
        return send_file(resources.files("monitor.resources").joinpath("notification-templates.js"),
                         mimetype="application/javascript")

    @app.get("/soc-features.css")
    def soc_features_css():
        return send_file(resources.files("monitor.resources").joinpath("soc-features.css"), mimetype="text/css")

    @app.get("/soc-features.js")
    def soc_features_js():
        return send_file(resources.files("monitor.resources").joinpath("soc-features.js"), mimetype="application/javascript")

    @app.get("/display")
    @app.get("/screen")
    def display():
        return send_file(resources.files("monitor.resources").joinpath("display.html"))

    @app.get("/map-land.js")
    def map_land():
        return send_file(resources.files("monitor.resources").joinpath("map-land.js"), mimetype="application/javascript")

    @app.get("/display.css")
    def display_css():
        return send_file(resources.files("monitor.resources").joinpath("display.css"), mimetype="text/css")

    @app.get("/display-fix.css")
    def display_fix_css():
        return send_file(resources.files("monitor.resources").joinpath("display-fix.css"), mimetype="text/css")

    @app.get("/display.js")
    def display_js():
        return send_file(resources.files("monitor.resources").joinpath("display-wall.js"), mimetype="application/javascript")

    @app.get("/display-ui-fix.js")
    def display_ui_fix_js():
        return send_file(resources.files("monitor.resources").joinpath("display-ui-fix.js"), mimetype="application/javascript")

    @app.get("/health/ready")
    def ready():
        try:
            with db.connect() as conn:
                conn.execute("SELECT 1").fetchone()
                health = settings.section("health")
                disabled = input_settings(conn).get("disabled_devices", [])
                excluded = {f"{kind}:{key}" for key in disabled for kind in ("collector", "vpn")}
                required = [key for key in health.get("required_services", []) if key not in excluded]
                rows = {row["service"]: row for row in conn.execute(
                    "SELECT service,status,updated_at FROM service_heartbeats WHERE service IN (%s)"  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                    % ",".join("?" for _ in required), required
                )} if required else {}
            now = utc_now()
            unhealthy = []
            for service in required:
                row = rows.get(service)
                if row is None:
                    unhealthy.append({"service": service, "reason": "missing"})
                    continue
                updated = datetime.fromisoformat(row["updated_at"].replace("Z", "+00:00"))
                if updated.tzinfo is None:
                    updated = updated.replace(tzinfo=timezone.utc)
                age = max(0, (now - updated).total_seconds())
                maximum_age = _service_max_age(settings, service)
                if row["status"] not in HEALTHY_STATUSES or age > maximum_age:
                    unhealthy.append({"service": service, "reason": "stale_or_unhealthy", "age_seconds": round(age)})
            if unhealthy:
                return jsonify({"error": {"code": "NOT_READY", "message": "required services unavailable",
                                           "services": unhealthy},
                                "meta": {"request_id": g.request_id}}), 503
            return ok({"status": "ready", "required_services": required})
        except Exception as exc:
            app.logger.warning("readiness check failed", exc_info=exc, extra={"request_id": g.request_id})
            return jsonify({"error": {"code": "NOT_READY", "message": "service dependencies unavailable"},
                            "meta": {"request_id": g.request_id}}), 503

    @app.get("/metrics")
    def metrics():
        now = utc_now()
        with db.connect() as conn:
            oldest_action = conn.execute(
                "SELECT MIN(created_at) FROM action_outbox WHERE status IN ('pending','retry','running')"
            ).fetchone()[0]
            heartbeats = conn.execute("SELECT service,status,updated_at FROM service_heartbeats WHERE " + ACTIVE_LOG_SERVICE).fetchall()  # nosec B608 # Fixed service predicate.
            values = {
                "monitor3_events_total": conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0],
                "monitor3_blacklist_active": conn.execute("SELECT COUNT(*) FROM blacklist_entries WHERE desired_state IN ('pending_block','blocked')").fetchone()[0],
                "monitor3_reviews_open": conn.execute("SELECT COUNT(*) FROM review_cases r JOIN security_events e ON e.id=r.event_id WHERE r.status IN ('open','claimed') AND r.closed_at IS NULL").fetchone()[0],
                "monitor3_actions_pending": conn.execute("SELECT COUNT(*) FROM action_outbox WHERE status IN ('pending','retry','running')").fetchone()[0],
                "monitor3_actions_dead": conn.execute("SELECT COUNT(*) FROM action_outbox WHERE status='dead'").fetchone()[0],
                "monitor3_parse_failures_total": conn.execute("SELECT COALESCE(SUM(count),0) FROM parse_failures").fetchone()[0],
                "monitor3_hosts_offline": conn.execute(
                    "SELECT COUNT(*) FROM hosts WHERE status='offline' AND " + MONITORED_HOST  # nosec B608 # Fixed asset predicate.
                ).fetchone()[0],
                "monitor3_vpn_active": conn.execute("SELECT COUNT(*) FROM vpn_sessions WHERE status='active'").fetchone()[0],
            }
            cycle = operations.cycle_result(conn)
            if cycle:
                values["monitor3_maintenance_last_success_timestamp_seconds"] = (
                    datetime.fromisoformat(cycle["last_success"]).timestamp() if cycle.get("last_success") else 0)
                values["monitor3_maintenance_last_cycle_errors"] = cycle["errors"]
                values["monitor3_maintenance_last_cycle_duration_seconds"] = cycle["duration"]
                values["monitor3_maintenance_last_cycle_protected_events"] = cycle["protected"]
        heartbeat_ages = []
        unhealthy = 0
        for row in heartbeats:
            updated = datetime.fromisoformat(row["updated_at"].replace("Z", "+00:00"))
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=timezone.utc)
            age = max(0, (now - updated).total_seconds())
            heartbeat_ages.append((row["service"], age))
            if row["status"] not in HEALTHY_STATUSES or age > _service_max_age(settings, row["service"]):
                unhealthy += 1
        values["monitor3_services_unhealthy"] = unhealthy
        values["monitor3_actions_oldest_age_seconds"] = 0
        if oldest_action:
            created = datetime.fromisoformat(oldest_action.replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            values["monitor3_actions_oldest_age_seconds"] = max(0, (now - created).total_seconds())
        if getattr(db, "dialect", "") == "sqlite":
            values["monitor3_database_bytes"] = db.path.stat().st_size if db.path.exists() else 0
        lines = ["# TYPE " + name + " gauge\n" + name + " " + str(value) for name, value in values.items()]
        lines.append("# TYPE monitor3_service_heartbeat_age_seconds gauge")
        for service, age in heartbeat_ages:
            safe_service = service.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            lines.append(f'monitor3_service_heartbeat_age_seconds{{service="{safe_service}"}} {age}')
        return Response("\n".join(lines) + "\n", mimetype="text/plain")

    @app.get("/api/v1/overview")
    @require_role("viewer")
    def overview():
        today = utc_now().date().isoformat()
        with db.connect() as conn:
            data = {
                "active_blacklist": conn.execute("SELECT COUNT(*) FROM blacklist_entries WHERE desired_state IN ('pending_block','blocked')").fetchone()[0],
                "pending_actions": conn.execute("SELECT COUNT(*) FROM action_outbox WHERE status IN ('pending','retry','running')").fetchone()[0],
                "open_reviews": conn.execute("SELECT COUNT(*) FROM review_cases r JOIN security_events e ON e.id=r.event_id WHERE r.status IN ('open','claimed') AND r.closed_at IS NULL").fetchone()[0],
                "today_events": conn.execute(
                    """SELECT COUNT(*) FROM security_events e WHERE e.occurred_at>=?
                    AND EXISTS (SELECT 1 FROM policy_decisions d
                                WHERE d.event_id=e.id AND d.decision<>'IGNORE')""", (today,)
                ).fetchone()[0],
                "offline_hosts": conn.execute(
                    "SELECT COUNT(*) FROM hosts WHERE status='offline' AND " + MONITORED_HOST  # nosec B608 # Fixed asset predicate.
                ).fetchone()[0],
                "active_vpn": conn.execute("SELECT COUNT(*) FROM vpn_sessions WHERE status='active'").fetchone()[0],
            }
        return ok(data)

    def paged_query(sql: str, params=(), *, source_locations=False, count_sql=None):
        try:
            size = min(max(int(request.args.get("page_size", 50)), 1), 200)
            page = max(int(request.args.get("page", 1)), 1)
        except (TypeError, ValueError):
            return jsonify({"error": {"code": "VALIDATION_ERROR",
                                      "message": "page and page_size must be integers"},
                            "meta": {"request_id": g.request_id}}), 400
        offset = (page - 1) * size
        if offset > 10_000_000:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "page is too large"},
                            "meta": {"request_id": g.request_id}}), 400
        with db.connect() as conn:
            total = conn.execute(count_sql or f"SELECT COUNT(*) FROM ({sql}) AS count_query", params).fetchone()[0]  # nosec B608 # SQL is built by internal callers from fixed clauses; values are bound.
            fetched = conn.execute(sql + " LIMIT ? OFFSET ?", (*params, size + 1, offset)).fetchall()
            rows = [dict(row) for row in fetched[:size]]
            if source_locations:
                enrich_source_locations(db, conn, rows)
        return ok(rows, page=page, page_size=size, total=total, has_more=len(fetched) > size)

    def paged_rows(rows: list[dict]):
        try:
            size = min(max(int(request.args.get("page_size", 50)), 1), 200)
            page = max(int(request.args.get("page", 1)), 1)
        except (TypeError, ValueError):
            return jsonify({"error": {"code": "VALIDATION_ERROR",
                                      "message": "page and page_size must be integers"},
                            "meta": {"request_id": g.request_id}}), 400
        offset = (page - 1) * size
        return ok(rows[offset:offset + size], page=page, page_size=size,
                  total=len(rows), has_more=len(rows) > offset + size)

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

    def add_time_filters(clauses: list[str], params: list, column: str):
        start = query_text("date_from") or query_text("start")
        end = query_text("date_to") or query_text("end")
        if start:
            clauses.append(f"{column}>=?")
            params.append(start)
        if end:
            clauses.append(f"{column}<=?")
            params.append(end + "T23:59:59" if len(end) == 10 else end)

    def where_clause(clauses: list[str]) -> str:
        return (" WHERE " + " AND ".join(clauses)) if clauses else ""

    def filter_memory_rows(rows: list[dict], *, text_fields=(), exact_fields=None, date_field: str = "") -> list[dict]:
        exact_fields = exact_fields or {}
        q = query_text("q").casefold()
        if q:
            rows = [
                row for row in rows
                if any(q in str(row.get(field, "")).casefold() for field in text_fields)
            ]
        for arg_name, fields in exact_fields.items():
            value = query_text(arg_name)
            if not value:
                continue
            wanted = value.casefold()
            rows = [
                row for row in rows
                if any(str(row.get(field, "")).casefold() == wanted for field in fields)
            ]
        start = query_text("date_from") or query_text("start")
        end = query_text("date_to") or query_text("end")
        if date_field and (start or end):
            end_value = end + "T23:59:59" if end and len(end) == 10 else end
            rows = [
                row for row in rows
                if (not start or str(row.get(date_field, "")) >= start)
                and (not end_value or str(row.get(date_field, "")) <= end_value)
            ]
        return rows

    @app.get("/api/v1/events")
    @require_role("viewer")
    def events():
        clauses, params = [], []
        add_time_filters(clauses, params, "e.occurred_at")
        add_like_filter(clauses, params, "e.src_ip", "src_ip")
        add_like_filter(clauses, params, "e.dst_ip", "dst_ip")
        add_like_filter(clauses, params, "e.source", "source")
        add_like_filter(clauses, params, "e.category", "category")
        add_exact_filter(clauses, params, "e.severity", "severity")
        add_like_filter(clauses, params, "e.device_id", "device_id")
        add_text_search(clauses, params, ("e.src_ip", "e.dst_ip", "e.source", "e.category", "e.device_id"))
        return paged_query(
            """SELECT e.*,
            json_extract(e.attributes_json,'$.source_location') AS source_location,
              json_extract(e.attributes_json,'$.src_location') AS legacy_source_location,
              (SELECT d.location FROM policy_decisions d
               WHERE d.event_id=e.id ORDER BY d.created_at DESC LIMIT 1) AS decision_source_location
            FROM security_events e""" + where_clause(clauses) + " ORDER BY e.occurred_at DESC",  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
            tuple(params), source_locations=True,
            count_sql="SELECT COUNT(*) FROM security_events e" + where_clause(clauses),  # nosec B608 # Fixed event columns, filter values bound via params.
        )

    @app.get("/api/v1/events/<event_id>")
    @require_role("viewer")
    def event_detail(event_id):
        with db.connect() as conn:
            event = conn.execute("SELECT * FROM security_events WHERE id=?", (event_id,)).fetchone()
            if not event:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "事件不存在"}}), 404
            decisions = [dict(x) for x in conn.execute("SELECT * FROM policy_decisions WHERE event_id=?", (event_id,))]
        return ok({"event": dict(event), "decisions": decisions})

    def active_blacklist_ids(conn):
        return {row[0] for row in conn.execute(
            """SELECT DISTINCT aggregate_id FROM action_outbox WHERE aggregate_type='blacklist'
               AND status NOT IN ('cancelled','dead','succeeded')""")}

    def can_delete_local_blacklist(row, mirrored, uncertain, active=True):
        if row["desired_state"] == row["actual_state"] == "unblocked":
            return not mirrored and not active
        return (row["actual_state"] == "unknown" and not row["actual_firewall_target"]
                and not row["confirmed_expires_at"] and not mirrored and not uncertain)

    @app.get("/api/v1/blacklist")
    @require_role("viewer")
    def blacklist():
        with db.connect() as conn:
            sync_id = selected_sync_target_id(conn)
            enforcement_id = selected_enforcement_target_id(conn)
            firewall_rows = [dict(row) for row in conn.execute(
                """SELECT f.id,f.ip,f.reason,'FIREWALL' AS source,direction AS category,
                'blocked' AS desired_state,'blocked' AS actual_state,
                f.expires_at AS desired_expires_at,description,hit_count,inserted_at,
                age_time,direction,protocol,'firewall' AS origin,synced_at,
                g.country AS geo_country,g.region AS geo_region,g.city AS geo_city
                FROM firewall_list_entries f LEFT JOIN ip_geo_cache g ON g.ip=f.ip
                WHERE list_type='blacklist' ORDER BY inserted_at DESC,direction,f.ip"""
            )]
            mirrored = {(row["ip"], row["direction"]) for row in firewall_rows}
            local_rows = [dict(row) | {"origin": "local", "direction": "src"}
                          for row in conn.execute(
                              """SELECT b.*,(
                                   SELECT json_extract(o.payload_json,'$.description') FROM action_outbox o
                                   WHERE o.idempotency_key=(CASE WHEN b.source='MANUAL' THEN 'manual-block:' ELSE 'block:' END)||b.id||':'||b.version
                                   AND json_valid(o.payload_json)) AS description,g.country AS geo_country,g.region AS geo_region,g.city AS geo_city
                                 FROM blacklist_entries b LEFT JOIN ip_geo_cache g ON g.ip=b.ip
                                 ORDER BY b.last_seen_at DESC""")]
            mode, enabled_at = enforcement_state(
                settings, conn, enforcement_id, enforcement_config(settings, enforcement_id, conn))
            latest_waiting = dict(conn.execute("""SELECT aggregate_id,MAX(created_at)
                FROM action_outbox WHERE aggregate_type='blacklist'
                AND action_type IN ('BLOCK','REFRESH_BLOCK') AND status IN ('pending','retry')
                GROUP BY aggregate_id"""))
            active = active_blacklist_ids(conn)
            uncertain = {row[0] for row in conn.execute(
                """SELECT DISTINCT a.aggregate_id FROM action_outbox a
                   JOIN blacklist_entries b ON b.id=a.aggregate_id
                   WHERE a.aggregate_type='blacklist'
                   AND (a.attempts>0 OR a.status NOT IN ('pending','cancelled'))""")}
        for row in local_rows:
            if row["desired_state"] == "pending_block":
                latest = latest_waiting.get(row["id"])
                expiry = row.get("desired_expires_at")
                row["dispatch_hint"] = (
                    "已过期" if expiry and expiry <= utc_now().isoformat() else
                    "未下发 · 设备已有此 IP" if (row.get("last_error") or "").startswith("设备黑名单已有此 IP") else
                    "历史任务未补发" if enabled_at and latest and latest < enabled_at else
                    "自动下发已关闭" if mode == "disabled" else
                    "本地待下发" if latest else "需核查任务")
            row["can_delete_local"] = can_delete_local_blacklist(
                row, (row["ip"], "src") in mirrored, row["id"] in uncertain, row["id"] in active)
            if row["desired_state"] == "pending_unblock":
                row["status_label"] = ("解封异常" if row["actual_state"] == "error" else
                                       "模拟解封" if row["actual_state"] == "simulated" else "解封中")
            elif row["desired_state"] == "pending_block":
                row["status_label"] = row["dispatch_hint"]
            else:
                row["status_label"] = {"unblocked": "已解封", "blocked": "已封禁",
                                       "error": "封禁异常"}.get(row["actual_state"], "待核对")
            row["source_label"] = "本地"
        for row in firewall_rows:
            row["device_editable"] = editable(row)
            row.pop("reason")
            row["source_label"] = "防火墙同步"
            row["status_label"] = "设备已记录"
        local_locations = {row["ip"]: row["location"] for row in local_rows}
        for row in firewall_rows + local_rows:
            cached = "/".join(value for value in
                              (row.pop(key) for key in ("geo_country", "geo_region", "geo_city")) if value)
            location = row.get("location") or local_locations.get(row["ip"])
            if location in (None, "", "UNKNOWN", "MANUAL"):
                location = cached or source_scope(row["ip"])
            row["location"] = location
        rows = filter_memory_rows(
            firewall_rows + [row for row in local_rows
                             if (row["ip"], "src") not in mirrored
                             or (row.get("actual_firewall_target") or enforcement_id) != sync_id],
            text_fields=("ip", "description", "category", "location", "source", "origin", "desired_state", "actual_state", "dispatch_hint", "status_label", "source_label"),
            exact_fields={
                "direction": ("direction",),
                "status": ("actual_state", "desired_state", "status_label"),
                "source": ("source", "origin", "source_label"),
            },
            date_field="inserted_at",
        )
        ip_value = query_text("ip")
        if ip_value:
            rows = [row for row in rows if ip_value in str(row.get("ip", ""))]
        return paged_rows(rows)

    def source_scope(ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return "UNKNOWN"
        return "INTERNAL" if not address.is_global or address.is_multicast else "UNKNOWN"

    @app.get("/api/v1/blacklist/sync-target")
    @require_role("viewer")
    def blacklist_sync_target():
        firewall = settings.section("firewall")
        with db.connect() as conn:
            targets = sync_targets(settings, conn)
            approved = enforcement_targets(settings, conn)
            target_id = selected_sync_target_id(conn)
            enforcement_id = selected_enforcement_target_id(conn)
            output = enforcement_config(settings, enforcement_id, conn)
            beat = conn.execute("""SELECT status,details_json,updated_at FROM service_heartbeats
                WHERE service='firewall-sync'""").fetchone()
            action = conn.execute("SELECT details_json FROM service_heartbeats WHERE service='action-worker'").fetchone()
            mode, window = enforcement_state(settings, conn, enforcement_id, output)
            jobs = dict(conn.execute("""SELECT action_type,COUNT(*) FROM action_outbox
                WHERE aggregate_type='blacklist' AND action_type IN ('BLOCK','REFRESH_BLOCK','UNBLOCK')
                  AND status IN ('pending','retry') GROUP BY action_type""").fetchall())
            block_rules = [dict(r) for r in conn.execute("""
                 SELECT id, name, json_extract(definition_json,'$.match.window_seconds') AS seconds,
                        json_extract(definition_json,'$.match.count_gte') AS threshold
                 FROM managed_playbooks WHERE enabled=1 AND json_extract(definition_json,'$.trigger')='event_block'
                 ORDER BY priority DESC""")]
            recent_blocks = dict(conn.execute("""SELECT status,COUNT(*) FROM playbook_executions
                WHERE created_at>=? AND action_type='BLOCK' GROUP BY status""",
                ((utc_now()-timedelta(hours=24)).isoformat(),)))
            entries = conn.execute("""SELECT COUNT(*), COUNT(CASE WHEN desired_expires_at>:now THEN 1 END),
                COUNT(CASE WHEN desired_expires_at>:now AND :same AND EXISTS (
                    SELECT 1 FROM firewall_list_entries f WHERE f.list_type='blacklist' AND f.direction='src'
                    AND f.ip=b.ip AND lower(f.protocol)='any' AND f.synced_at>=:cutoff) THEN 1 END)
                FROM blacklist_entries b WHERE desired_state='pending_block'""",
                {"now":utc_now().isoformat(),"same":target_id==enforcement_id,
                 "cutoff":(utc_now()-timedelta(minutes=5)).isoformat()}).fetchone()
        details = json.loads(beat["details_json"] or "{}") if beat else {}
        ready = bool(beat and details.get("target_id") == target_id)
        action_detail = json.loads(action["details_json"] or "{}") if action else {}
        action_mode = action_detail.get("firewall_mode")
        output_choices = [public_sync_target(item) for item in approved.values()]
        if DEFAULT_SYNC_TARGET not in approved:
            output_choices.insert(0, {"id": DEFAULT_SYNC_TARGET, "name": "服务器默认配置",
                                      "host": firewall.get("host"), "port": firewall.get("port", 22),
                                      "provider": firewall.get("provider", "huawei_ssh")})
        return ok({
            "selected_id": target_id, "target": public_sync_target(targets.get(target_id)),
            "targets": [public_sync_target(item) for item in targets.values()],
            "synchronization": {"status": beat["status"] if ready else "waiting",
                                "checked_at": beat["updated_at"] if ready else None},
            "enforcement": {"id": enforcement_id, "provider": (output or {}).get("provider", "huawei_ssh"),
                            "host": (output or {}).get("host"), "name": (output or {}).get("name"),
                            "port": int((output or {}).get("port", 22)), "mode": mode, "worker_mode": action_mode,
                            "enabled_at": window, "worker_ready": action_mode == mode and (mode != "live" or
                                (action_detail.get("firewall_target") == enforcement_id and
                                 action_detail.get("firewall_enabled_at") == window)),
                            "configured": bool(enforcement_binding(enforcement_id, output))},
            "automatic_rules": block_rules, "block_results_24h": recent_blocks,
            "backlog": {"block_jobs": jobs.get("BLOCK", 0) + jobs.get("REFRESH_BLOCK", 0),
                        "release_jobs": jobs.get("UNBLOCK", 0), "entries": entries[0], "unexpired_entries": entries[1], "seen_on_device": entries[2]},
            "can_manage_automatic_enforcement": g.identity.permits("admin"),
            "enforcement_targets": output_choices,
            "can_change_enforcement": not ({"live", "playbook"} & {mode, action_mode}),
        })

    @app.put("/api/v1/blacklist/automatic-enforcement")
    @require_role("admin")
    def set_automatic_enforcement():
        if not secure_firewall_web():
            return firewall_list_error("HTTPS_REQUIRED", "请通过 HTTPS 操作自动下发开关", 403)
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or type(body.get("enabled")) is not bool:
            return firewall_list_error("VALIDATION_ERROR", "请选择开启或关闭自动下发", 400)
        enabled = body["enabled"]
        with db.transaction(immediate=True) as conn:
            target = selected_enforcement_target_id(conn)
            output = enforcement_config(settings, target, conn)
            binding = enforcement_binding(target, output)
            if enabled and (not binding or body.get("target_id") != target
                            or body.get("target_host") != binding[1] or body.get("target_port") != binding[2]):
                return firewall_list_error("CONFLICT", "下发目标已变化，请刷新页面后重新确认", 409)
            before = web_enforcement(conn)
            if enabled and before and before.get("binding") == binding and before.get("enabled_at"):
                return ok({"enabled": True, "enabled_at": before["enabled_at"]})
            now = utc_now().isoformat()
            value = {"binding": binding if enabled else None, "enabled_at": now if enabled else None}
            conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                         (WEB_ENFORCEMENT_SETTING, json.dumps(value), now))
            audit(conn, g.identity.name, "configure", "firewall_automatic_enforcement", target,
                  "开启自动下发，仅处理开启后新任务" if enabled else "关闭自动下发", before, value)
        return ok({"enabled": enabled, "enabled_at": value["enabled_at"]})

    @app.put("/api/v1/blacklist/sync-target")
    @require_role("admin")
    def set_blacklist_sync_target():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not {"target_id", "enforcement_target_id"} & body.keys():
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "请选择同步或下发目标"}}), 400
        target_id = body.get("target_id")
        enforcement_id = body.get("enforcement_target_id")
        with db.transaction(immediate=True) as conn:
            targets = sync_targets(settings, conn)
            if "target_id" in body and (not isinstance(target_id, str) or target_id not in targets):
                return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "请选择已登记的同步设备"}}), 400
            if "enforcement_target_id" in body and (not isinstance(enforcement_id, str) or (
                    enforcement_id != DEFAULT_SYNC_TARGET and enforcement_id not in enforcement_targets(settings, conn))):
                return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "请选择已授权下发的设备"}}), 400
            before = selected_sync_target_id(conn)
            previous_output = selected_enforcement_target_id(conn)
            changed_sync = target_id is not None and target_id != before
            changed_output = enforcement_id is not None and enforcement_id != previous_output
            if changed_output:
                heartbeat = conn.execute("SELECT details_json FROM service_heartbeats WHERE service='action-worker'").fetchone()
                running_mode = json.loads(heartbeat[0] or "{}").get("firewall_mode") if heartbeat else None
                mode, _ = enforcement_state(settings, conn, previous_output,
                                            enforcement_config(settings, previous_output, conn))
                if {"live", "playbook"} & {mode, running_mode}:
                    return jsonify({"error": {"code": "CONFLICT", "message": "真实下发开启期间不能切换下发设备"}}), 409
            for setting_name, target_key, changed in (
                (SYNC_SETTING, target_id, changed_sync), (ENFORCEMENT_SETTING, enforcement_id, changed_output),
            ):
                if not changed:
                    continue
                conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                    ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                    (setting_name, json.dumps(target_key), utc_now().isoformat()))
            if changed_sync:
                conn.execute("DELETE FROM firewall_list_entries")
                audit(conn, g.identity.name, "configure", "firewall_sync", target_id, "切换名单读取同步设备",
                      {"target_id": before}, {"target_id": target_id})
            if changed_output:
                audit(conn, g.identity.name, "configure", "firewall_enforcement", enforcement_id, "切换封禁下发设备",
                      {"target_id": previous_output}, {"target_id": enforcement_id})
        return ok({"changed": changed_sync or changed_output, "sync_changed": changed_sync,
                   "enforcement_changed": changed_output})

    def editable_firewall(conn):
        target_id = selected_sync_target_id(conn)
        target = sync_targets(settings, conn).get(target_id)
        if not target:
            return None, None, False
        binding = [target_id, target["host"], int(target.get("port", 22))]
        row = conn.execute("SELECT value_json FROM runtime_settings WHERE name='firewall_manual_list_writes'").fetchone()
        return target, binding, bool(row and json.loads(row[0]) == binding)

    def secure_firewall_web():
        return request.is_secure or (
            request.remote_addr in {"127.0.0.1", "::1"} and request.host.split(":", 1)[0] in {"localhost", "127.0.0.1"}
        )

    def firewall_list_error(code, message, status):
        return jsonify({"error": {"code": code, "message": message}}), status

    def reconcile_manual_blacklist(conn, target, method, body, reason):
        key = target["id"]
        if (selected_enforcement_target_id(conn) != key or
                enforcement_binding(key, enforcement_config(settings, key, conn)) != enforcement_binding(key, target)):
            return
        active = active_blacklist_ids(conn)
        ip = body["original_ip"]
        for row in conn.execute("""SELECT id FROM blacklist_entries WHERE ip=? AND actual_firewall_target=?
                                  AND desired_state='blocked' AND actual_state='blocked'""", (ip, key)).fetchall():
            if row["id"] in active:
                continue
            if method == "PUT" and body["ip"] == ip:
                # A previous local timeout must not undo a manually extended device rule.
                # The local deadline column is NOT NULL, including for permanent entries.
                minutes = body.get("minutes")
                deadline = (utc_now() + timedelta(minutes=minutes) if minutes is not None
                            else datetime.max.replace(tzinfo=timezone.utc)).isoformat()
                conn.execute("""UPDATE blacklist_entries SET desired_expires_at=?,confirmed_expires_at=?
                                WHERE id=?""", (deadline, deadline, row["id"]))
                continue
            conn.execute("""UPDATE blacklist_entries SET desired_state='unblocked',actual_state='unblocked',
                            confirmed_expires_at=NULL,last_error=NULL WHERE id=?""", (row["id"],))
            audit(conn, g.identity.name, "manual_device_release", "blacklist", row["id"], reason,
                  {"ip": ip, "target": key, "state": "blocked"}, {"state": "unblocked"})

    def reconcile_releases(conn, target, started):
        # Only an old source-IP verification failure with the matching destination
        # rule still present can be resolved here. Preserve the original outbox result.
        key = target["id"]
        if (selected_enforcement_target_id(conn) != key or
                enforcement_binding(key, enforcement_config(settings, key, conn)) != enforcement_binding(key, target)):
            return 0
        rows = conn.execute("""
            SELECT b.id,b.ip,a.id AS task FROM blacklist_entries b JOIN action_outbox a ON a.id=(
                SELECT o.id FROM action_outbox o WHERE o.aggregate_type='blacklist' AND o.aggregate_id=b.id
                ORDER BY o.created_at DESC,o.id DESC LIMIT 1)
            WHERE b.desired_state='pending_unblock' AND b.actual_state='error' AND b.actual_firewall_target=?
              AND b.last_error='firewall did not confirm unblocked IP'
              AND a.status='dead' AND a.action_type='UNBLOCK' AND a.last_error=b.last_error AND a.updated_at<?
              AND json_valid(a.payload_json) AND json_extract(a.payload_json,'$.firewall_target')=?
              AND json_extract(a.payload_json,'$.ip')=b.ip
              AND NOT EXISTS (SELECT 1 FROM action_outbox o WHERE o.aggregate_type='blacklist'
                  AND o.aggregate_id=b.id AND o.status NOT IN ('cancelled','dead','succeeded'))
              AND EXISTS (SELECT 1 FROM firewall_list_entries f WHERE f.list_type='blacklist'
                  AND f.ip=b.ip AND f.direction='dst')
              AND NOT EXISTS (SELECT 1 FROM firewall_list_entries f WHERE f.list_type='blacklist'
                  AND f.ip=b.ip AND f.direction='src')""", (key, started, key)).fetchall()
        for row in rows:
            conn.execute("""UPDATE blacklist_entries SET desired_state='unblocked',actual_state='unblocked',
                            confirmed_expires_at=NULL,last_error=NULL WHERE id=?""", (row["id"],))
            audit(conn, g.identity.name, "reconcile_release", "blacklist", row["id"],
                  "完整回读确认源地址已解封，目的地址规则仍在", dict(row), {"target": key, "state": "unblocked"})
        return len(rows)

    @app.post("/api/v1/firewall-lists/refresh")
    @require_role("operator")
    def refresh_firewall_lists():
        if not secure_firewall_web():
            return firewall_list_error("HTTPS_REQUIRED", "请通过 HTTPS 重新同步防火墙名单", 403)
        with db.connect() as conn:
            target, _, _ = editable_firewall(conn)
        if not target:
            return firewall_list_error("CONFLICT", "请先配置读取同步设备", 409)
        result = {"target_id": target["id"]}

        def after_sync(conn, started):
            result["reconciled"] = reconcile_releases(conn, target, started)
            result["checked_at"] = utc_now().isoformat()
            audit(conn, g.identity.name, "refresh", "firewall_sync", target["id"], "重新读取防火墙黑白名单",
                  after=result)

        try:
            client = HuaweiFirewallClient(target, sync_password(settings, target))
            counts = sync_once(db, client, target["id"], settings=settings, after_sync=after_sync)
        except ExternalServiceError as exc:
            app.logger.warning("firewall list validation failed: %s", type(exc).__name__)
            return firewall_list_error("DEVICE_READ_FAILED", "防火墙名单读取或完整性校验失败，已保留上次同步数据", 502)
        except Exception as exc:
            app.logger.warning("firewall list refresh failed: %s", type(exc).__name__)
            return firewall_list_error("DEVICE_READ_FAILED", "防火墙同步失败，请检查设备连接和服务日志", 502)
        if counts is None:
            return firewall_list_error("CONFLICT", "同步设备已切换或已有更新的名单，本次结果未覆盖当前数据", 409)
        return ok({**result, **counts})

    @app.get("/api/v1/firewall-lists/settings")
    @app.put("/api/v1/firewall-lists/settings")
    @require_role("admin")
    def firewall_list_settings():
        if request.method == "GET":
            with db.connect() as conn:
                target, _, enabled = editable_firewall(conn)
            return ok({"target": public_sync_target(target), "write_enabled": enabled, "directions": ["src", "dst"]})
        if not secure_firewall_web():
            return firewall_list_error("HTTPS_REQUIRED", "请通过 HTTPS 配置设备名单写入", 403)
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or type(body.get("enabled")) is not bool:
            return firewall_list_error("VALIDATION_ERROR", "请选择是否开启手工写入", 400)
        with db.transaction(immediate=True) as conn:
            target, binding, before = editable_firewall(conn)
            if target is None or body.get("target_id") != target["id"]:
                return firewall_list_error("CONFLICT", "名单读取设备已变化，请刷新后核对", 409)
            conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at)
                            VALUES('firewall_manual_list_writes',?,?) ON CONFLICT(name)
                            DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at""",
                         (json.dumps(binding if body["enabled"] else None), utc_now().isoformat()))
            audit(conn, g.identity.name, "configure", "firewall_manual_lists", target["id"],
                  "Web 手工名单写入设置", {"enabled": before}, {"enabled": body["enabled"]})
        return ok({"target": public_sync_target(target), "write_enabled": body["enabled"]})

    @app.get("/api/v1/firewall-lists/<list_type>")
    @app.post("/api/v1/firewall-lists/<list_type>")
    @app.put("/api/v1/firewall-lists/<list_type>")
    @app.delete("/api/v1/firewall-lists/<list_type>")
    @require_role("admin")
    def firewall_device_list(list_type):
        if list_type not in {"blacklist", "whitelist"}:
            return firewall_list_error("NOT_FOUND", "设备名单类型不存在", 404)
        if not secure_firewall_web():
            return firewall_list_error("HTTPS_REQUIRED", "请通过 HTTPS 操作防火墙名单", 403)
        method = request.method
        body = request.args if method == "GET" else request.get_json(silent=True)
        if body is None or method != "GET" and not isinstance(body, dict):
            return firewall_list_error("VALIDATION_ERROR", "名单参数格式无效", 400)
        if method == "GET":
            with db.connect() as conn:
                target, _, enabled = editable_firewall(conn)
                if not target or body.get("target_id") != target["id"]:
                    return firewall_list_error("CONFLICT", "名单读取设备已变化，请刷新后核对", 409)
                if body.get("refresh") != "1":
                    rows = [dict(row) for row in conn.execute(
                        "SELECT * FROM firewall_list_entries WHERE list_type=? ORDER BY direction,ip",
                        (list_type,),
                    )]
                    return ok({"rows": [public_item(row) for row in rows], "write_enabled": enabled,
                               "target": public_sync_target(target)})
            try:
                rows = HuaweiFirewallClient(target, sync_password(settings, target)).verified_items(list_type)
            except ExternalServiceError as exc:
                return firewall_list_error("DEVICE_READ_FAILED", str(exc), 502)
            except Exception as exc:
                app.logger.warning("firewall list read failed: %s", type(exc).__name__)
                return firewall_list_error("DEVICE_READ_FAILED", "设备名单读取失败，请检查 Monitor 到防火墙的连接和账号权限", 502)
            return ok({"rows": [public_item(row) for row in rows], "write_enabled": enabled,
                       "target": public_sync_target(target)})

        reason = body.get("reason", "")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300:
            return firewall_list_error("VALIDATION_ERROR", "请填写 1 至 300 字的操作原因", 400)
        direction = body.get("direction", "src")
        if direction not in ("src", "dst"):
            return firewall_list_error("VALIDATION_ERROR", "请选择源地址或目的地址", 400)
        try:
            if method != "DELETE":
                body["ip"] = destination(body, list_type)[0]
            if method != "POST":
                body["original_ip"] = str(ipaddress.IPv4Address(body.get("original_ip")))
        except ValueError as exc:
            return firewall_list_error("VALIDATION_ERROR", str(exc), 400)
        operation_id = str(uuid.uuid4())
        now = utc_now()
        with db.transaction(immediate=True) as conn:
            target, _, enabled = editable_firewall(conn)
            if not target or body.get("target_id") != target["id"]:
                return firewall_list_error("CONFLICT", "名单读取设备已变化，请刷新后核对", 409)
            if not enabled:
                return firewall_list_error("DEVICE_WRITE_DISABLED", "请先在 Web 启用该设备的手工名单写入", 409)
            lease_key = "firewall_manual_operation:" + target["id"]
            lease = conn.execute("SELECT value_json FROM runtime_settings WHERE name=?", (lease_key,)).fetchone()
            if lease and json.loads(lease[0])["until"] > now.isoformat():
                return firewall_list_error("CONFLICT", "该设备正在处理另一项名单操作", 409)
            conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                         (lease_key, json.dumps({"id": operation_id, "until": (now + timedelta(minutes=15)).isoformat()}),
                          now.isoformat()))
            audit(conn, g.identity.name, "device_list_requested", list_type, operation_id, reason,
                  {"target_id": target["id"], "method": method, "direction": direction, "original_ip": body.get("original_ip")},
                  {key: body[key] for key in ("ip", "minutes", "description") if key in body})
        outcome = "unverified"
        try:
            try:
                client = HuaweiFirewallClient(target, sync_password(settings, target))
                rows = client.verified_items(list_type)
                if method != "DELETE":
                    ip = body["ip"]
                    opposite = "whitelist" if list_type == "blacklist" else "blacklist"
                    other_rows = client.verified_items(opposite)
            except ExternalServiceError as exc:
                outcome = "precheck_failed"
                return firewall_list_error("DEVICE_PRECHECK_FAILED", "未写入。写入前名单核验失败。" + str(exc), 502)
            except Exception as exc:
                outcome = "precheck_failed"
                app.logger.warning("firewall list precheck failed: %s", type(exc).__name__)
                return firewall_list_error("DEVICE_PRECHECK_FAILED", "未写入。无法读取防火墙名单，请检查设备连接和账号权限。", 502)
            if method != "DELETE" and any(r["direction"] == direction and r["ip"] == ip for r in other_rows):
                raise ValueError("另一份设备名单已有同方向、同 IP 的规则，请先核对冲突规则")
            with db.connect() as conn:
                current, _, writable = editable_firewall(conn)
                if current != target or not writable:
                    raise ValueError("设备或写入权限已变化，请刷新后核对")
                if (method != "DELETE" and list_type == "blacklist"
                        and find_whitelist_match(conn, ip, utc_now().isoformat())):
                    raise ValueError("该地址命中有效白名单，不能直接封禁")
                if direction == "src" and selected_enforcement_target_id(conn) == target["id"]:
                    original = body.get("original_ip") if method != "POST" else None
                    pending = conn.execute("""SELECT 1 FROM blacklist_entries b JOIN action_outbox a
                        ON a.aggregate_type='blacklist' AND a.aggregate_id=b.id
                        WHERE b.ip IN (?,?) AND a.status NOT IN ('cancelled','dead','succeeded') LIMIT 1""",
                        (original, ip if method != "DELETE" else None)).fetchone()
                    if pending:
                        raise ValueError("该地址有未完成的封禁或解封任务，请先核对任务状态")
            rows = apply_change(client, list_type, rows, method, body, direction=direction)
            checked, tick = utc_now().isoformat(), time.monotonic_ns()
            outcome = "verified"
            published = False
            try:
                with db.transaction(immediate=True) as conn:
                    current, _, _ = editable_firewall(conn)
                    if current == target:
                        published = store_verified_lists(conn, {list_type: rows}, checked, tick)
                        if published and direction == "src" and list_type == "blacklist" and method in ("PUT", "DELETE"):
                            reconcile_manual_blacklist(conn, target, method, body, reason)
            except Exception:
                published = False
                app.logger.exception("verified firewall operation could not be mirrored")
            return ok({"rows": [public_item(row) for row in rows], "outcome": outcome, "published": published,
                       "target": public_sync_target(target), "write_enabled": True})
        except ValueError as exc:
            outcome = "conflict"
            return firewall_list_error("CONFLICT", str(exc), 409)
        except ExternalServiceError as exc:
            return firewall_list_error("DEVICE_RESULT_UNKNOWN", str(exc) + "。请从设备刷新后核对。", 502)
        except Exception:
            return firewall_list_error("DEVICE_RESULT_UNKNOWN", "设备未确认操作结果，请从设备刷新后核对", 502)
        finally:
            with db.transaction(immediate=True) as conn:
                conn.execute("""DELETE FROM runtime_settings WHERE name=?
                    AND json_extract(value_json,'$.id')=?""", (lease_key, operation_id))
                audit(conn, g.identity.name, "device_list_" + outcome, list_type, operation_id, reason,
                      None, {"target_id": target["id"], "method": method, "direction": direction})
                if outcome == "verified" and list_type == "blacklist" and method == "POST":
                    key = "firewall-device-block:" + operation_id
                    category = "积压黑名单补发" if body.get("description") == "Monitor_backlog" else "人工封禁"
                    if direction == "dst":
                        category += "（目的地址）"
                    notice = notification_payload("firewall_action", {
                        "result": "封禁成功（已回读确认）",
                        "ip": body["ip"],
                        "category": category + " · " + target["host"],
                        "time": readable_time(utc_now()),
                    })
                    EventService._enqueue(conn, "NOTIFY", "firewall_device_block", operation_id,
                                          {**notice, "dedup_key": key}, key, 50)

    @app.get("/api/v1/blacklist/firewall-devices")
    @require_role("admin")
    def list_web_firewalls():
        with db.connect() as conn:
            profiles = web_firewall_profiles(conn)
            return ok([{"id": key, **public_firewall_profile(profile)} for key, profile in profiles.items()])

    @app.post("/api/v1/blacklist/firewall-devices")
    @app.put("/api/v1/blacklist/firewall-devices/<device_id>")
    @app.delete("/api/v1/blacklist/firewall-devices/<device_id>")
    @require_role("admin")
    def manage_web_firewall(device_id=None):
        secure = request.is_secure or (request.remote_addr in {"127.0.0.1", "::1"} and
                  request.host.split(":", 1)[0] in {"localhost", "127.0.0.1"})
        if not secure:
            return jsonify({"error": {"code": "HTTPS_REQUIRED", "message": "请通过 HTTPS 管理防火墙凭据"}}), 403
        with db.transaction(immediate=True) as conn:
            profiles = web_firewall_profiles(conn)
            before = profiles.get(device_id)
            if device_id and not before:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "Web 候选设备不存在"}}), 404
            if request.method == "DELETE":
                if device_id in {selected_sync_target_id(conn), selected_enforcement_target_id(conn)}:
                    return jsonify({"error": {"code": "CONFLICT", "message": "请先切换正在使用的同步或下发目标"}}), 409
                after = None
                profiles.pop(device_id)
            else:
                if before and device_id == selected_enforcement_target_id(conn):
                    beat = conn.execute("SELECT details_json FROM service_heartbeats WHERE service='action-worker'").fetchone()
                    active_mode = json.loads(beat[0] or "{}").get("firewall_mode") if beat else None
                    mode, _ = enforcement_state(settings, conn, device_id, enforcement_config(settings, device_id, conn))
                    if {"live", "playbook"} & {mode, active_mode}:
                        return jsonify({"error": {"code": "CONFLICT", "message": "请先关闭真实下发再修改当前下发设备"}}), 409
                try:
                    after = validated_firewall_profile(settings, request.get_json(silent=True), before)
                except ValueError as error:
                    return jsonify({"error": {"code": "VALIDATION_ERROR", "message": str(error)}}), 400
                device_id = device_id or "web-" + uuid.uuid4().hex
                profiles[device_id] = after
            conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at) VALUES(?,?,?)
                ON CONFLICT(name) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                (PROFILES_SETTING, json.dumps(profiles, ensure_ascii=False), utc_now().isoformat()))
            audit(conn, g.identity.name, request.method.lower(), "firewall_profile", device_id, "管理 Web 防火墙设备",
                  public_firewall_profile(before) if before else None, public_firewall_profile(after) if after else None)
        return ok({"id": device_id})

    @app.get("/api/v1/blacklist/sync-config")
    @require_role("admin")
    def blacklist_sync_config():
        import yaml
        with db.connect() as conn:
            target_id = selected_sync_target_id(conn)
            firewall = sync_targets(settings, conn).get(target_id, settings.section("firewall"))
        portable = {
            "firewall": {
                "provider": "huawei_ssh", "mode": "disabled",
                "host": str(firewall.get("host", "")), "port": int(firewall.get("port", 22)),
                "username": str(firewall.get("username", "")), "known_hosts": "./config/known_hosts",
                "sync_interval_seconds": int(firewall.get("sync_interval_seconds", 15)),
            },
        }
        return ok({"configuration": yaml.safe_dump(portable, sort_keys=False, allow_unicode=True)})

    geo_cfg = settings.section("geolocation")
    geo_service = None

    def lookup_blacklist_location(ip):
        nonlocal geo_service
        if source_scope(ip) == "INTERNAL":
            return "INTERNAL"
        try:
            if geo_service is None:
                provider = create_registry().load("geolocation", str(geo_cfg.get("provider", "ip_api")))
                geo_service = provider(geo_cfg, database=db)
            return str(geo_service.lookup(ip) or "UNKNOWN")[:200]
        except Exception:
            return "UNKNOWN"

    @app.post("/api/v1/blacklist")
    @require_role("operator")
    def blacklist_create():
        body = request.get_json(silent=True) or {}
        try:
            ip = str(ipaddress.IPv4Address(str(body.get("ip", "")).strip()))
            _, minutes, description = destination({
                "ip": ip, "minutes": body.get("minutes", 1440),
                "description": body.get("description", "Monitor_manual"),
            }, "blacklist")
            if minutes is None:
                raise ValueError("必须填写封禁时长")
        except (ValueError, TypeError) as exc:
            return jsonify({"error": {"code": "VALIDATION_ERROR",
                                      "message": "请输入有效的来源 IPv4" if isinstance(exc, ipaddress.AddressValueError) else str(exc)}}), 400
        reason = str(body.get("reason", "")).strip()
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "必须填写 reason"}}), 400
        with db.connect() as conn:
            allowed = find_whitelist_match(conn, ip, utc_now().isoformat())
        if allowed:
            return jsonify({"error": {"code": "WHITELIST_CONFLICT",
                                      "message": f"该 IP 命中白名单 {allowed['network']}"}}), 409
        location = lookup_blacklist_location(ip)
        now = utc_now(); expires = now + timedelta(minutes=minutes)
        with db.transaction(immediate=True) as conn:
            allowed = find_whitelist_match(conn, ip, now.isoformat())
            if allowed:
                return jsonify({"error": {"code": "WHITELIST_CONFLICT",
                                          "message": f"该 IP 命中白名单 {allowed['network']}"}}), 409
            existing = conn.execute("SELECT * FROM blacklist_entries WHERE ip=?", (ip,)).fetchone()
            if selected_sync_target_id(conn) == selected_enforcement_target_id(conn):
                directions = {r[0] for r in conn.execute(
                    "SELECT direction FROM firewall_list_entries WHERE list_type='blacklist' AND ip=?", (ip,))}
                if directions:
                    labels = "、".join("源地址" if d == "src" else "目的地址" for d in sorted(directions))
                    return jsonify({"error": {"code": "DEVICE_DUPLICATE",
                        "message": f"{ip} 已在防火墙黑名单中（{labels}）。源和目的方向独立，本次未下发。请刷新设备名单核对。"}}), 409
            if existing and (existing["desired_state"] != "unblocked" or existing["actual_state"] == "blocked"
                             or conn.execute("""SELECT 1 FROM action_outbox WHERE aggregate_type='blacklist'
                                AND aggregate_id=? AND status IN ('pending','retry','running')""", (existing["id"],)).fetchone()):
                return jsonify({"error": {"code": "LOCAL_DUPLICATE",
                    "message": f"{ip} 已有本地记录，请核对状态或先清理已过期记录，未重复下发。"}}), 409
            entry_id = existing["id"] if existing else str(uuid.uuid4())
            conn.execute(
                """INSERT INTO blacklist_entries(id,ip,desired_state,actual_state,first_seen_at,last_seen_at,
                desired_expires_at,hit_count,category,source,location)
                VALUES(?,?,'pending_block','unknown',?,?,?,1,'MANUAL','MANUAL',?)
                ON CONFLICT(ip) DO UPDATE SET desired_state='pending_block',version=version+1,
                last_seen_at=excluded.last_seen_at,desired_expires_at=excluded.desired_expires_at,
                category='MANUAL',source='MANUAL',last_error=NULL,
                location=CASE WHEN excluded.location='UNKNOWN' AND blacklist_entries.location NOT IN ('','MANUAL','UNKNOWN')
                  THEN blacklist_entries.location ELSE excluded.location END""",
                (entry_id, ip, now.isoformat(), now.isoformat(), expires.isoformat(), location),
            )
            target = conn.execute("SELECT id,version FROM blacklist_entries WHERE ip=?", (ip,)).fetchone()
            EventService._enqueue(conn, "BLOCK", "blacklist", target["id"],
                                  {"ip": ip, "minutes": minutes, "category": "MANUAL", "description": description},
                                  f"manual-block:{target['id']}:{target['version']}", 100)
            audit(conn, g.identity.name, "create", "blacklist", target["id"], reason,
                  dict(existing) if existing else None,
                  {"ip": ip, "desired_state": "pending_block", "minutes": minutes, "description": description})
        return ok({"id": target["id"], "ip": ip, "status": "pending_block"}), 201

    @app.get("/api/v1/reviews")
    @require_role("viewer")
    def reviews():
        status = request.args.get("status")
        clauses, params = [], []
        if status in ("pending", "open", "claimed"):
            clauses.append("e.id IS NOT NULL")
        if status == "missing":
            clauses.append("e.id IS NULL AND r.status IN ('open','claimed') AND r.closed_at IS NULL")
        elif status == "pending":
            clauses.append("r.status IN ('open','claimed') AND r.closed_at IS NULL")
        elif status in ("ignored", "watching"):
            clauses.append("r.status=? AND ctl.name IS NOT NULL")
            params.append(status)
        elif status == "escalated":
            clauses.append("e.id IS NOT NULL AND r.status IN ('open','claimed') AND r.closed_at IS NULL"
                           " AND r.reason LIKE '观察升级 · %'")
        elif status == "handled":
            clauses.append("(r.status NOT IN ('open','claimed') OR r.closed_at IS NOT NULL)")
        elif status and status != "all":
            clauses.append("r.status=?")
            params.append(status)
        if all(not query_text(k) or len(query_text(k)) == 10 for k in ("date_from","date_to","start","end")):
            add_time_filters(clauses, params, "date(e.occurred_at,'+8 hours')")
        else:
            add_time_filters(clauses, params, "e.occurred_at")
        add_like_filter(clauses, params, "r.ip", "src_ip")
        add_like_filter(clauses, params, "e.dst_ip", "dst_ip")
        add_like_filter(clauses, params, "r.category", "category")
        add_like_filter(clauses, params, "r.source", "source")
        add_text_search(clauses, params, ("r.ip", "e.dst_ip", "r.category", "r.source", "r.reason"))
        sql = """SELECT r.*,e.id IS NULL AS evidence_missing,e.occurred_at AS event_time,
                 e.severity AS severity, json_extract(ctl.value_json,'$.until') AS ignore_until,
                 json_extract(ctl.value_json,'$.watch_count') AS watch_count,
                 ctl.name IS NOT NULL AS control_active,
                 COALESCE(e.src_ip,r.ip) AS attack_source_ip,e.dst_ip AS target_ip,
                 COALESCE((SELECT d.location FROM policy_decisions d
                           WHERE d.event_id=r.event_id ORDER BY d.created_at DESC LIMIT 1),'UNKNOWN') AS location
                 FROM review_cases r LEFT JOIN security_events e ON e.id=r.event_id
                 LEFT JOIN runtime_settings ctl ON ctl.name='review_control:'||r.dedup_key
                   AND json_extract(ctl.value_json,'$.review_id')=r.id
                   AND (r.status='watching' OR (r.status='ignored' AND json_extract(ctl.value_json,'$.until')>?))"""
        order = " ORDER BY e.occurred_at DESC,r.created_at DESC"
        if status == "pending":
            order = " ORDER BY (r.reason LIKE '观察升级 · %') DESC,e.occurred_at DESC,r.created_at DESC"
        return paged_query(sql + where_clause(clauses) + order, (utc_now().isoformat(), *params))

    @app.get("/api/v1/operations/summary")
    @require_role("viewer")
    def operations_summary():
        with db.connect() as conn:
            conn.execute("BEGIN")
            now = utc_now()
            data = operations.snapshot(conn, settings, now)
            age = _service_max_age(settings, "maintenance-worker")
            row = conn.execute("SELECT updated_at,status FROM service_heartbeats WHERE service='maintenance-worker'").fetchone()
            data["maintenance"]["heartbeat"] = row["updated_at"] if row else None
            data["maintenance"]["status"] = row["status"] if row else "missing"
            data["maintenance"]["stale"] = not row or row["updated_at"] < (now - timedelta(seconds=age)).isoformat()
            interval = max(60, int(settings.section("retention").get("interval_seconds", 300)))
            last = data["maintenance"].get("finished_at")
            data["maintenance"]["overdue"] = bool(last and last < (now - timedelta(seconds=interval+age)).isoformat())
        return ok(data)

    @app.get("/api/v1/services")
    @require_role("viewer")
    def services():
        clauses, params = [ACTIVE_LOG_SERVICE], []
        add_like_filter(clauses, params, "service", "q")
        add_exact_filter(clauses, params, "status", "status")
        return paged_query("SELECT * FROM service_heartbeats" + where_clause(clauses) + " ORDER BY service",  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           tuple(params))

    @app.get("/api/v1/actions")
    @require_role("viewer")
    def actions():
        clauses, params = [], []
        add_exact_filter(clauses, params, "status", "status")
        add_like_filter(clauses, params, "action_type", "action_type")
        add_like_filter(clauses, params, "aggregate_type", "aggregate_type")
        add_text_search(clauses, params, ("action_type", "aggregate_type", "aggregate_id", "last_error"))
        add_time_filters(clauses, params, "created_at")
        order = " ORDER BY updated_at DESC,created_at DESC,id DESC"
        recent_probe = (utc_now() - timedelta(minutes=10)).isoformat()
        select = """SELECT action_outbox.*,
            CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.ip') END AS task_ip,
            CASE WHEN action_type='UNBLOCK' AND aggregate_type='blacklist' THEN
                NOT EXISTS (SELECT 1 FROM blacklist_entries b WHERE b.id=action_outbox.aggregate_id
                    AND b.desired_state='pending_unblock') END AS release_obsolete,
            CASE WHEN action_type='VMWARE_RESTART' THEN (
                SELECT h.status FROM soc_assets a JOIN hosts h ON h.ip=a.ip
                WHERE a.id=action_outbox.aggregate_id AND a.asset_type='virtual' AND h.last_checked_at>=?
                  AND a.ip=CASE WHEN json_valid(action_outbox.payload_json)
                      THEN json_extract(action_outbox.payload_json,'$.ip') END
            ) END AS asset_probe_status FROM action_outbox"""
        return paged_query(select + where_clause(clauses) + order, (recent_probe, *params))  # nosec B608 # Filter clauses are fixed and values are bound.

    @app.get("/api/v1/vpn/sessions")
    @require_role("viewer")
    def vpn():
        clauses, params = [], []
        add_like_filter(clauses, params, "username", "username")
        add_like_filter(clauses, params, "client_ip", "client_ip")
        add_like_filter(clauses, params, "virtual_ip", "virtual_ip")
        add_exact_filter(clauses, params, "status", "status")
        add_time_filters(clauses, params, "login_at")
        add_text_search(clauses, params, ("username", "client_ip", "virtual_ip", "location"))
        return paged_query("SELECT * FROM vpn_sessions" + where_clause(clauses) + " ORDER BY login_at DESC",  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           tuple(params))

    @app.get("/api/v1/hosts")
    @require_role("viewer")
    def hosts():
        clauses, params = [], []
        add_like_filter(clauses, params, "ip", "ip")
        add_like_filter(clauses, params, "name", "name")
        add_like_filter(clauses, params, "site", "site")
        add_exact_filter(clauses, params, "status", "status")
        add_exact_filter(clauses, params, "kind", "kind")
        add_text_search(clauses, params, ("ip", "name", "site", "kind"))
        clauses.append(MONITORED_HOST)
        return paged_query("SELECT * FROM hosts" + where_clause(clauses) + " ORDER BY ip", tuple(params))  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608

    @app.get("/api/v1/alerts/recent")
    @require_role("viewer")
    def alerts():
        return paged_query(
            """SELECT d.created_at AS time,d.decision AS action,e.src_ip AS ip,e.category,e.source,d.reason
            FROM policy_decisions d JOIN security_events e ON e.id=d.event_id
            WHERE d.decision IN ('BLOCK','MANUAL_REVIEW','NOTIFY') ORDER BY d.created_at DESC""",
            count_sql="""SELECT COUNT(*) FROM policy_decisions d JOIN security_events e ON e.id=d.event_id
                         WHERE d.decision IN ('BLOCK','MANUAL_REVIEW','NOTIFY')""",
        )

    @app.get("/api/v1/stats/trend")
    @require_role("viewer")
    def trend():
        with db.connect() as conn:
            rows = [dict(x) for x in conn.execute(
                """SELECT substr(e.occurred_at,1,10) AS date,COUNT(*) AS events
                FROM security_events e WHERE e.occurred_at>=?
                AND EXISTS (SELECT 1 FROM policy_decisions d
                            WHERE d.event_id=e.id AND d.decision<>'IGNORE')
                GROUP BY substr(e.occurred_at,1,10) ORDER BY date""",
                ((utc_now() - timedelta(days=7)).isoformat(),),
            )]
        return ok(rows)

    def risk_rows(conn, definitions=None, limit=2000):
        if definitions is None:
            definitions = [json.loads(r[0]) for r in conn.execute(
                "SELECT definition_json FROM managed_playbooks WHERE enabled=1 "
                "AND json_extract(definition_json,'$.trigger')='risk_feed'")]
        engine = PlaybookEngine(definitions)
        now = utc_now().isoformat()
        trusted = {}
        for row in conn.execute("""SELECT event_id,src_ip,source,title AS category,severity,occurred_at
                FROM soc_alerts WHERE status IN ('open','investigating')
                ORDER BY occurred_at DESC LIMIT ?""", (limit,)):
            ip = row["src_ip"]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                addr = None

            def matches(match):
                scopes = match["source_scope"]
                if addr is None:
                    return False
                if "internal" in scopes and (not addr.is_global or addr.is_multicast):
                    return True
                if "whitelist" not in scopes:
                    return False
                if ip not in trusted:
                    trusted[ip] = bool(find_whitelist_match(conn, ip, now))
                return trusted[ip]

            yield dict(row), bool(engine.match_trigger("risk_feed", matches))

    def visible_risks(conn, *, wall=False):
        result = []
        for row, hidden in risk_rows(conn):
            if hidden:
                continue
            policy = conn.execute("""SELECT decision,location FROM policy_decisions
                WHERE event_id=? AND decision<>'IGNORE' ORDER BY created_at DESC LIMIT 1""",
                (row.pop("event_id"),)).fetchone()
            row["decision"] = policy["decision"] if policy else "OBSERVE"
            if wall:
                row.pop("src_ip")
                row["location"] = (policy["location"] if policy else None) or "UNKNOWN"
            result.append(row)
            if len(result) == 12:
                break
        return result

    def brain_charts(conn, cutoff):
        window_totals, hourly = _alert_window_stats(conn, cutoff)
        sources = _limit_source_summaries(_source_summaries(conn, settings, cutoff), 20)
        categories = [dict(row) for row in conn.execute(
            """SELECT title AS category,COUNT(*) AS events
            FROM soc_alerts WHERE occurred_at>=?
            GROUP BY title ORDER BY events DESC LIMIT 10""", (cutoff,)
        )]
        geography = [dict(row) for row in conn.execute(
            """SELECT COALESCE(NULLIF((SELECT d.location FROM policy_decisions d
                WHERE d.event_id=a.event_id AND d.decision<>'IGNORE'
                ORDER BY d.created_at DESC LIMIT 1),''),'UNKNOWN') AS location,
            COUNT(*) AS events,COUNT(DISTINCT a.src_ip) AS unique_sources
            FROM soc_alerts a WHERE a.occurred_at>=?
            GROUP BY location
            ORDER BY events DESC LIMIT 12""", (cutoff,)
        )]
        return {"totals": {"events_24h": window_totals["events"],
                           "unique_sources_24h": window_totals["sources"]},
                "sources": sources, "categories": categories, "hourly": hourly, "geography": geography}

    @app.get("/api/v1/soc/brain")
    @require_role("viewer")
    def soc_brain():
        """A single read model for the SOC command-center overview."""
        part = request.args.get("part")
        cutoff = (utc_now() - timedelta(hours=24)).isoformat()
        with db.connect() as conn:
            conn.execute('BEGIN')
            if part == "charts":
                return ok(brain_charts(conn, cutoff))
            charts = brain_charts(conn, cutoff) if part != "summary" else {"totals": {}}
            risks = visible_risks(conn, wall=False)
            services = [dict(row) for row in conn.execute(
                """SELECT service,status,updated_at,details_json
                FROM service_heartbeats WHERE """ + ACTIVE_LOG_SERVICE + " ORDER BY service"  # nosec B608 # Fixed service predicate.
            )]
            hosts = [dict(row) for row in conn.execute(
                "SELECT ip,name,kind,site,status,consecutive_failures,last_checked_at,last_changed_at "  # nosec B608 # Fixed asset predicate.
                "FROM hosts WHERE " + MONITORED_HOST + """
                ORDER BY CASE status WHEN 'offline' THEN 0 WHEN 'degraded' THEN 1
                WHEN 'online' THEN 2 ELSE 3 END,CASE kind WHEN 'site' THEN 0 ELSE 1 END,name,ip LIMIT 300"""
            )]
            vpn_cutoff = _vpn_active_cutoff(settings, input_settings(conn))
            vpn_sessions = [dict(row) for row in conn.execute(
                """SELECT username,client_ip,virtual_ip,login_at,last_seen_at,status,location,session_origin
                FROM vpn_sessions WHERE status='active' AND COALESCE(last_seen_at,login_at)>=? AND """
                + ACTIVE_VPN_SOURCE + " ORDER BY COALESCE(last_seen_at,login_at) DESC LIMIT 100",  # nosec B608 # Fixed VPN predicate; timestamp is bound.
                (vpn_cutoff,)
            )]
            vpn_traffic = _vpn_traffic_only(conn, vpn_cutoff)
            totals = {
                **charts["totals"],
                "open_reviews": conn.execute(
                    "SELECT COUNT(*) FROM review_cases r JOIN security_events e ON e.id=r.event_id WHERE r.status IN ('open','claimed') AND r.closed_at IS NULL"
                ).fetchone()[0],
                "active_blacklist": conn.execute(
                    "SELECT COUNT(*) FROM blacklist_entries WHERE desired_state IN ('pending_block','blocked')"
                ).fetchone()[0],
            }
        now = utc_now()
        healthy = 0
        normalized_services = []
        for row in services:
            updated = datetime.fromisoformat(row["updated_at"].replace("Z", "+00:00"))
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=timezone.utc)
            age = max(0, int((now - updated).total_seconds()))
            maximum_age = _service_max_age(settings, row["service"])
            is_healthy = row["status"] in HEALTHY_STATUSES and age <= maximum_age
            if row["status"] == "degraded" and age <= maximum_age:
                state = "degraded"
            else:
                state = "fresh" if is_healthy and age <= min(180, maximum_age) else ("delayed" if is_healthy else "stale")
            healthy += int(is_healthy)
            details = json.loads(row["details_json"] or "{}")
            normalized_services.append({
                "service": row["service"], "status": row["status"],
                "healthy": is_healthy, "health_state": state, "age_seconds": age,
                "max_age_seconds": maximum_age,
                "source": details.get("source", ""), "file": details.get("file", ""),
            })
        totals["services_healthy"] = healthy
        totals["services_total"] = len(services)
        vpn_workers = [s for s in normalized_services if s['service'].startswith('vpn:')]
        audit_sources = [
            stream for row in services if row["service"].startswith("vpn:")
            for stream in json.loads(row["details_json"] or "{}").get("sources", [])
            if ":login-audit" in str(stream.get("source", ""))
        ]
        vpn_status = {"collector_healthy": bool(vpn_workers) and all(s['healthy'] for s in vpn_workers),
                      "collector_age_seconds": max((s['age_seconds'] for s in vpn_workers), default=None),
                      "basis": "recent_activity",
                      "public_ip_known": sum(bool(s['client_ip']) for s in vpn_sessions),
                      "public_ip_missing": sum(not s['client_ip'] for s in vpn_sessions),
                      "audit_files_found": any(source.get("status") == "ready" for source in audit_sources),
                      "audit_files_monitored": len(audit_sources),
                      "public_ip_source": "USERLOGINSUCC.Client IP"}
        return ok({
            **charts, "totals": totals, "risks": risks, "services": normalized_services,
            "hosts": hosts, "vpn_sessions": vpn_sessions, "vpn_status": vpn_status, "vpn_traffic": vpn_traffic,
            "generated_at": now.isoformat(),
        })

    @app.put("/api/v1/display/center")
    @require_role("admin")
    def configure_display_center():
        body = request.get_json(silent=True)
        mode = body.get("mode") if isinstance(body, dict) else None
        if mode == "auto":
            with db.connect() as conn:
                previous = soc_center.read_center(conn)
            try:
                pos = soc_center.locate()
            except (ValueError, soc_center.requests.RequestException):
                return jsonify(error={"message": "IPIP 暂时无法定位，已保留原设置"}), 502
        elif mode == "manual":
            try:
                pos = soc_center.coordinates(body.get("lat"), body.get("lon"))
            except ValueError:
                return jsonify(error={"message": "请填写有效的纬度和经度"}), 400
        else:
            return jsonify(error={"message": "请选择定位方式"}), 400
        with db.transaction(immediate=True) as conn:
            before = soc_center.read_center(conn)
            if mode == "auto" and before != previous:
                return jsonify(error={"message": "定位设置已变化，请刷新后重试"}), 409
            center = soc_center.save_center(conn, mode, pos)
            audit(conn, g.identity.name, "configure", "display", "soc_center",
                  "更新 SOC 中心位置", before, center)
        return ok(center)

    @app.get("/api/v1/display/overview")
    @app.get("/api/v1/screen/overview")
    @require_role("viewer")
    def display_overview():
        """Sanitized aggregate read model for customer-facing wall displays."""
        cutoff = (utc_now() - timedelta(hours=24)).isoformat()
        with db.connect() as conn:
            conn.execute('BEGIN')
            asset_groups = [dict(row) for row in conn.execute(
                """SELECT CASE WHEN kind IN ('physical','virtual','network','site','server')
                            THEN kind ELSE 'other' END AS category,
                          COUNT(*) AS total, COUNT(CASE WHEN status='online' THEN 1 END) AS online
                   FROM hosts WHERE """ + MONITORED_HOST + " GROUP BY 1")]  # nosec B608 # MONITORED_HOST is a module-level SQL constant.
            # The display renders just these three panels. Keep the original full
            # response for clients which also consume services, reviews and VPN.
            if request.args.get("view") == "wall":
                center = soc_center.read_center(conn)
                geography, unknown = wall_geography(conn, cutoff)
                hourly = _alert_hours(conn, cutoff)
                conn.commit()
                soc_center.refresh_if_due(db, center)
                return ok({"soc_center": center, "can_set_center": g.identity.permits("admin"),
                           "totals": {"asset_groups": asset_groups, "unlocated_events": unknown},
                           "hourly": hourly, "geography": geography,
                           "generated_at": utc_now().isoformat()})
            window_totals, hourly = _alert_window_stats(conn, cutoff)
            vpn_cutoff = _vpn_active_cutoff(settings, input_settings(conn))
            totals = {
                "asset_groups": asset_groups,
                "events": window_totals['events'],
                "sources": window_totals['sources'],
                "blocked": conn.execute("SELECT COUNT(*) FROM blacklist_entries WHERE desired_state IN ('pending_block','blocked')").fetchone()[0],
                "reviews": conn.execute("SELECT COUNT(*) FROM review_cases r JOIN security_events e ON e.id=r.event_id WHERE r.status IN ('open','claimed') AND r.closed_at IS NULL").fetchone()[0],
                "assets_online": conn.execute(
                    "SELECT COUNT(*) FROM hosts WHERE status='online' AND kind<>'site' AND " + MONITORED_HOST  # nosec B608 # Fixed asset predicate.
                ).fetchone()[0],
                "assets_total": conn.execute(
                    "SELECT COUNT(*) FROM hosts WHERE kind<>'site' AND " + MONITORED_HOST  # nosec B608 # Fixed asset predicate.
                ).fetchone()[0],
                "vpn_online": conn.execute(
                    "SELECT COUNT(*) FROM vpn_sessions WHERE status='active' AND COALESCE(last_seen_at,login_at)>=? AND "
                    + ACTIVE_VPN_SOURCE,  # nosec B608 # Fixed VPN predicate; timestamp is bound.
                    (vpn_cutoff,),
                ).fetchone()[0],
                "vpn_audited": conn.execute(
                    """SELECT COUNT(*) FROM vpn_sessions WHERE status='active'
                    AND COALESCE(last_seen_at,login_at)>=? AND client_ip<>'' AND """ + ACTIVE_VPN_SOURCE,  # nosec B608 # Fixed VPN predicate; timestamp is bound.
                    (vpn_cutoff,),
                ).fetchone()[0],
                "vpn_traffic_only": len(_vpn_traffic_only(conn, vpn_cutoff)),
            }
            sources = _limit_source_summaries(_source_summaries(conn, settings, cutoff), 8)
            categories = [dict(x) for x in conn.execute(
                """SELECT title AS category,COUNT(*) AS events FROM soc_alerts WHERE occurred_at>=?
                GROUP BY title ORDER BY events DESC LIMIT 8""", (cutoff,))]
            center = soc_center.read_center(conn)
            geography, totals["unlocated_events"] = wall_geography(conn, cutoff)
            risks = visible_risks(conn, wall=True)
            sites = [dict(x) for x in conn.execute(
                """SELECT name,status,last_checked_at FROM hosts WHERE kind='site' AND EXISTS (
                    SELECT 1 FROM soc_assets a WHERE a.ip=hosts.ip AND a.asset_type='site'
                    AND a.source='host-monitor'
                    AND COALESCE(json_extract(a.attributes_json,'$.monitor_enabled'),1)<>0
                ) ORDER BY name""")]
            service_rows = [dict(x) for x in conn.execute(
                "SELECT service,status,updated_at FROM service_heartbeats WHERE " + ACTIVE_LOG_SERVICE + " ORDER BY service")]  # nosec B608 # Fixed service predicate.
        now = utc_now()
        healthy_services = 0
        for row in service_rows:
            updated = datetime.fromisoformat(row["updated_at"].replace("Z", "+00:00"))
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=timezone.utc)
            healthy_services += int(
                row["status"] in HEALTHY_STATUSES
                and (now - updated).total_seconds() <= _service_max_age(settings, row["service"])
            )
        totals["services_healthy"] = healthy_services
        totals["services_total"] = len(service_rows)
        totals["vpn_pending_audit"] = max(0, totals["vpn_online"] - totals["vpn_audited"])
        soc_center.refresh_if_due(db, center)
        return ok({"soc_center": center, "can_set_center": g.identity.permits("admin"),
                   "totals": totals, "hourly": hourly, "sources": sources,
                   "categories": categories, "geography": geography,
                   "risks": risks, "sites": sites, "generated_at": now.isoformat()})

    @app.get("/api/v1/stats/daily")
    @require_role("viewer")
    def daily_stats():
        days = min(max(int(request.args.get("days", 30)), 1), 366)
        cutoff = (utc_now().date() - timedelta(days=days)).isoformat()
        return paged_query(
            "SELECT * FROM daily_stats WHERE stat_date>=? ORDER BY stat_date DESC,source,category", (cutoff,)
        )

    def audit(conn, actor, action, target_type, target_id, reason, before=None, after=None):
        conn.execute(
            """INSERT INTO audit_logs(actor,action,target_type,target_id,reason,before_json,after_json,source_ip,created_at)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (actor, action, target_type, target_id, reason,
             json.dumps(before, ensure_ascii=False) if before else None,
             json.dumps(after, ensure_ascii=False) if after else None,
             request.remote_addr, utc_now().isoformat()),
        )

    @app.post("/api/v1/reviews/<review_id>/<operation>")
    @require_role("reviewer")
    def review_action(review_id, operation):
        statuses = {"claim": "claimed", "approve": "approved", "reject": "rejected",
                    "ignore": "ignored", "watch": "watching", "whitelist": "whitelisted", "resume": "resumed"}
        if operation not in statuses:
            return jsonify({"error": {"code": "BAD_OPERATION", "message": "不支持的操作"}}), 400
        if operation == "whitelist" and not g.identity.permits("operator"):
            return jsonify({"error": {"code": "FORBIDDEN", "message": "加入白名单需要操作员权限"}}), 403
        body = request.get_json(silent=True)
        reason = body.get("reason") if isinstance(body, dict) else None
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "请填写 1 至 300 字的研判原因"}}), 400
        actor, reason = g.identity.name, reason.strip()
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM review_cases WHERE id=?", (review_id,)).fetchone()
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "审核单不存在"}}), 404
            now = utc_now()
            before, status = dict(row), statuses[operation]
            result = {"id": review_id, "status": status}
            if operation == "resume":
                if row["status"] not in ("ignored", "watching") or not end_control(conn, row):
                    return jsonify({"error": {"code": "CONFLICT", "message": "该设置已结束，请刷新列表"}}), 409
                audit(conn, actor, operation, "review", review_id, reason, before, result)
                return ok(result)
            if row["status"] not in ("open", "claimed") or row["closed_at"]:
                return jsonify({"error": {"code": "CONFLICT", "message": "该研判已处理，请刷新队列"}}), 409
            evidence = conn.execute("SELECT severity,src_ip FROM security_events WHERE id=?", (row["event_id"],)).fetchone()
            if operation in ("approve", "ignore", "watch", "whitelist") and (
                    not evidence or evidence["src_ip"] != row["ip"]):
                return jsonify({"error": {"code": "MISSING_EVENT", "message": "原事件缺失或来源 IP 不一致"}}), 409
            if operation in ("ignore", "watch"):
                try:
                    result["control"] = set_control(conn, row, operation, body, evidence["severity"], now)
                except ValueError as exc:
                    return jsonify({"error": {"code": "VALIDATION_ERROR", "message": str(exc)}}), 400
            if operation in ("approve", "whitelist"):
                if find_whitelist_match(conn, row["ip"], now.isoformat()):
                    return jsonify({"error": {"code": "WHITELIST_CONFLICT", "message": "来源 IP 已匹配有效白名单"}}), 409
            if operation == "whitelist":
                if body.get("confirm_ip") != row["ip"]:
                    return jsonify({"error": {"code": "CONFLICT", "message": "请确认要加入白名单的来源 IP"}}), 409
                if conn.execute("""SELECT 1 FROM blacklist_entries WHERE ip=? AND
                                    (desired_state<>'unblocked' OR actual_state<>'unblocked')
                                    UNION ALL SELECT 1 FROM firewall_list_entries WHERE ip=?
                                    AND list_type='blacklist' AND direction='src' LIMIT 1""",
                                (row["ip"], row["ip"])).fetchone():
                    return jsonify({"error": {"code": "BLACKLIST_CONFLICT", "message": "该 IP 有封禁记录或待处理任务，请先核对黑名单"}}), 409
                network = str(ipaddress.ip_network(row["ip"]))
                if conn.execute("SELECT 1 FROM whitelist_entries WHERE network=?", (network,)).fetchone():
                    return jsonify({"error": {"code": "CONFLICT", "message": "存在同地址历史记录，请到白名单管理核对"}}), 409
                cursor = conn.execute("INSERT INTO whitelist_entries(network,reason,created_at) VALUES(?,?,?)",
                                      (network, reason, now.isoformat()))
                result["network"] = network
                audit(conn, actor, "create", "whitelist", str(cursor.lastrowid), reason, None,
                      {"network": network, "review_id": review_id})
            closed = None if operation == "claim" else now.isoformat()
            conn.execute("UPDATE review_cases SET status=?,assignee=?,resolution=?,updated_at=?,closed_at=? WHERE id=?",
                         (status, actor, reason, now.isoformat(), closed, review_id))
            if operation == "approve":
                blacklist_id = str(uuid.uuid4()); expires = utc_now() + timedelta(minutes=10000)
                conn.execute(
                    """INSERT INTO blacklist_entries(id,ip,desired_state,actual_state,first_seen_at,last_seen_at,
                    desired_expires_at,hit_count,category,source,location) VALUES(?,?,'pending_block','unknown',?,?,?,?,?,?,?)
                    ON CONFLICT(ip) DO UPDATE SET desired_state='pending_block',version=version+1,last_seen_at=excluded.last_seen_at,
                    desired_expires_at=excluded.desired_expires_at""",
                    (blacklist_id, row["ip"], utc_now().isoformat(), utc_now().isoformat(), expires.isoformat(),
                     row["count"], row["category"], row["source"], "REVIEW_APPROVED"),
                )
                target = conn.execute("SELECT id,version FROM blacklist_entries WHERE ip=?", (row["ip"],)).fetchone()
                EventService._enqueue(conn, "BLOCK", "blacklist", target["id"],
                                      {"ip": row["ip"], "minutes": 10000, "category": row["category"]},
                                      f"review-block:{review_id}:{target['version']}", 100)
            audit(conn, actor, operation, "review", review_id, reason, before, result)
        return ok(result)

    def remove_local_entry(conn, row, reason):
        entry_id = row["id"]
        cancelled = 0
        if row["desired_state"] != "unblocked":
            cancelled = conn.execute(
                """UPDATE action_outbox SET status='cancelled', locked_by=NULL, locked_until=NULL,
                   last_error=?, updated_at=? WHERE aggregate_type='blacklist' AND aggregate_id=? AND status='pending'""",
                (reason, utc_now().isoformat(), entry_id),
            ).rowcount
        conn.execute("DELETE FROM blacklist_entries WHERE id=?", (entry_id,))
        audit(conn, g.identity.name, "delete_local", "blacklist", entry_id, reason, dict(row),
              {"cancelled_actions": cancelled})
        return cancelled

    def expired_local_entries(conn):
        now = utc_now()
        mirrored = {r[0] for r in conn.execute(
            "SELECT ip FROM firewall_list_entries WHERE list_type='blacklist' AND direction='src'")}
        jobs = {}
        unsafe = set()
        for job in conn.execute("""SELECT a.id,a.aggregate_id,a.status,a.attempts,a.action_type
                FROM action_outbox a JOIN blacklist_entries b ON b.id=a.aggregate_id
                WHERE a.aggregate_type='blacklist' AND b.desired_state='pending_block' ORDER BY a.id"""):
            key = job["aggregate_id"]
            if job["attempts"] or job["status"] not in ("pending", "cancelled"):
                unsafe.add(key)
            elif job["status"] == "pending":
                if job["action_type"] not in ("BLOCK", "REFRESH_BLOCK"):
                    unsafe.add(key)
                jobs.setdefault(key, []).append(job["id"])
        rows, signature = [], []
        for row in conn.execute("SELECT * FROM blacklist_entries WHERE desired_state='pending_block' ORDER BY id"):
            try:
                expiry = datetime.fromisoformat(row["desired_expires_at"].replace("Z", "+00:00"))
            except (AttributeError, ValueError):
                continue
            if expiry.tzinfo is None or expiry > now:
                continue
            if can_delete_local_blacklist(row, row["ip"] in mirrored, row["id"] in unsafe):
                rows.append(row)
                signature.append((row["id"], row["ip"], row["version"], row["desired_expires_at"],
                                  jobs.get(row["id"], [])))
        digest = hashlib.sha256(json.dumps(signature).encode()).hexdigest()
        return rows, {"count": len(rows), "actions": sum(len(item[-1]) for item in signature),
                      "snapshot": digest}

    def released_local_entries(conn):
        mirrored = {r[0] for r in conn.execute(
            "SELECT ip FROM firewall_list_entries WHERE list_type='blacklist' AND direction='src'")}
        active = active_blacklist_ids(conn)
        rows = [row for row in conn.execute(
            """SELECT * FROM blacklist_entries WHERE desired_state='unblocked'
               AND actual_state='unblocked' ORDER BY id""")
            if can_delete_local_blacklist(row, row["ip"] in mirrored, uncertain=False, active=row["id"] in active)]
        signature = [(row["id"], row["ip"], row["version"], row["actual_firewall_target"]) for row in rows]
        digest = hashlib.sha256(json.dumps(["history", signature]).encode()).hexdigest()
        return rows, {"count": len(rows), "actions": 0, "snapshot": digest}

    @app.get("/api/v1/blacklist/history/preview", defaults={"history": True})
    @app.get("/api/v1/blacklist/expired/preview")
    @require_role("operator")
    def preview_blacklist_cleanup(history=False):
        with db.connect() as conn:
            conn.execute("BEGIN")
            _, preview = released_local_entries(conn) if history else expired_local_entries(conn)
        return ok(preview)

    @app.post("/api/v1/blacklist/history/cleanup", defaults={"history": True})
    @app.post("/api/v1/blacklist/expired/cleanup")
    @require_role("operator")
    def cleanup_local_blacklist(history=False):
        body = request.get_json(silent=True)
        with db.transaction(immediate=True) as conn:
            rows, preview = released_local_entries(conn) if history else expired_local_entries(conn)
            if not isinstance(body, dict) or body.get("snapshot") != preview["snapshot"]:
                return jsonify({"error": {"code": "CONFLICT", "message": "名单已变化，请重新确认清理范围"}}), 409
            reason = "一键删除本地已解封历史" if history else "一键删除已过期的本地黑名单"
            cancelled = sum(remove_local_entry(conn, row, reason) for row in rows)
        return ok({"deleted": len(rows), "cancelled_actions": cancelled})

    @app.delete("/api/v1/blacklist/<entry_id>/local")
    @require_role("operator")
    def delete_local_blacklist(entry_id):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason", "")).strip()
        if not 1 <= len(reason) <= 300:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "请填写 1 至 300 字的删除原因"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM blacklist_entries WHERE id=?", (entry_id,)).fetchone()
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "本地黑名单不存在"}}), 404
            mirrored = conn.execute(
                "SELECT 1 FROM firewall_list_entries WHERE list_type='blacklist' AND direction='src' AND ip=? LIMIT 1",
                (row["ip"],),
            ).fetchone()
            uncertain = conn.execute(
                """SELECT 1 FROM action_outbox WHERE aggregate_type='blacklist' AND aggregate_id=?
                   AND (attempts>0 OR status NOT IN ('pending','cancelled')) LIMIT 1""", (entry_id,),
            ).fetchone()
            active = conn.execute(
                """SELECT 1 FROM action_outbox WHERE aggregate_type='blacklist' AND aggregate_id=?
                   AND status NOT IN ('cancelled','dead','succeeded') LIMIT 1""", (entry_id,),
            ).fetchone()
            history = row["desired_state"] == row["actual_state"] == "unblocked"
            if history != (body.get("history") is True) or not can_delete_local_blacklist(row, mirrored, uncertain, active):
                return jsonify({"error": {"code": "CONFLICT",
                                          "message": "此记录已出现在设备名单或有下发记录，请先核对设备侧状态"}}), 409
            cancelled = remove_local_entry(conn, row, reason)
        return ok({"id": entry_id, "status": "deleted", "cancelled_actions": cancelled})

    @app.delete("/api/v1/blacklist/<entry_id>")
    @require_role("operator")
    def unblock(entry_id):
        body = request.get_json(silent=True) or {}
        reason = body.get("reason", "")
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "必须填写 reason"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM blacklist_entries WHERE id=?", (entry_id,)).fetchone()
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "黑名单不存在"}}), 404
            conn.execute("UPDATE blacklist_entries SET desired_state='pending_unblock',version=version+1 WHERE id=?", (entry_id,))
            EventService._enqueue(conn, "UNBLOCK", "blacklist", entry_id, {"ip": row["ip"]},
                                  f"manual-unblock:{entry_id}:{int(row['version'])+1}", 100)
            audit(conn, g.identity.name, "unblock", "blacklist", entry_id, reason, dict(row), {"desired_state": "pending_unblock"})
        return ok({"id": entry_id, "status": "pending_unblock"})

    @app.post("/api/v1/actions/<action_id>/retry")
    @require_role("operator")
    def retry_action(action_id):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason", "")).strip()
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "reason is required"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM action_outbox WHERE id=?", (action_id,)).fetchone()
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "action not found"}}), 404
            if row["status"] != "dead":
                return jsonify({"error": {"code": "CONFLICT", "message": "only dead actions can be retried"}}), 409
            if row["action_type"] == "UNBLOCK" and row["aggregate_type"] == "blacklist" and not conn.execute(
                "SELECT 1 FROM blacklist_entries WHERE id=? AND desired_state='pending_unblock'", (row["aggregate_id"],)
            ).fetchone():
                return firewall_list_error("CONFLICT", "原解封任务已失效，无需重试", 409)
            if row["action_type"] == "VMWARE_RESTART":
                return jsonify({"error": {"code": "CONFLICT", "message": "VMware 重启结果须核对，不能从异常任务重试"}}), 409
            now = utc_now().isoformat()
            conn.execute(
                """UPDATE action_outbox SET status='pending',attempts=0,available_at=?,locked_by=NULL,
                   locked_until=NULL,last_error=NULL,updated_at=? WHERE id=?""", (now, now, action_id)
            )
            audit(conn, g.identity.name, "retry", "action", action_id, reason, dict(row), {"status": "pending"})
        return ok({"id": action_id, "status": "pending"})

    @app.get("/api/v1/audit-logs")
    @require_role("admin")
    def audit_logs():
        return paged_query("SELECT * FROM audit_logs ORDER BY created_at DESC")

    @app.get("/api/v1/policies/status")
    @require_role("viewer")
    def policy_status():
        loader = RuleLoader(settings)
        try:
            rules = loader.load()
            return ok({"valid": True, "version": loader.version, "path": str(loader.path),
                       "policy_count": len(rules.get("policies", []))})
        except Exception as exc:
            return jsonify({"error": {"code": "INVALID_POLICY", "message": str(exc)},
                            "meta": {"request_id": g.request_id}}), 503

    @app.get("/api/v1/playbooks/status")
    @require_role("viewer")
    def playbook_status():
        loader = PlaybookLoader(settings, database=db)
        try:
            playbooks = loader.load()
            safe = [{"id": item["id"], "name": item.get("name", item["id"]),
                     "enabled": bool(item.get("enabled", False)),
                     "priority": int(item.get("priority", 0)),
                     "trigger": item.get("trigger", "review_created")}
                    for item in playbooks]
            return ok({"valid": True, "version": loader.version, "path": str(loader.path),
                       "playbook_count": len(playbooks),
                       "enabled_count": sum(1 for item in playbooks if item.get("enabled", False)),
                       "playbooks": safe})
        except Exception as exc:
            return jsonify({"error": {"code": "INVALID_PLAYBOOK", "message": str(exc)},
                            "meta": {"request_id": g.request_id}}), 503

    @app.get("/api/v1/playbooks/executions")
    @require_role("viewer")
    def playbook_executions():
        clauses, params = [], []
        add_time_filters(clauses, params, "created_at")
        add_like_filter(clauses, params, "playbook_id", "playbook_id")
        add_exact_filter(clauses, params, "status", "status")
        add_text_search(clauses, params, ("playbook_id", "action_type", "status", "reason"))
        return paged_query("SELECT * FROM playbook_executions" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY created_at DESC", tuple(params))

    @app.get("/api/v1/discovered-devices")
    @require_role("viewer")
    def discovered_devices():
        return discovery_list([CONFIGURED_DISCOVERY, VISIBLE_DISCOVERY])

    @app.get("/api/v1/discovered-devices/candidates")
    @require_role("operator")
    def discovered_device_candidates():
        return discovery_list(["NOT " + CONFIGURED_DISCOVERY, VISIBLE_DISCOVERY, "status IN ('pending','observing','error')"])

    def discovery_list(clauses):
        params = []
        add_exact_filter(clauses, params, "status", "status")
        add_like_filter(clauses, params, "source_ip", "source_ip")
        add_like_filter(clauses, params, "parser", "parser")
        add_like_filter(clauses, params, "source", "source")
        add_time_filters(clauses, params, "last_seen_at")
        add_text_search(clauses, params, ("source_ip", "name", "parser", "source", "last_error"))
        return paged_query("SELECT * FROM discovered_devices" + where_clause(clauses) +  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                           " ORDER BY last_seen_at DESC", tuple(params))

    @app.get("/api/v1/device-parsers")
    @require_role("viewer")
    def device_parsers():
        from monitor.parsers.labels import PARSER_LABELS as labels
        return ok([{"parser": parser, "source": source, "label": labels.get(parser, parser)}
                   for parser, source in PARSER_SOURCES.items()])

    @app.post("/api/v1/discovered-devices/<device_id>/confirm")
    @require_role("operator")
    def confirm_discovered_device(device_id):
        body = request.get_json(silent=True) or {}
        parser = str(body.get("parser", ""))
        device_name = str(body.get("device_name", "")).strip()
        reason = str(body.get("reason", "")).strip()
        if parser not in PARSER_SOURCES or not reason or len(device_name) > 80:
            return jsonify({"error": {"code": "VALIDATION_ERROR",
                                      "message": "valid parser, reason and device name are required"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM discovered_devices WHERE id=? AND " + VISIBLE_DISCOVERY, (device_id,)).fetchone()  # nosec B608 # Fixed discovery predicate; device ID is bound.
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "device not found"}}), 404
            if row["status"] in {"active", "ignored"}:
                return jsonify({"error": {"code": "CONFLICT", "message": "设备已启用或已忽略"}}), 409
            now = utc_now().isoformat()
            generated = json.loads(row["config_json"] or "{}")
            generated.update({"parser": parser, "source": PARSER_SOURCES[parser]})
            if device_name:
                generated["name"] = device_name
            conn.execute(
                """UPDATE discovered_devices SET parser=?,source=?,name=CASE WHEN ?<>'' THEN ? ELSE name END,
                   status='observing',config_json=?,
                   confirmed_by=?,confirmed_at=?,last_error=NULL WHERE id=?""",
                (parser, PARSER_SOURCES[parser], device_name, device_name,
                 json.dumps(generated, ensure_ascii=False),
                 g.identity.name, now, device_id),
            )
            audit(conn, g.identity.name, "confirm", "discovered_device", device_id, reason,
                  dict(row), {"status": "observing", "parser": parser, "name": device_name})
        return ok({"id": device_id, "status": "observing", "parser": parser,
                   "name": device_name or row["name"]})

    @app.post("/api/v1/discovered-devices/<device_id>/promote")
    @require_role("operator")
    def promote_discovered_device(device_id):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason", "")).strip()
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "reason is required"}}), 400
        cfg = settings.section("discovery")
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM discovered_devices WHERE id=? AND " + VISIBLE_DISCOVERY, (device_id,)).fetchone()  # nosec B608 # Fixed discovery predicate; device ID is bound.
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "device not found"}}), 404
            if row["status"] != "observing":
                return jsonify({"error": {"code": "CONFLICT", "message": "device is not observing"}}), 409
            if not (row["confirmed_at"] or row["promoted_at"]):
                return jsonify({"error": {"code": "CONFLICT", "message": "请先在采集设置确认设备"}}), 409
            checks = {
                "parsed_count": (row["parsed_count"], int(cfg.get("promote_min_parsed", 20))),
                "parse_success_rate": (row["parse_success_rate"], float(cfg.get("promote_min_success_rate", .9))),
                "field_completeness": (row["field_completeness"], float(cfg.get("promote_min_field_completeness", .75))),
            }
            failed = {name: {"actual": actual, "required": required}
                      for name, (actual, required) in checks.items() if actual < required}
            if failed and not bool(body.get("override", False)):
                return jsonify({"error": {"code": "QUALITY_GATE_FAILED",
                                           "message": "observation quality gate not met", "checks": failed}}), 409
            now = utc_now().isoformat()
            conn.execute("UPDATE discovered_devices SET status='active',promoted_at=? WHERE id=?", (now, device_id))
            audit(conn, g.identity.name, "promote", "discovered_device", device_id, reason,
                  dict(row), {"status": "active", "override": bool(failed)})
        return ok({"id": device_id, "status": "active"})

    @app.post("/api/v1/discovered-devices/<device_id>/observe")
    @require_role("operator")
    def demote_discovered_device(device_id):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason", "")).strip()
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "reason is required"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM discovered_devices WHERE id=? AND " + VISIBLE_DISCOVERY, (device_id,)).fetchone()  # nosec B608 # Fixed discovery predicate; device ID is bound.
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "device not found"}}), 404
            if not (row["confirmed_at"] or row["promoted_at"]):
                return jsonify({"error": {"code": "CONFLICT", "message": "请先在采集设置确认设备"}}), 409
            conn.execute("UPDATE discovered_devices SET status='observing' WHERE id=?", (device_id,))
            audit(conn, g.identity.name, "observe", "discovered_device", device_id, reason,
                  dict(row), {"status": "observing"})
        return ok({"id": device_id, "status": "observing"})

    def validate_playbook_definition(definition):
        PlaybookLoader._validate([definition])
        return definition

    @app.get("/api/v1/playbooks/fields")
    @require_role("viewer")
    def playbook_fields():
        return ok(playbook_field_catalog())

    @app.get("/api/v1/playbooks")
    @require_role("viewer")
    def managed_playbooks():
        clauses, params = [], []
        add_exact_filter(clauses, params, "enabled", "enabled")
        add_text_search(clauses, params, ("id", "name", "definition_json", "created_by", "updated_by"))
        add_time_filters(clauses, params, "updated_at")
        sql = ("SELECT id,name,enabled,priority,version,created_by,updated_by,created_at,updated_at,definition_json "
               "FROM managed_playbooks" + where_clause(clauses) + " ORDER BY priority DESC,id LIMIT ? OFFSET ?")  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
        try:
            size = min(max(int(request.args.get("page_size", 50)), 1), 200)
            page = max(int(request.args.get("page", 1)), 1)
        except (TypeError, ValueError):
            return jsonify({"error": {"code": "VALIDATION_ERROR",
                                      "message": "page and page_size must be integers"},
                            "meta": {"request_id": g.request_id}}), 400
        with db.connect() as conn:
            fetched = [dict(row) for row in conn.execute(sql, (*params, size + 1, (page - 1) * size))]
        rows = fetched[:size]
        for row in rows:
            row["definition"] = json.loads(row.pop("definition_json"))
        return ok(rows, page=page, page_size=size, has_more=len(fetched) > size)

    @app.put("/api/v1/playbooks/<playbook_id>")
    @require_role("operator")
    def put_playbook(playbook_id):
        body = request.get_json(silent=True) or {}
        definition = body.get("definition", body)
        definition["id"] = playbook_id
        try:
            validate_playbook_definition(definition)
        except Exception as exc:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": str(exc)}}), 400
        now = utc_now().isoformat()
        encoded = json.dumps(definition, ensure_ascii=False, separators=(",", ":"))
        with db.transaction(immediate=True) as conn:
            before = conn.execute("SELECT * FROM managed_playbooks WHERE id=?", (playbook_id,)).fetchone()
            if (definition.get("trigger") == "event_block" or
                    (before and json.loads(before["definition_json"]).get("trigger") == "event_block")) and not g.identity.permits("admin"):
                return jsonify({"error":{"code":"FORBIDDEN","message":"仅管理员可修改自动封禁剧本"}}), 403
            old_trigger = json.loads(before["definition_json"]).get("trigger") if before else None
            if "block_decided" in (definition.get("trigger"), old_trigger) and not g.identity.permits("admin"):
                return jsonify({"error": {"code": "FORBIDDEN", "message": "仅管理员可修改防火墙同步剧本"}}), 403
            conn.execute(
                """INSERT INTO managed_playbooks
                (id,name,enabled,priority,definition_json,created_by,updated_by,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,
                enabled=excluded.enabled,priority=excluded.priority,definition_json=excluded.definition_json,
                version=managed_playbooks.version+1,updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                (playbook_id, str(definition.get("name", playbook_id)), int(bool(definition.get("enabled", False))),
                 int(definition.get("priority", 0)), encoded, g.identity.name, g.identity.name, now, now),
            )
            audit(conn, g.identity.name, "update" if before else "create", "playbook", playbook_id,
                  str(body.get("reason", "剧本配置变更")), dict(before) if before else None, definition)
        return ok({"id": playbook_id, "updated_at": now})

    @app.post("/api/v1/playbooks/replay")
    @require_role("reviewer")
    def replay_playbook():
        body = request.get_json(silent=True) or {}
        definition = body.get("definition")
        if not definition and body.get("id"):
            with db.connect() as conn:
                row = conn.execute("SELECT definition_json FROM managed_playbooks WHERE id=?", (body["id"],)).fetchone()
            definition = json.loads(row["definition_json"]) if row else None
        if not definition:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "definition or id is required"}}), 400
        definition = {**definition, "enabled": True}
        try:
            validate_playbook_definition(definition)
        except Exception as exc:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": str(exc)}}), 400
        try:
            limit = min(max(int(body.get("limit", 1000)), 1), 10000)
        except (ValueError, TypeError):
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "limit 必须为整数"}}), 400
        trigger = definition.get("trigger", "review_created")
        engine = PlaybookEngine([definition])
        if trigger == "risk_feed":
            with db.connect() as conn:
                items = list(risk_rows(conn, [definition], min(limit, 2000)))
            samples = [dict(row, time=row["occurred_at"]) for row, hidden in items if hidden]
            return ok({"analysis_only": True, "scanned": len(items), "matched": len(samples),
                       "match_rate": len(samples) / max(len(items), 1), "samples": samples[:50]})
        if trigger == "vmware_recovery_finished":
            with db.connect() as conn:
                rows = [dict(row) for row in conn.execute(
                    """SELECT updated_at, json_extract(payload_json,'$.ip') AS ip,
                       CASE WHEN status='dead' THEN 'FAILED' ELSE last_error END AS result
                       FROM action_outbox WHERE action_type='VMWARE_RESTART'
                       AND (status='dead' OR (status='succeeded' AND last_error IN ('RESET_OK','HARD_RESET_OK','START_OK')))
                       ORDER BY updated_at DESC LIMIT ?""", (limit,))]
            found = [row for row in rows if engine.match_recovery_result(row["result"])]
            return ok({"analysis_only": True, "preview": "vmware_results", "scanned": len(rows),
                       "matched": len(found), "match_rate": round(len(found) / len(rows), 4) if rows else 0,
                       "samples": found[:50]})
        if trigger in {"asset_online", "asset_offline"}:
            with db.connect() as conn:
                assets = [dict(row) for row in conn.execute(
                    "SELECT ip,kind,site,name,last_checked_at FROM hosts WHERE " + MONITORED_HOST +  # nosec B608 # Internal predicate and bound limit.
                    " ORDER BY last_checked_at DESC LIMIT ?", (limit,))]
            found = [asset for asset in assets if engine.match_asset(trigger, asset)]
            return ok({"analysis_only": True, "preview": "asset_inventory", "scanned": len(assets),
                       "matched": len(found), "match_rate": round(len(found) / len(assets), 4) if assets else 0,
                       "samples": found[:50]})
        with db.connect() as conn:
            rows = [dict(row) for row in conn.execute(
                """SELECT e.rowid AS event_row,e.*,d.decision,d.rule_id,d.window_count,d.location FROM security_events e
                   JOIN policy_decisions d ON d.event_id=e.id ORDER BY e.occurred_at DESC LIMIT ?""", (limit,))]
            if trigger == "event_block":
                now = utc_now().isoformat()
                trusted = {ip for ip in {r["src_ip"] for r in rows} if find_whitelist_match(conn, ip, now)}
                rows = [r for r in rows if r["src_ip"] not in trusted]
                if "window_seconds" in definition["match"]:
                    for r in rows:
                        r["window_count"] = EventRepository.rolling_count(
                            conn, r["src_ip"],r["source"],datetime.fromisoformat(r["occurred_at"]),
                            definition["match"]["window_seconds"],r["event_row"])
            if trigger == "internal_whitelist_alert":
                now = utc_now().isoformat()
                rows = [row for row in rows if row["rule_id"] != "observation-mode"
                        and row["decision"] != "IGNORE"
                        and internal_whitelist_pair(conn, row["src_ip"], row["dst_ip"], now)]
        matched = []
        total_matches = 0
        for row in rows:
            if trigger == "whitelist_alert_created" and not str(row["rule_id"]).startswith("whitelist:"):
                continue
            if trigger == "review_created" and (row["decision"] != "MANUAL_REVIEW" or
                                                  str(row["rule_id"]).startswith("playbook:")):
                continue
            if trigger == "block_proposed" and row["decision"] != "BLOCK" and not (
                row["decision"] == "MANUAL_REVIEW" and str(row["rule_id"]).startswith("playbook:")
            ):
                continue
            if trigger == "block_decided" and row["decision"] != "BLOCK":
                continue
            if trigger in {"event_received", "alert_created"}:
                if row["rule_id"] == "observation-mode" or str(row["rule_id"]).startswith("whitelist:"):
                    continue
                if trigger == "alert_created" and row["decision"] == "IGNORE":
                    continue
            event = SecurityEvent(row["source"], row["device_id"], row["event_type"],
                                  datetime.fromisoformat(row["occurred_at"].replace("Z", "+00:00")),
                                  row["src_ip"], row["dst_ip"], row["category"], row["vendor_category"],
                                  row["severity"], json.loads(row["attributes_json"] or "{}"), id=row["id"],
                                  received_at=datetime.fromisoformat(row["received_at"].replace("Z", "+00:00")))
            threat = event.attributes.get("threat_intel", {})
            hit = engine.match_event(event, PlaybookContext(
                row["decision"], row["window_count"], row["location"],
                tuple(threat.get("tags", [])), int(threat.get("confidence", 0)), row["rule_id"]), trigger, counter=lambda seconds: row["window_count"])
            if not hit:
                continue
            total_matches += 1
            if len(matched) < 50:
                matched.append({"event_id": event.id, "time": row["occurred_at"], "source": event.source,
                                "src_ip": event.src_ip, "dst_ip": event.dst_ip, "category": event.category,
                                "device_id": event.device_id, "location": row["location"],
                                "severity": event.severity, "decision": row["decision"], "window_count": row["window_count"]})
        return ok({"analysis_only": True, "scanned": len(rows), "matched": total_matches,
                   "match_rate": round(total_matches / len(rows), 4) if rows else 0, "samples": matched})

    @app.post("/api/v1/policies/simulate")
    @require_role("reviewer")
    def policy_simulate():
        body = request.get_json(silent=True) or {}
        required = ("source", "category", "src_ip")
        missing = [field for field in required if not body.get(field)]
        if missing:
            return jsonify({"error": {"code": "VALIDATION_ERROR",
                                      "message": "缺少字段: " + ", ".join(missing)}}), 400
        try:
            ipaddress.ip_address(str(body["src_ip"]))
            count = max(0, int(body.get("count", 1)))
            confidence = max(0, min(100, int(body.get("threat_confidence", 0))))
        except (ValueError, TypeError):
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "IP或数值字段无效"}}), 400
        loader = RuleLoader(settings)
        rules = loader.load()
        report = simulate_policy(
            rules, source=str(body["source"]), category=str(body["category"]),
            src_ip=str(body["src_ip"]), count=count, location=str(body.get("location", "UNKNOWN")),
            severity=str(body.get("severity", "high")), threat_tags=list(body.get("threat_tags", [])),
            threat_confidence=confidence, local_region=str(settings.section("policy").get("local_region", "")),
        )
        report["analysis_only"] = True
        report["rules_version"] = loader.version
        return ok(report)

    @app.get("/api/v1/whitelist")
    @require_role("viewer")
    def whitelist_list():
        with db.connect() as conn:
            local_rows = [dict(row) | {"origin": "local", "direction": "src"}
                          for row in conn.execute(
                              "SELECT id,network,reason,enabled,expires_at,created_at FROM whitelist_entries ORDER BY network"
                          )]
            firewall_rows = [dict(row) for row in conn.execute(
                """SELECT id,ip AS network,reason,1 AS enabled,
                expires_at,inserted_at AS created_at,direction,protocol,age_time,
                hit_count,description,'firewall' AS origin,synced_at
                FROM firewall_list_entries WHERE list_type='whitelist'
                ORDER BY inserted_at DESC,direction,ip"""
            )]
        now = utc_now().isoformat()
        by_network = {row["network"]: row for row in local_rows if row["enabled"]
                      and (not row["expires_at"] or row["expires_at"] > now)}
        merged = list(local_rows)
        for firewall_row in firewall_rows:
            firewall_row["device_editable"] = editable(firewall_row)
            firewall_row["reason"] = firewall_row["description"]
            local = by_network.get(firewall_row["network"]) or by_network.get(firewall_row["network"] + "/32")
            if local and firewall_row["direction"] == "src":
                local.update({key: value for key, value in firewall_row.items()
                              if key not in {"id", "network", "enabled"}})
                local["origin"] = "local+firewall"
            else:
                merged.append(firewall_row)
        for item in merged:
            item["status_label"] = ("已停用" if not item["enabled"] else
                                    "已过期" if item["origin"] == "local" and item["expires_at"]
                                    and item["expires_at"] <= utc_now().isoformat() else "已启用")
            item["source_label"] = {"local": "本地", "firewall": "防火墙同步", "local+firewall": "本地 + 防火墙"}[item["origin"]]
        rows = filter_memory_rows(
            merged,
            text_fields=("network", "reason", "description", "origin", "direction", "source_label", "status_label"),
            exact_fields={
                "direction": ("direction",),
                "origin": ("origin",),
                "source": ("origin", "source_label"),
                "status": ("enabled", "status_label"),
            },
            date_field="created_at",
        )
        ip_value = query_text("ip") or query_text("network")
        if ip_value:
            rows = [row for row in rows if ip_value in str(row.get("network", ""))]
        return paged_rows(rows)

    @app.post("/api/v1/whitelist")
    @require_role("operator")
    def whitelist_create():
        body = request.get_json(silent=True) or {}
        try:
            network = str(ipaddress.ip_network(str(body.get("network", "")), strict=False))
        except ValueError:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "network 必须是有效 IP 或 CIDR"}}), 400
        reason = str(body.get("reason", "")).strip()
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "必须填写 reason"}}), 400
        expires_at = body.get("expires_at")
        if expires_at:
            try:
                datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
            except ValueError:
                return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "expires_at 格式无效"}}), 400
        try:
            with db.transaction(immediate=True) as conn:
                cursor = conn.execute(
                    "INSERT INTO whitelist_entries(network,reason,expires_at,created_at) VALUES(?,?,?,?)",
                    (network, reason, expires_at, utc_now().isoformat()),
                )
                entry_id = str(cursor.lastrowid)
                audit(conn, g.identity.name, "create", "whitelist", entry_id, reason, None,
                      {"network": network, "expires_at": expires_at})
        except sqlite3.IntegrityError:
            return jsonify({"error": {"code": "CONFLICT", "message": "该白名单网络已存在"}}), 409
        return ok({"id": entry_id, "network": network}), 201

    @app.delete("/api/v1/whitelist/<int:entry_id>")
    @require_role("operator")
    def whitelist_disable(entry_id):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason", "")).strip()
        if not reason:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "必须填写 reason"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM whitelist_entries WHERE id=?", (entry_id,)).fetchone()
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "白名单不存在"}}), 404
            conn.execute("UPDATE whitelist_entries SET enabled=0 WHERE id=?", (entry_id,))
            audit(conn, g.identity.name, "disable", "whitelist", str(entry_id), reason,
                  dict(row), {"enabled": False})
        return ok({"id": entry_id, "enabled": False})

    @app.delete("/api/v1/whitelist/<int:entry_id>/local")
    @require_role("operator")
    def delete_local_whitelist(entry_id):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason", "")).strip()
        if not 1 <= len(reason) <= 300:
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "请填写 1 至 300 字的删除原因"}}), 400
        with db.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM whitelist_entries WHERE id=?", (entry_id,)).fetchone()
            if not row:
                return jsonify({"error": {"code": "NOT_FOUND", "message": "本地白名单不存在"}}), 404
            conn.execute("DELETE FROM whitelist_entries WHERE id=?", (entry_id,))
            audit(conn, g.identity.name, "delete_local", "whitelist", str(entry_id), reason, dict(row), None)
        return ok({"id": entry_id, "status": "deleted"})

    register_soc_features(app, db, settings, require_role, ok, paged_query, audit)
    return app


def run_server(application, host: str, port: int) -> None:
    if platform.system() == "Windows":
        # Flask's built-in server is intentionally development-only. Waitress
        # gives Windows installations a production WSGI server while Linux
        # services and containers continue to use Gunicorn.
        from waitress import serve

        threads = max(4, int(os.getenv("MONITOR_API_THREADS", "8")))
        serve(application, host=host, port=port, threads=threads)
        return
    application.run(host=host, port=port, threaded=True)


def main():
    configure_logging()
    settings, db, _ = build_runtime()
    api = settings.section("api")
    host = os.getenv("MONITOR_API_HOST", str(api.get("host", "127.0.0.1")))
    port = int(os.getenv("MONITOR_API_PORT", str(api.get("port", 5001))))
    run_server(create_app(settings, db), host, port)


if __name__ == "__main__":
    main()
