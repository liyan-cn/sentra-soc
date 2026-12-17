import json
import ipaddress
import os
import re
import sqlite3
import time
from pathlib import Path

VPN_WINDOW_PRESETS = (5, 10, 15)
DEFAULT_VPN_WINDOW = 10


def is_vpn_device(device):
    return str(device.get("source", "")).upper().endswith("VPN")


def audit_pattern(device):
    return device.get("login_audit_glob") or str(Path(device["log_glob"]).parent / "%%01SSLVPN" / "*.log")


def input_settings(conn):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name='log_inputs'").fetchone()
    return json.loads(row[0]) if row else {}


def observes_only(device, overrides):
    mode = overrides.get("collection_modes", {}).get(device["id"])
    if mode is None:
        return bool(device.get("registered_in_web"))
    # Bind explicit activation to the verified input, including parser and path.
    return mode != {"active": True, "parser": device["parser"], "log_glob": device["log_glob"]}


def disabled_log_device(overrides, device_id):
    return device_id in overrides.get("disabled_devices", [])


def registered_log_devices(settings, overrides):
    fixed = {d["id"]: d for d in getattr(settings, "raw", {}).get("devices", [])
             if d.get("id") and d.get("log_glob") and (d.get("parser") or is_vpn_device(d))}
    return fixed | {key: value for key, value in overrides.get("registered_devices", {}).items() if key not in fixed}


def directory_source_ip(path):
    for part in reversed(Path(path).parts):
        try:
            return str(ipaddress.ip_address(part))
        except ValueError:
            continue
    return None


def registration_roots(settings):
    discovery = discovery_root(settings)
    values = [discovery, *settings.section("log_inputs").get("allowed_roots", [])]
    paths = [Path(value) for value in values if value]
    return sorted({path for path in paths if path.is_absolute() and path.resolve() != Path(path.anchor)})


def discovery_root(settings):
    return settings.section("discovery").get("syslog_root") or os.getenv("MONITOR_SYSLOG_ROOT", "/home/syslog")


def is_canonical_log_file(path):
    candidate = Path(path)
    try:
        return candidate.resolve(strict=True) == candidate.absolute()
    except (OSError, RuntimeError):
        return False


def log_pattern(original, mask, directory=None):
    if not isinstance(mask, str) or len(mask) > 128 or not re.fullmatch(r"[\w.%-]*\*?[\w.%-]*\.log", mask):
        raise ValueError("请输入 .log 文件名或匹配规则，例如 *.log")
    return str((Path(directory) if directory else Path(original).parent) / mask)


def log_input_roots(settings, device):
    if device.get("registered_in_web"):
        return registration_roots(settings)
    paths = [Path(device["log_glob"]).parent]
    if is_vpn_device(device):
        paths.append(Path(audit_pattern(device)).parent)
    roots = set()
    for path in paths:
        if path.is_absolute():
            for common in (Path("/home/syslog"), Path("/logs")):
                if common.is_absolute() and path.is_relative_to(common):
                    path = common
                    break
            roots.add(path)
    for value in settings.section("log_inputs").get("allowed_roots", []):
        path = Path(value)
        if path.is_absolute() and path != Path(path.anchor):
            roots.add(path)
    return sorted(root for root in roots if root != Path(root.anchor))


def validate_log_directory(value, roots, *, draft=False):
    if not isinstance(value, str) or len(value) > 500 or not value.isprintable() or any(ch in value for ch in "*?[]"):
        raise ValueError("请输入绝对日志目录，不要包含通配符")
    directory = Path(value)
    if not directory.is_absolute() or ".." in directory.parts:
        raise ValueError("请输入绝对日志目录，不支持上级目录跳转")
    approved = [root for root in roots if directory.is_relative_to(root)]
    if not approved:
        raise ValueError("目录必须位于页面列出的允许范围内")
    try:
        canonical = directory.resolve()
        if not any(canonical.is_relative_to(root.resolve()) for root in approved):
            raise ValueError("目录不能通过链接指向允许范围之外")
        if not canonical.is_dir() and not (draft and not canonical.exists()):
            raise ValueError("目录不存在或采集服务无法访问")
        return str(canonical)
    except (OSError, RuntimeError) as error:
        raise ValueError("无法访问日志目录") from error


def effective_input(device, overrides):
    configured = dict(device)
    saved = overrides.get("devices", {}).get(device["id"], {})
    if saved.get("parser") and not is_vpn_device(device):
        from monitor.discovery import PARSER_SOURCES
        if saved["parser"] in PARSER_SOURCES:
            configured.update(parser=saved["parser"], source=PARSER_SOURCES[saved["parser"]])
    if saved.get("name"):
        configured["name"] = saved["name"]
    if saved.get("log_mask") or saved.get("log_directory"):
        configured["log_glob"] = log_pattern(device["log_glob"],
                                             saved.get("log_mask") or Path(device["log_glob"]).name,
                                             saved.get("log_directory"))
    if is_vpn_device(device) and (saved.get("audit_mask") or saved.get("audit_directory")):
        original_audit = audit_pattern(device)
        configured["login_audit_glob"] = log_pattern(original_audit,
                                                     saved.get("audit_mask") or Path(original_audit).name,
                                                     saved.get("audit_directory"))
    elif is_vpn_device(device) and configured["log_glob"] != device["log_glob"]:
        configured["login_audit_glob"] = audit_pattern(device)
    configured["web_managed"] = bool(saved)
    configured["paths_managed"] = bool(device.get("registered_in_web")) or any(
        key.endswith(("_mask", "_directory")) for key in saved)
    return configured


def vpn_window_seconds(settings, overrides):
    current = overrides.get("vpn_window_minutes")
    if current in VPN_WINDOW_PRESETS:
        return current * 60
    configured = vpn_collection_seconds(settings) // 60
    return (configured if configured in VPN_WINDOW_PRESETS else DEFAULT_VPN_WINDOW) * 60


def vpn_collection_seconds(settings):
    """Keep enough session history for every supported display preset."""
    return max((max(60, int(d.get("activity_timeout_seconds", 600)))
                for d in getattr(settings, "raw", {}).get("devices", []) if is_vpn_device(d)),
               default=600)


class InputSettingsReader:
    """Refresh Web changes at a bounded rate without reopening log checkpoints."""

    def __init__(self, db):
        self.db = db
        self.next_read = 0.0
        self.overrides = {}

    def read(self):
        current = time.monotonic()
        if current >= self.next_read:
            self.next_read = current + 5
            try:
                with self.db.connect() as conn:
                    self.overrides = input_settings(conn)
            except sqlite3.OperationalError as error:
                if "locked" not in str(error).lower():
                    raise
        return self.overrides
