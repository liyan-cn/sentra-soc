from __future__ import annotations

import json
import os
import re


DEFAULT_SYNC_TARGET = "default"
SYNC_SETTING = "firewall_sync_target"
ENFORCEMENT_SETTING = "firewall_enforcement_target"
WEB_ENFORCEMENT_SETTING = "firewall_web_enforcement"
PROFILES_SETTING = "firewall_web_profiles"
FIREWALL_ACTIONS = ("BLOCK", "REFRESH_BLOCK", "UNBLOCK")


def web_firewall_profiles(conn):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name=?", (PROFILES_SETTING,)).fetchone()
    return json.loads(row[0]) if row else {}


def sync_targets(settings, conn=None):
    firewall = settings.section("firewall")
    configured = {}
    # Keep the existing server-level configuration usable without migration.
    if firewall.get("host") and firewall.get("provider", "huawei_ssh") == "huawei_ssh":
        configured[DEFAULT_SYNC_TARGET] = {
            **firewall, "id": DEFAULT_SYNC_TARGET,
            "name": firewall.get("name") or "服务器默认防火墙", "provider": "huawei_ssh",
        }
    for profile in firewall.get("sync_targets", []):
        key = profile.get("id") if isinstance(profile, dict) else None
        if (not isinstance(key, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", key)
                or key == DEFAULT_SYNC_TARGET or key in configured
                or not profile.get("host") or not profile.get("username") or not profile.get("known_hosts")
                or profile.get("provider", "huawei_ssh") != "huawei_ssh"):
            raise ValueError("防火墙同步设备配置无效：检查 ID、类型、地址、账号和主机公钥")
        configured[key] = {**profile, "name": str(profile.get("name") or key), "provider": "huawei_ssh"}
    if conn is not None:
        for key, profile in web_firewall_profiles(conn).items():
            if key not in configured:
                configured[key] = {**profile, "id": key, "provider": "huawei_ssh", "origin": "web"}
    return configured


def selected_sync_target_id(conn):
    return _selected_target(conn, SYNC_SETTING)


def selected_enforcement_target_id(conn):
    return _selected_target(conn, ENFORCEMENT_SETTING)


def _selected_target(conn, setting):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name=?", (setting,)).fetchone()
    return json.loads(row[0]) if row else DEFAULT_SYNC_TARGET


def enforcement_targets(settings, conn=None):
    return {key: item for key, item in sync_targets(settings, conn).items()
            if key == DEFAULT_SYNC_TARGET or item.get("allow_enforcement") is True}


def enforcement_config(settings, key, conn=None):
    base = settings.section("firewall")
    if key == DEFAULT_SYNC_TARGET:
        return base
    profile = enforcement_targets(settings, conn).get(key)
    return (base | profile) if profile else None


def public_sync_target(target):
    if target is None:
        return None
    return {"id": target["id"], "name": target["name"], "provider": target["provider"],
            "host": str(target["host"]), "port": int(target.get("port", 22))}


def web_enforcement(conn):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name=?", (WEB_ENFORCEMENT_SETTING,)).fetchone()
    return json.loads(row[0]) if row else None


def enforcement_binding(target_id, config):
    if not config or not config.get("host"):
        return None
    return [target_id, str(config["host"]), int(config.get("port", 22))]


def enforcement_window(conn, target_id, config):
    override = web_enforcement(conn)
    if override and override.get("binding") == enforcement_binding(target_id, config):
        return override.get("enabled_at")
    return None


def enforcement_state(settings, conn, target_id, config):
    override = web_enforcement(conn)
    if override is None:
        return (str(settings.section("firewall").get("mode", "disabled")).lower() if config else "disabled"), None
    window = enforcement_window(conn, target_id, config)
    return ("live" if window else "disabled"), window


def sync_password(settings, target):
    if target["id"] == DEFAULT_SYNC_TARGET:
        return settings.firewall_password
    if target.get("origin") == "web":
        from monitor.infrastructure.notification_settings import decrypt_secret
        return decrypt_secret(settings, target.get("secret_encrypted", "")).get("password", "")
    credential_env = target.get("password_env")
    return os.getenv(credential_env, "") if credential_env else str(target.get("password", ""))
