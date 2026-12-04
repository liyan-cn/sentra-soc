from __future__ import annotations

import base64
import ipaddress
import re

from paramiko import PKey, SSHException
from paramiko.pkey import UnknownKeyType

from monitor.infrastructure.notification_settings import encrypt_secret


def validated_firewall_profile(settings, payload, previous):
    if not isinstance(payload, dict):
        raise ValueError("设备配置无效")
    name, host, username = (payload.get(field) for field in ("name", "host", "username"))
    if not all(isinstance(value, str) for value in (name, host, username)):
        raise ValueError("请填写设备名称、地址和 SSH 账号")
    name, host, username = name.strip(), host.strip(), username.strip()
    if not name or len(name) > 80 or not name.isprintable():
        raise ValueError("设备名称须为 1–80 个可显示字符")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if len(host) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                     for label in host.rstrip(".").split(".")):
            raise ValueError("请输入设备 IP 或 DNS 名称") from None
        host = host.rstrip(".").lower()
    if not username or len(username) > 128 or not username.isprintable():
        raise ValueError("请输入有效的 SSH 账号")
    port = payload.get("port", 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("SSH 端口须为 1–65535")
    if previous and (host, port) != (previous["host"], previous["port"]):
        raise ValueError("设备地址或端口变更时请新增候选设备，避免历史任务转到不同设备")
    pin = payload.get("host_key", "")
    if not isinstance(pin, str) or len(pin) > 8192:
        raise ValueError("请输入有效的 SSH 主机公钥")
    parts = pin.strip().split()
    if len(parts) >= 3 and parts[1].startswith(("ssh-", "ecdsa-", "sk-")):
        parts = parts[1:]
    if len(parts) < 2:
        raise ValueError("请填写从设备管理员获取的 SSH 主机公钥")
    key_type, encoded = parts[:2]
    try:
        key = PKey.from_type_string(key_type, base64.b64decode(encoded, validate=True))
        if key.get_name() != key_type:
            raise ValueError("key type mismatch")
    except (SSHException, UnknownKeyType, ValueError, TypeError) as exc:
        raise ValueError("SSH 主机公钥格式无效或类型不受支持") from exc
    password = payload.get("password", "")
    if not isinstance(password, str) or len(password) > 1024:
        raise ValueError("SSH 密码格式无效")
    secret = encrypt_secret(settings, {"password": password}) if password else (previous or {}).get("secret_encrypted")
    if not secret:
        raise ValueError("请填写 SSH 密码")
    return {"name": name, "host": host, "port": port, "username": username,
            "host_key": f"{key_type} {encoded}", "allow_enforcement": payload.get("allow_enforcement") is True,
            "secret_encrypted": secret}


def public_firewall_profile(profile):
    return {key: profile[key] for key in ("name", "host", "port", "username", "host_key", "allow_enforcement")}
