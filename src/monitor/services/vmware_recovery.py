"""VMware Workstation recovery for explicitly configured virtual machines."""
from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import ntpath
import os
import re
import subprocess  # Fixed Python entry point. Recovery is bounded and is never retried automatically.  # nosec B404
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from monitor.common.errors import ExternalServiceError
from monitor.domain.models import utc_now
from monitor.infrastructure.notification_settings import decrypt_secret


WEB_RECORD_PREFIX = "vmware-recovery:"
WORKSTATION_VMRUN = r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
PRIVATE_HOST_NETWORKS = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def web_target_settings(asset, attributes, body, previous):
    if (asset["asset_type"] != "virtual" or asset["source"] != "host-monitor" or not asset["ip"]
            or attributes.get("monitor_enabled", True) is not True):
        raise ValueError("请先把资产设置为虚拟机并启用持续存活监控")
    try:
        host_ip = ipaddress.IPv4Address(attributes.get("physical_host_ip") or "")
    except ValueError:
        raise ValueError("请先在资产编辑中填写 Windows 宿主机的内网 IPv4 地址") from None
    if not any(host_ip in network for network in PRIVATE_HOST_NETWORKS) or str(host_ip) == asset["ip"]:
        raise ValueError("宿主机地址须为独立的内网 IPv4 地址")
    if previous.get("host_ip") != str(host_ip):
        previous = {}
    username, vmx, password, ca_pem = (body.get(field, "") for field in ("username", "vmx", "password", "ca_pem"))
    if not all(isinstance(field, str) for field in (username, vmx, password, ca_pem)):
        raise ValueError("配置字段格式无效")
    username, vmx = username.strip(), vmx.strip()
    password = password or (previous.get("password") if username == previous.get("username") else "")
    ca_pem = ca_pem.strip() or previous.get("ca_pem", "")
    if not username or len(username) > 200 or any(ord(c) < 32 for c in username):
        raise ValueError("请输入有效的 Windows 宿主机账号")
    if not password or len(password) > 1024:
        raise ValueError("请输入 Windows 宿主机密码")
    drive, tail = ntpath.splitdrive(vmx)
    if (not re.fullmatch(r"[a-zA-Z]:", drive) or not tail.startswith("\\") or not vmx.lower().endswith(".vmx")
            or len(vmx) > 1024 or any(c in vmx for c in '<>"|?*')
            or ":" in tail or any(ord(c) < 32 for c in vmx)):
        raise ValueError("请输入带盘符的本地 .vmx 路径")
    try:
        if len(ca_pem) > 16384 or ca_pem.count("-----BEGIN CERTIFICATE-----") != 1:
            raise ValueError
        certificate = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
        ca_pem = certificate.public_bytes(Encoding.PEM).decode("ascii")
    except (ValueError, UnicodeError):
        raise ValueError("请粘贴一个有效的 PEM 格式 WinRM 信任证书") from None
    return {"host_ip": str(host_ip), "endpoint": f"https://{host_ip}:5986/wsman", "username": username,
            "password": password, "ca_pem": ca_pem, "vmrun": WORKSTATION_VMRUN, "vmx": vmx}


def read_web_target(conn, settings, asset_id):
    row = conn.execute("SELECT value_json,updated_at FROM runtime_settings WHERE name=?",
                       (WEB_RECORD_PREFIX + asset_id,)).fetchone()
    if not row:
        return None
    try:
        target = decrypt_secret(settings, json.loads(row["value_json"])["secret"])
    except (ExternalServiceError, ValueError, KeyError):
        return {}
    return {**target, "web_revision": row["updated_at"]}


def recovery_target(settings, asset, attributes, web=None):
    if web is not None:
        if (asset["asset_type"] == "virtual" and asset["source"] == "host-monitor"
                and attributes.get("monitor_enabled", True) is True
                and web.get("host_ip") == attributes.get("physical_host_ip") and web.get("web_revision")):
            return web
        return None
    config = settings.section("vmware_recovery")
    targets = config.get("targets", {})
    target = targets.get(asset["ip"]) if isinstance(targets, dict) else None
    if (config.get("enabled") is not True or not isinstance(target, dict)
            or asset["asset_type"] != "virtual" or asset["source"] != "host-monitor"
            or attributes.get("monitor_enabled", True) is not True
            or not attributes.get("physical_host_ip")
            or target.get("host_ip") != attributes["physical_host_ip"]):
        return None
    fields = ("endpoint", "host_ip", "username", "password_env", "ca_bundle", "vmrun", "vmx")
    if any(not isinstance(target.get(field), str) or not target[field].strip() for field in fields):
        return None
    target = {field: target[field] for field in fields}
    try:
        endpoint = urlsplit(target["endpoint"])
        if (endpoint.scheme != "https" or not re.fullmatch(r"[a-z0-9.\-]+", endpoint.hostname or "")
                or endpoint.port != 5986
                or endpoint.path != "/wsman" or endpoint.username or endpoint.password
                or endpoint.query or endpoint.fragment):
            return None
    except ValueError:
        return None
    for field, suffix in (("vmrun", "vmrun.exe"), ("vmx", ".vmx")):
        drive, rest = ntpath.splitdrive(target[field])
        if (len(drive) != 2 or drive[1] != ":" or not rest.startswith("\\")
                or not target[field].lower().endswith(suffix)
                or any(ord(char) < 32 for char in target[field])):
            return None
    if ntpath.basename(target["vmrun"]).lower() != "vmrun.exe":
        return None
    return target


def binding(target):
    if "web_revision" in target:
        return hashlib.sha256(target["web_revision"].encode()).hexdigest()
    return hashlib.sha256(json.dumps(target, sort_keys=True).encode()).hexdigest()


def prepared(target):
    if not target or not importlib.util.find_spec("winrm"):
        return False
    if "web_revision" in target:
        return bool(target.get("password") and target.get("ca_pem"))
    return bool(os.path.isfile(target["ca_bundle"]) and os.environ.get(target["password_env"]))


def queue_recovery(conn, row, evidence, checked_at):
    settings = json.loads(row["attributes_json"] or "{}").get("vmware_recovery")
    if not isinstance(settings, dict) or not settings.get("binding") or not settings.get("approval"):
        return
    key = f"vmware-restart:{row['ip']}:{evidence['offline_at']}"
    payload = {**evidence, "binding": settings["binding"], "approval": settings["approval"],
               "checked_at": checked_at}
    conn.execute(
        """INSERT OR IGNORE INTO action_outbox
        (id,action_type,aggregate_type,aggregate_id,payload_json,idempotency_key,status,
         max_attempts,priority,available_at,created_at,updated_at)
        VALUES(?,'VMWARE_RESTART','vmware_recovery',?,?,?,'pending',1,30,?,?,?)""",
        (hashlib.sha256(key.encode()).hexdigest(), row["asset_id"], json.dumps(payload), key,
         checked_at, checked_at, checked_at),
    )


def recovery_command(db, settings, payload):
    checked = datetime.fromisoformat(payload["checked_at"])
    if abs((utc_now() - checked).total_seconds()) > 600:
        return None
    with db.connect() as conn:
        row = conn.execute(
            """SELECT a.*,h.last_changed_at,h.last_checked_at,h.last_probe_json FROM soc_assets a
               JOIN hosts h ON a.ip=h.ip WHERE a.id=? AND a.ip=? AND h.status='offline'""",
            (payload["asset_id"], payload["ip"]),
        ).fetchone()
        web = read_web_target(conn, settings, payload["asset_id"])
    if (not row or row["last_changed_at"] != payload["offline_at"]
            or not row["last_checked_at"] or datetime.fromisoformat(row["last_checked_at"]) < checked):
        return None
    if json.loads(row["last_probe_json"] or "{}").get("online") is not False:
        return None
    attributes = json.loads(row["attributes_json"] or "{}")
    config = attributes.get("vmware_recovery", {})
    target = recovery_target(settings, row, attributes, web)
    if (not target or not isinstance(config, dict) or config.get("approval") != payload["approval"]
            or config.get("binding") != payload["binding"] or binding(target) != payload["binding"]):
        return None
    if not prepared(target):
        raise RuntimeError("VMware 恢复所需的 WinRM、证书或宿主机凭据未配置")
    return target


def restart(target):
    try:
        result = subprocess.run(
            [sys.executable, "-m", "monitor.services.vmware_recovery"], input=json.dumps(target),
            capture_output=True, encoding="utf-8", timeout=45, check=False,
        )  # Fixed local executable and JSON over stdin; no shell.  # nosec B603
    except subprocess.TimeoutExpired:
        raise RuntimeError("VMware 恢复响应超时，宿主机执行结果待核对") from None
    if result.returncode != 0 or result.stdout.strip() not in {"RESET_OK", "START_OK"}:
        raise RuntimeError("VMware 恢复失败，请检查 WinRM 及 vmrun 状态")
    return result.stdout.strip()


def _remote_restart(target):
    import winrm

    def literal(value):
        return "'" + value.replace("'", "''") + "'"

    script = f"""
$ErrorActionPreference = 'Stop'
$vmrun = {literal(target['vmrun'])}
$vmx = {literal(target['vmx'])}
if (!(Test-Path -LiteralPath $vmrun -PathType Leaf) -or !(Test-Path -LiteralPath $vmx -PathType Leaf)) {{ exit 2 }}
$lines = & $vmrun -T ws list
if ($LASTEXITCODE -ne 0) {{ exit 3 }}
$expected = [IO.Path]::GetFullPath($vmx)
$running = $lines | Where-Object {{ $_.Trim().EndsWith('.vmx',[StringComparison]::OrdinalIgnoreCase) }} |
    Where-Object {{ [string]::Equals([IO.Path]::GetFullPath($_.Trim()),$expected,[StringComparison]::OrdinalIgnoreCase) }}
if ($running) {{
    & $vmrun -T ws reset $vmx soft | Out-Null
    if ($LASTEXITCODE -eq 0) {{ 'RESET_OK'; exit 0 }}
}} else {{
    & $vmrun -T ws start $vmx nogui | Out-Null
    if ($LASTEXITCODE -eq 0) {{ 'START_OK'; exit 0 }}
}}
exit 4
"""
    def run(ca_path, password):
        session = winrm.Session(
            target["endpoint"], auth=(target["username"], password),
            transport="ntlm", server_cert_validation="validate", ca_trust_path=ca_path,
            read_timeout_sec=15, operation_timeout_sec=10, proxy=None,
        )
        return session.run_ps(script)

    if "web_revision" in target:
        with TemporaryDirectory(prefix="monitor3-winrm-") as directory:
            certificate = Path(directory) / "ca.pem"
            certificate.write_text(target["ca_pem"], encoding="ascii")
            response = run(str(certificate), target["password"])
    else:
        response = run(target["ca_bundle"], os.environ[target["password_env"]])
    return response.std_out.decode("utf-8", errors="replace").strip() if response.status_code == 0 else ""


if __name__ == "__main__":
    try:
        print(_remote_restart(json.load(sys.stdin)))
    except Exception:
        sys.exit(1)
