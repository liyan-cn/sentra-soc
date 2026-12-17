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
WEB_DRAFT_PREFIX = "vmware-recovery-draft:"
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


def read_web_target(conn, settings, asset_id, *, prefix=WEB_RECORD_PREFIX):
    row = conn.execute("SELECT value_json,updated_at FROM runtime_settings WHERE name=?",
                       (prefix + asset_id,)).fetchone()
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


def asset_mac(attrs):
    mac = re.sub(r"[:.\-]", "", str(attrs.get("mac_address", ""))).lower()
    return mac if re.fullmatch("[0-9a-f]{12}", mac) and mac != "000000000000" else ""


def _fallback_evidence(conn, payload, checked_at):
    """Only the original automatic soft attempt can authorize a second stage."""
    key = f"vmware-restart:{payload['ip']}:{payload['offline_at']}"
    first = conn.execute("""SELECT id,updated_at,payload_json FROM action_outbox
        WHERE idempotency_key=? AND aggregate_id=? AND action_type='VMWARE_RESTART'
        AND status='dead'""", (key, payload["asset_id"])).fetchone()
    if not first:
        return None
    original = json.loads(first["payload_json"])
    token = original.get("failed_soft_process", "")
    if (original.get("manual") or not re.fullmatch(r"\d{1,10}:\d{15,20}", token)
            or not original.get("auto_mac")
            or any(original.get(k) != payload.get(k) for k in
                   ("asset_id", "ip", "offline_at", "approval", "binding", "auto_mac",
                    "slot", "workspace", "workspace_default", "daily_time"))):
        return None
    elapsed = (datetime.fromisoformat(checked_at) - datetime.fromisoformat(first["updated_at"])).total_seconds()
    if not 180 <= elapsed <= 900 or (utc_now() - datetime.fromisoformat(first["updated_at"])).total_seconds() > 900:
        return None
    if conn.execute("""SELECT 1 FROM action_outbox WHERE aggregate_id=? AND action_type='VMWARE_RESTART'
            AND created_at>=? AND json_extract(payload_json,'$.manual')=1 LIMIT 1""",
                    (payload["asset_id"], original["checked_at"])).fetchone():
        return None
    checks = conn.execute("""SELECT count(DISTINCT CASE WHEN checked_at>? THEN checked_at END),
            max(online),max(checked_at) FROM host_checks WHERE ip=? AND checked_at>=?""",
                          (first["updated_at"], payload["ip"], original["checked_at"])).fetchone()
    if checks[0] < 2 or checks[1] != 0 or checks[2] != checked_at:
        return None
    return {"soft_action_id": first["id"], "process": token}


def queue_recovery(conn, row, evidence, checked_at):
    attrs = json.loads(row["attributes_json"] or "{}")
    settings = attrs.get("vmware_recovery")
    if not isinstance(settings, dict) or not settings.get("binding") or not settings.get("approval"):
        return
    if conn.execute("""SELECT 1 FROM action_outbox WHERE aggregate_type='vmware_recovery'
            AND aggregate_id=? AND status IN ('pending','retry','running') LIMIT 1""",
                    (row["asset_id"],)).fetchone():
        return
    key = f"vmware-restart:{row['ip']}:{evidence['offline_at']}"
    payload = {**evidence, "binding": settings["binding"], "approval": settings["approval"],
               "checked_at": checked_at}
    if settings.get("hard_fallback") is True:
        if not asset_mac(attrs):
            return
        payload["auto_mac"] = asset_mac(attrs)
        if conn.execute("SELECT 1 FROM action_outbox WHERE idempotency_key=?", (key,)).fetchone():
            proof = _fallback_evidence(conn, payload, checked_at)
            if not proof:
                return
            payload["fallback"] = proof
            key += ":hard"
    enqueue_vmware_restart(conn, row["asset_id"], key, payload, checked_at)


def enqueue_vmware_restart(conn, asset_id, key, payload, checked_at):
    action_id = hashlib.sha256(key.encode()).hexdigest()
    conn.execute(
        """INSERT OR IGNORE INTO action_outbox
        (id,action_type,aggregate_type,aggregate_id,payload_json,idempotency_key,status,
         max_attempts,priority,available_at,created_at,updated_at)
        VALUES(?,'VMWARE_RESTART','vmware_recovery',?,?,?,'pending',1,30,?,?,?)""",
        (action_id, asset_id, json.dumps(payload), key,
         checked_at, checked_at, checked_at),
    )
    return action_id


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
            or not row["last_checked_at"]
            or (utc_now() - datetime.fromisoformat(row["last_checked_at"])).total_seconds() > 600
            or (payload.get("manual") is not True and datetime.fromisoformat(row["last_checked_at"]) < checked)):
        return None
    probe = json.loads(row["last_probe_json"] or "{}")
    if probe.get("online") is not False:
        return None
    attributes = json.loads(row["attributes_json"] or "{}")
    config = attributes.get("vmware_recovery", {})
    target = recovery_target(settings, row, attributes, web)
    if not target or binding(target) != payload["binding"]:
        return None
    if payload.get("manual") is not True and (
            not isinstance(config, dict) or config.get("approval") != payload.get("approval")
            or config.get("binding") != payload["binding"]):
        return None
    if not prepared(target):
        raise RuntimeError(VMWARE_COMMAND_ERRORS["NOT_CONFIGURED"])
    if "auto_mac" in payload or "fallback" in payload:
        mac = asset_mac(attributes)
        if (payload.get("manual") or not mac or mac != payload.get("auto_mac")
                or config.get("hard_fallback") is not True):
            return None
        target = {**target, "_auto_mac": mac}
        if "fallback" in payload:
            # Require a recent post-delay round with evidence for every enabled probe.
            age = (utc_now() - datetime.fromisoformat(row["last_checked_at"])).total_seconds()
            if not 0 <= age <= 90 or not _all_failed(attributes.get("probe") or {}, probe):
                return None
            with db.connect() as conn:
                proof = _fallback_evidence(conn, payload, row["last_checked_at"])
            if not proof or proof != payload["fallback"]:
                return None
            target["_fallback_process"] = proof["process"]
            target["_fallback_probe"] = attributes.get("probe") or {}
    return target


def _all_failed(config, probe):
    methods = set(config.get("methods") or ["icmp"])
    if methods - {"icmp", "tcp"} or probe.get("online") is not False:
        return False
    if "icmp" in methods and (probe.get("icmp") or {}).get("online") is not False:
        return False
    if "tcp" in methods:
        ports = config.get("ports") or []
        if not ports or not all(probe.get("tcp", {}).get(str(p)) is False for p in ports):
            return False
    return True


VMWARE_TIMEOUT_SECONDS = 45
VMWARE_COMMAND_ERRORS = {
    "SOFT_TIMEOUT": "软重启命令超时，至少等待 3 分钟并复核连续离线和宿主机状态",
    "SOFT_FAILED": "软重启命令失败，至少等待 3 分钟并复核连续离线和宿主机状态",
    "GUARD_FAILED": "虚拟机身份、进程或前次命令状态未通过核验，已停止恢复",
    "HARD_FAILED": "强制重置未成功，请核对宿主机状态，不再自动重试",
    "TIMEOUT": f"等待宿主机响应超过 {VMWARE_TIMEOUT_SECONDS} 秒，执行结果未知，请先核对虚拟机状态",
    "NOT_CONFIGURED": "VMware 恢复所需的 WinRM、证书或宿主机凭据未配置",
    "UNEXPECTED_RESPONSE": "VMware 恢复失败，请检查 WinRM 及 vmrun 状态",
    "PATH_MISSING": "宿主机找不到 vmrun.exe 或虚拟机 VMX 文件",
    "LIST_FAILED": "宿主机的 vmrun 无法列出虚拟机，请检查 VMware 服务及账号权限",
    "STATE_NOT_CONFIRMED": "启动后未确认虚拟机进程，请在宿主机核对",
    "POWER_UNKNOWN": "无法可靠判断虚拟机运行状态，未执行操作",
    "RESET_FAILED": "检测到虚拟机运行中，重启命令返回失败，请核对 VMware Tools 和宿主机日志",
    "START_FAILED": "启动命令返回失败，请检查宿主机日志",
    "AUTH_FAILED": "WinRM 拒绝认证，请核对 Windows 账号和权限",
    "CONNECTION_FAILED": "无法建立 WinRM 连接，请核对网络、5986 端口和证书",
}


class SoftResetFailure(RuntimeError):
    def __init__(self, reason, process):
        super().__init__(VMWARE_COMMAND_ERRORS[reason])
        self.process = process


def execute_vmware(target, *, verify_only=False, hard_reset=False):
    args = [sys.executable, "-m", "monitor.services.vmware_recovery"]
    if verify_only:
        args.append("--verify")
    elif hard_reset:
        args.append("--hard-reset")
    try:
        result = subprocess.run(
            args, input=json.dumps(target),
            capture_output=True, encoding="utf-8", timeout=VMWARE_TIMEOUT_SECONDS, check=False,
        )  # Fixed local executable and JSON over stdin; no shell.  # nosec B603
    except subprocess.TimeoutExpired:
        raise RuntimeError(VMWARE_COMMAND_ERRORS["TIMEOUT"]) from None
    response = result.stdout.strip()
    failure = re.fullmatch(r"(SOFT_TIMEOUT|SOFT_FAILED) (\d{1,10}:\d{15,20})", response)
    if failure and result.returncode == 0 and target.get("_auto_mac") and not (hard_reset or verify_only):
        raise SoftResetFailure(*failure.groups())
    if response in VMWARE_COMMAND_ERRORS:
        raise RuntimeError(VMWARE_COMMAND_ERRORS[response])
    expected = {"VERIFIED"} if verify_only else ({"HARD_RESET_OK"} if hard_reset else {"RESET_OK", "START_OK"})
    if result.returncode != 0 or response not in expected:
        raise RuntimeError(VMWARE_COMMAND_ERRORS["UNEXPECTED_RESPONSE"])
    return response


def restart(target, *, hard_reset=False):
    return execute_vmware(target, hard_reset=hard_reset)


def _remote_restart(target, *, verify_only=False, hard_reset=False):
    import winrm

    def literal(value):
        return "'" + value.replace("'", "''") + "'"

    script = f"""
$ErrorActionPreference = 'Stop'
$vmrun = {literal(target['vmrun'])}
$vmx = {literal(target['vmx'])}
if (!(Test-Path -LiteralPath $vmrun -PathType Leaf) -or !(Test-Path -LiteralPath $vmx -PathType Leaf)) {{ exit 2 }}
$lines = @(& $vmrun -T ws list)
if ($LASTEXITCODE -ne 0) {{ exit 3 }}
"""
    script += r"""
$expected = [IO.Path]::GetFullPath($vmx)
function Get-VMXState {
    $vms = @(Get-CimInstance Win32_Process -Filter "Name='vmware-vmx.exe'" -ErrorAction Stop)
    $unknown = $false
    foreach ($vm in $vms) {
        $path = [regex]::Match([string]$vm.CommandLine, '(?i)(?:^|\s)(?:"([^"]+\.vmx)"|([^\s"]+\.vmx))(?=\s|$)')
        if (!$path.Success) { $unknown = $true; continue }
        $full = $path.Groups[1].Value + $path.Groups[2].Value
        if ([string]::Equals($full,$expected,[StringComparison]::OrdinalIgnoreCase)) {
            $script:instance = "$($vm.ProcessId):$($vm.CreationDate.ToUniversalTime().Ticks)"
            return 'running'
        }
    }
    if ($unknown) { return 'unknown' }
    return 'absent'
}
$state = Get-VMXState
$running = $lines | Where-Object { [string]::Equals($_.Trim(),$expected,[StringComparison]::OrdinalIgnoreCase) }
if ($state -eq 'unknown' -or ($running -and $state -ne 'running')) { exit 5 }
if ($state -eq 'absent') {
    if ($lines[0] -notmatch '^[^:]+:\s*(\d+)\s*$') { exit 5 }
    if ([int]$Matches[1] -ne @(Get-CimInstance Win32_Process -Filter "Name='vmware-vmx.exe'" -ErrorAction Stop).Count) { exit 5 }
}
"""
    automatic = target.get("_auto_mac")
    previous = target.get("_fallback_process")
    if verify_only:
        script += "'VERIFIED'; exit 0\n"
    elif automatic:
        if (not re.fullmatch("[0-9a-f]{12}", automatic) or bool(previous) != hard_reset
                or '"' in target["vmx"]):
            return "GUARD_FAILED"
        script += f"$mac = {literal(automatic)}\n"
        script += r"""
$addresses = @(Get-Content -LiteralPath $vmx | ForEach-Object {
    if ($_ -match '^\s*ethernet\d+\.(?:generatedAddress|address)\s*=\s*"([0-9a-f:.-]+)"') {
        $Matches[1] -replace '[:.-]',''
    }
})
if ($addresses -notcontains $mac) { exit 8 }
if ($state -eq 'running' -and @($running).Count -ne 1) { exit 8 }
$active = @(Get-CimInstance Win32_Process -Filter "Name='vmrun.exe'" -ErrorAction Stop)
foreach ($job in $active) {
    if (!$job.CommandLine -or $job.CommandLine.IndexOf($expected,[StringComparison]::OrdinalIgnoreCase) -ge 0) { exit 8 }
}
"""
        if hard_reset:
            # A fallback must never start a stopped VM or reset a replacement process.
            script += f"$previous = {literal(previous)}\n"
            script += r"""
if ($state -ne 'running' -or (Get-VMXState) -ne 'running' -or $instance -ne $previous) { exit 8 }
& $vmrun -T ws reset $vmx hard | Out-Null
if ($LASTEXITCODE -ne 0) { exit 9 }
'HARD_RESET_OK'; exit 0
"""
        else:
            script += r"""
if ($state -eq 'running') {
    $original = $instance
    if ((Get-VMXState) -ne 'running' -or $instance -ne $original) { exit 8 }
    $arguments = '-T ws reset "' + $vmx + '" soft'
    $cmd = Start-Process -FilePath $vmrun -ArgumentList $arguments -WindowStyle Hidden -PassThru
    if (!$cmd.WaitForExit(22000)) { "SOFT_TIMEOUT $original"; exit 0 }
    if ($null -eq $cmd.ExitCode) { exit 8 }
    if ($cmd.ExitCode -ne 0) { "SOFT_FAILED $original"; exit 0 }
    'RESET_OK'; exit 0
}
"""
    elif hard_reset:
        script += """
if ($state -ne 'running' -or (Get-VMXState) -ne 'running') { exit 8 }
& $vmrun -T ws reset $vmx hard | Out-Null
if ($LASTEXITCODE -ne 0) { exit 9 }
'HARD_RESET_OK'; exit 0
"""
    else:
        script += """
if ($state -eq 'running') {
    & $vmrun -T ws reset $vmx soft | Out-Null
    if ($LASTEXITCODE -eq 0) { 'RESET_OK'; exit 0 }
    exit 6
}
"""
    if not verify_only and not hard_reset:
        script += """
if ($state -eq 'absent') {
    if ((Get-VMXState) -ne 'absent') { exit 5 }
    & $vmrun -T ws start $vmx nogui | Out-Null
    if ($LASTEXITCODE -ne 0) { exit 7 }
    if ((Get-VMXState) -eq 'running') { 'START_OK'; exit 0 }
}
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
    if response.status_code != 0:
        return {2: "PATH_MISSING", 3: "LIST_FAILED", 4: "STATE_NOT_CONFIRMED", 5: "POWER_UNKNOWN",
                6: "RESET_FAILED", 7: "START_FAILED", 8: "GUARD_FAILED", 9: "HARD_FAILED"}.get(response.status_code, "")
    return response.std_out.decode("utf-8", errors="replace").strip()


if __name__ == "__main__":
    try:
        print(_remote_restart(json.load(sys.stdin), verify_only=sys.argv[1:] == ["--verify"],
                              hard_reset=sys.argv[1:] == ["--hard-reset"]))
    except Exception as exc:
        from requests.exceptions import ConnectionError as RequestConnectionError
        from winrm.exceptions import InvalidCredentialsError
        if isinstance(exc, InvalidCredentialsError):
            print("AUTH_FAILED")
        elif isinstance(exc, RequestConnectionError):
            print("CONNECTION_FAILED")
        sys.exit(1)
