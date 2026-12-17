"""Coalesce audit-only messages into the same transaction as the log offset."""
import fnmatch
from pathlib import Path

from monitor.common.log_inputs import disabled_log_device, effective_input, is_vpn_device, registered_log_devices
from monitor.parsers.base import valid_ip
from monitor.common.errors import ParseError
from monitor.services.log_source_registry import device_patterns

LABELS = {
    "permit": "策略放行", "deny": "策略拒绝", "session": "网络会话",
    "web_access": "Web 访问", "url_access": "URL 分类",
    "admin": "管理操作", "authentication": "身份认证", "system": "系统日志",
    "vpn_login": "VPN 登录", "vpn_logout": "VPN 退出", "vpn_failure": "VPN 登录失败",
    "other": "未适配类型", "filtered": "其他过滤",
}



def dedicated_reader(settings, overrides, path):
    for key, device in registered_log_devices(settings, overrides).items():
        if not is_vpn_device(device) or disabled_log_device(overrides, key) or not device.get("enabled", True):
            continue
        for mask in device_patterns(effective_input(device, overrides)):
            if Path(mask).parent == Path(path).parent and fnmatch.fnmatchcase(Path(path).name, Path(mask).name):
                return True
    return False


def record_vpn(db, geo, device_id, data, path, settings, overrides):
    if dedicated_reader(settings, overrides, path):
        return
    from monitor.workers.vpn_worker import LOGIN, LOGOUT, process_line
    match = LOGIN.search(data) or LOGOUT.search(data)
    if not match:
        return
    try:
        valid_ip(match["ip"])
        valid_ip(match["vip"])
    except ParseError:
        return
    process_line(db, geo, device_id, data, notify_duplicates=False, allow_legacy=False)


def save_counts(conn, device_id, timestamp, counts):
    if not counts:
        return
    conn.executemany("""INSERT INTO syslog_audit_hourly
        (hour,device_id,kind,lines,last_seen_at) VALUES(?,?,?,?,?)
        ON CONFLICT(hour,device_id,kind) DO UPDATE SET lines=lines+excluded.lines,
        last_seen_at=excluded.last_seen_at""",
        [(timestamp[:13], device_id, kind, count, timestamp) for kind, count in counts.items()])


def parse_record(parser, record, device_id, bucket, db, geo, settings, overrides):
    from monitor.common.errors import IgnoredLog
    try:
        return parser.parse(record.data, device_id)
    except IgnoredLog as exc:
        kind = getattr(exc, "kind", "filtered")
        if kind in ("vpn_login", "vpn_logout"):
            record_vpn(db, geo, device_id, record.data, record.checkpoint["file_path"], settings, overrides)
        bucket[kind] = bucket.get(kind, 0) + 1
        raise
