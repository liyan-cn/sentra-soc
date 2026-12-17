import re
from pathlib import Path

from monitor.common.log_inputs import audit_pattern, is_vpn_device, log_pattern, validate_log_directory
from monitor.discovery import PARSER_SOURCES


def source_definition(data, roots, mappings=None, *, draft=False):
    if not isinstance(data, dict):
        raise ValueError("采集源必须是对象")
    device_id = data.get("id")
    name = data.get("name")
    parser = data.get("parser")
    if not isinstance(device_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,79}", device_id):
        raise ValueError("采集源 ID 须为 1–80 位小写字母、数字或 ._-")
    if not isinstance(name, str) or not name.strip() or len(name) > 80 or not name.strip().isprintable():
        raise ValueError("请输入 1–80 字的设备名称")
    if not isinstance(parser, str) or parser not in {*PARSER_SOURCES, "huawei_vpn"}:
        raise ValueError("请选择受支持的采集类型")

    def pattern(prefix):
        directory = data.get(prefix + "_directory")
        if not isinstance(directory, str):
            raise ValueError("请选择日志目录")
        directory = remap_directory(directory.strip(), mappings)
        safe_path = validate_log_directory(directory, roots, draft=draft)
        return log_pattern("", data.get(prefix + "_mask", "*.log"), safe_path)

    vpn = parser == "huawei_vpn"
    result = {"id": device_id, "name": name.strip(), "parser": parser,
              "source": "HUAWEI_VPN" if vpn else PARSER_SOURCES[parser],
              "log_glob": pattern("log"), "registered_in_web": True}
    if vpn:
        result["login_audit_glob"] = pattern("audit")
    return result


def remap_directory(directory, mappings):
    if not mappings:
        return directory
    old_root, new_root = mappings
    source_path = directory.replace("\\", "/")
    if source_path == old_root:
        return str(new_root)
    if source_path.startswith(old_root + "/"):
        return str(new_root.joinpath(*source_path[len(old_root) + 1:].split("/")))
    return directory


def export_source(device):
    path = Path(device["log_glob"])
    vpn = is_vpn_device(device)
    result = {"id": device["id"], "name": device.get("name") or device["id"],
              "parser": "huawei_vpn" if vpn else device["parser"],
              "log_directory": str(path.parent), "log_mask": path.name}
    if vpn:
        audit = Path(audit_pattern(device))
        result.update(audit_directory=str(audit.parent), audit_mask=audit.name)
    return result


def overlapping_patterns(a, b):
    first, second = Path(a), Path(b)
    if first.parent.resolve() != second.parent.resolve():
        return False
    # Validated Web patterns contain at most one wildcard, so matching
    # prefixes and suffixes determine whether the same file can be read twice.
    p1, sep1, s1 = first.name.partition("*")
    p2, sep2, s2 = second.name.partition("*")
    if not sep1:
        return p1 == p2 if not sep2 else len(p1) >= len(p2) + len(s2) and p1.startswith(p2) and p1.endswith(s2)
    if not sep2:
        return len(p2) >= len(p1) + len(s1) and p2.startswith(p1) and p2.endswith(s1)
    return (p1.startswith(p2) or p2.startswith(p1)) and (s1.endswith(s2) or s2.endswith(s1))


def device_patterns(device):
    return [device["log_glob"], audit_pattern(device)] if is_vpn_device(device) else [device["log_glob"]]
