from __future__ import annotations

import hashlib
import ipaddress
import json
import re

from monitor.common.errors import ExternalServiceError


def editable(item):
    return (item["direction"] in ("src", "dst") and item["protocol"].lower() == "any"
            and item["reason"].lower() == "manual")


def revision(item):
    fields = (item[key] for key in (
        "list_type", "ip", "direction", "protocol", "inserted_at", "description", "age_time", "reason",
    ))
    return hashlib.sha256(json.dumps(list(fields), ensure_ascii=False).encode()).hexdigest()


def public_item(item):
    return {**item, "editable": editable(item), "revision": revision(item)}


def destination(body, list_type):
    address = str(ipaddress.IPv4Address(body.get("ip")))
    if list_type == "whitelist":
        return address, None, ""
    minutes = body.get("minutes")
    if minutes is not None and (type(minutes) is not int or not 1 <= minutes <= 525600):
        raise ValueError("封禁时长须为 1 至 525600 分钟，留空表示永久")
    description = body.get("description", "Monitor_manual")
    if not isinstance(description, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", description):
        raise ValueError("设备备注须为 1 至 63 个字母、数字、下划线或连字符")
    return address, minutes, description


def apply_change(client, list_type, rows, method, body, *, direction="src"):
    # Automated source blocking never inherits a direction from its event payload.
    if direction not in ("src", "dst"):
        raise ValueError("名单方向无效")

    def same_ip(items, ip):
        return [item for item in items if item["ip"] == ip and item["direction"] == direction]

    def write(ip, **options):
        result = client.write_list_item(list_type, ip, direction=direction, **options)
        # Never report success if a rule for the same IP in the other direction changed.
        def siblings(items):
            return sorted(revision(row) for row in items if row["ip"] == ip and row["direction"] != direction)
        if siblings(result) != siblings(rows):
            raise ExternalServiceError("同一 IP 的反向规则发生变化，请核对两个方向的设备名单")
        return result

    original = None
    if method != "POST":
        old_ip = str(ipaddress.IPv4Address(body.get("original_ip")))
        matches = same_ip(rows, old_ip)
        if len(matches) != 1 or not editable(matches[0]) or revision(matches[0]) != body.get("revision"):
            raise ValueError("名单已变化或该规则不可编辑，请刷新后核对")
        original = matches[0]
        if method == "DELETE":
            result = write(old_ip, remove=True)
            if same_ip(result, old_ip):
                raise ExternalServiceError("设备回读仍存在该名单条目")
            return result

    ip, minutes, description = destination(body, list_type)
    moved = original is not None and original["ip"] != ip
    if list_type == "blacklist" and (original is None or moved) and any(row["ip"] == ip for row in rows):
        raise ValueError("设备黑名单已有此 IP（源地址或目的地址），未重复下发")
    if (original is None or moved) and same_ip(rows, ip):
        raise ValueError("设备目标名单已包含该方向的地址，请刷新后核对")
    if list_type == "whitelist" and original:
        if not moved:
            return rows
        if original["description"] or not original["permanent"]:
            raise ValueError("该白名单包含设备专有的备注或有效期，请在设备上修改以保留原属性")

    result = write(ip, minutes=minutes, description=description)
    matches = same_ip(result, ip)
    if len(matches) != 1 or not editable(matches[0]):
        raise ExternalServiceError("设备未回读到唯一的目标名单条目")
    entry = matches[0]
    if list_type == "blacklist" and (entry["description"] != description or
            entry["age_time"] != ("Permanent" if minutes is None else str(minutes))):
        raise ExternalServiceError("设备回读的时长或备注与提交内容不符，请刷新核对")
    if not moved:
        return result

    still_original = same_ip(result, original["ip"])
    if len(still_original) != 1 or revision(still_original[0]) != revision(original):
        raise ExternalServiceError("新地址已核实，原条目已变化，请刷新核对")
    try:
        result = write(original["ip"], remove=True)
    except Exception as exc:
        raise ExternalServiceError("新地址已核实，旧地址删除结果未确认，请刷新核对") from exc
    if same_ip(result, original["ip"]) or len(same_ip(result, ip)) != 1:
        raise ExternalServiceError("设备未确认地址替换完成，请刷新核对")
    return result
