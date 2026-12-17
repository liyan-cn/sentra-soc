"""Typed conditions shared by live log processing and read-only replay."""

from __future__ import annotations

import ipaddress
import math
import re
from datetime import datetime

from monitor.common.errors import ConfigError


LOG_TRIGGERS = {"event_block", "event_received", "alert_created", "review_created", "whitelist_alert_created", "internal_whitelist_alert"}
OPERATORS = {
    "text": ("eq", "in", "contains", "starts_with", "exists"),
    "ip": ("eq", "in", "cidr", "exists"),
    "number": ("eq", "in", "gte", "lte", "exists"),
    "time": ("eq", "gte", "lte", "exists"),
    "attribute": ("eq", "in", "contains", "starts_with", "cidr", "gte", "lte", "exists"),
}
FIELDS = {
    "id": ("事件 ID", "text", "event-id"),
    "source": ("日志来源 / 解析器", "text", "TOPSEC_WAF"),
    "device_id": ("采集设备 ID", "text", "waf-01"),
    "event_type": ("事件类型", "text", "attack"),
    "category": ("事件分类", "text", "漏洞利用"),
    "vendor_category": ("设备原始分类", "text", "WEB攻击"),
    "severity": ("事件级别", "text", "high"),
    "src_ip": ("源 IP", "ip", "203.0.113.10"),
    "dst_ip": ("目的 IP", "ip", "192.0.2.10"),
    "occurred_at": ("事件发生时间", "time", "2026-12-03T00:00:00+08:00"),
    "received_at": ("采集接收时间", "time", "2026-12-03T00:00:00+08:00"),
    "decision": ("策略判定", "text", "MANUAL_REVIEW"),
    "rule_id": ("策略规则 ID", "text", "TOPSEC_WAF"),
    "window_count": ("窗口内命中次数", "number", 30),
    "location": ("源 IP 归属地", "text", "中国/四川/成都"),
    "location_city": ("源 IP 城市", "text", "成都"),
    "geo_status": ("归属地状态", "text", "known"),
    "threat_tags": ("威胁情报标签", "text", "scanner"),
    "threat_confidence": ("威胁情报置信度", "number", 70),
    "attributes.vendor": ("日志厂商", "attribute", "H3C"),
    "attributes.format": ("日志格式", "attribute", "CEF"),
    "attributes.action": ("设备原始处置", "attribute", "deny"),
    "attributes.signature": ("攻击签名", "attribute", "example-signature"),
    "attributes.vulnerability_id": ("漏洞编号", "attribute", "CVE-2024-0001"),
    "attributes.threat_type": ("设备威胁类型", "attribute", "扫描"),
    "attributes.severity_id": ("设备原始级别", "attribute", 7),
    "attributes.time_validation.status": ("设备日志时间校验", "attribute", "consistent"),
    "attributes.time_validation.offset_from_received_seconds": ("事件时间与采集时间偏差（秒）", "attribute", 300),
    "attributes.*": ("自定义解析字段（需填写实际路径）", "attribute", "example"),
}
ATTRIBUTE_PATH = re.compile(r"attributes(?:\.[a-zA-Z0-9_:-]{1,64}){1,6}\Z")
OPERATOR_LABELS = {
    "eq": "等于", "in": "是列表中任一值", "contains": "包含", "starts_with": "以此开头",
    "cidr": "属于 IP 网段", "gte": "大于等于 / 不早于", "lte": "小于等于 / 不晚于", "exists": "是否存在",
}


def catalog():
    return {
        "triggers": sorted(LOG_TRIGGERS),
        "fields": [{"field": key, "label": label, "kind": kind, "example": example,
                    "operators": OPERATORS[kind]} for key, (label, kind, example) in FIELDS.items()],
        "operators": OPERATOR_LABELS,
    }


def number(value):
    return type(value) is int or type(value) is float and math.isfinite(value)


def instant(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timezone required")
    return parsed


def validate_filters(filters):
    if not isinstance(filters, list) or not 1 <= len(filters) <= 24:
        raise ConfigError("日志字段条件须为 1 至 24 项")
    for index, item in enumerate(filters, 1):
        try:
            if not isinstance(item, dict) or set(item) != {"field", "op", "value"}:
                raise ValueError("须填写 field、op 和 value")
            field, op, value = item["field"], item["op"], item["value"]
            if not isinstance(field, str) or field == "attributes.*":
                raise ValueError("请填写实际字段名")
            if field in FIELDS:
                kind = FIELDS[field][1]
            elif ATTRIBUTE_PATH.fullmatch(field):
                kind = "attribute"
            else:
                raise ValueError(f"未知字段 {field}")
            if op not in OPERATORS[kind]:
                raise ValueError("字段不支持该运算符")
            choices = value if op == "in" else [value]
            if not isinstance(choices, list) or not 1 <= len(choices) <= 50:
                raise ValueError("列表须包含 1 至 50 项")
            for choice in choices:
                if op == "exists" and type(choice) is bool:
                    continue
                if op == "exists":
                    raise ValueError("存在判断须填写 true 或 false")
                if isinstance(choice, str) and choice.strip() and len(choice) <= 512:
                    if kind == "time":
                        instant(choice)
                    elif op == "cidr":
                        ipaddress.ip_network(choice, strict=False)
                    elif kind == "ip":
                        ipaddress.ip_address(choice)
                    elif kind == "number" or op in {"gte", "lte"}:
                        raise ValueError("数值比较须填写数字")
                    continue
                if (kind in {"number", "attribute"} and op in {"eq", "in", "gte", "lte"} and number(choice)
                        or kind == "attribute" and op in {"eq", "in"} and type(choice) is bool):
                    continue
                raise ValueError("条件值类型不正确或长度超限")
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"第 {index} 条日志条件无效（{exc}）") from exc


def field_value(event, context, field):
    if field.startswith("attributes."):
        value = event.attributes
        for part in field.split(".")[1:]:
            value = value.get(part) if isinstance(value, dict) else None
        return value
    if field == "location_city":
        return context.location.rsplit("/", 1)[-1] if context.geo_status == "known" else None
    if field in {"decision", "rule_id", "window_count", "location", "geo_status", "threat_tags", "threat_confidence"}:
        return getattr(context, field)
    return getattr(event, field)


def compare(actual, expected, op):
    try:
        if op == "cidr":
            return ipaddress.ip_address(actual) in ipaddress.ip_network(expected, strict=False)
        if isinstance(actual, datetime):
            expected = instant(expected)
        if op == "contains":
            return isinstance(actual, str) and expected.casefold() in actual.casefold()
        if op == "starts_with":
            return isinstance(actual, str) and actual.casefold().startswith(expected.casefold())
        if op in {"gte", "lte"}:
            if not (isinstance(actual, datetime) or number(actual) and number(expected)):
                return False
            return actual >= expected if op == "gte" else actual <= expected
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.casefold() == expected.casefold()
        return (type(actual) is type(expected) or number(actual) and number(expected)) and actual == expected
    except (TypeError, ValueError):
        return False


def matches_filter(item, event, context):
    field, op, expected = item["field"], item["op"], item["value"]
    actual = field_value(event, context, field)
    if op == "exists":
        return (actual is not None and actual != "" and actual != [] and actual != {} and actual != ()) == expected
    if actual is None or isinstance(actual, dict):
        return False
    candidates = actual if isinstance(actual, (list, tuple)) else [actual]
    if op == "in":
        return any(compare(value, choice, "eq") for value in candidates for choice in expected)
    if op == "eq" and field in {"src_ip", "dst_ip"}:
        return compare(actual, expected, "cidr")
    return any(compare(value, expected, op) for value in candidates)
