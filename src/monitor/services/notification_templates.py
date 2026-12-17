"""Plain-text templates for notification producers and the Web preview."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone


PREFIX = "notification_template:"
PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")
CHINA_TIME = timezone(timedelta(hours=8))

ASSET = "【资源名称】{{name}}\n【资源类型】{{asset_type}}\n【IP地址】{{ip}}\n{{asset_details}}"
PROBES = "【探测结果】\n{{probe_results}}\n【判定条件】{{condition}}\n【剧本】{{playbook}}"
EVENT = ("【事件级别】{{severity_label}}\n【策略判定】{{decision_label}}\n【事件时间】{{occurred_at}}（北京时间）\n\n"
         "【日志来源】{{source}}\n【采集设备】{{device_id}}\n【事件分类】{{category}}\n"
         "【源IP】{{src_ip}}\n【源IP归属地】{{location}}\n【目的IP】{{dst_ip}}\n【通知原因】{{reason}}")
TEMPLATES = {
    "security_event": ("安全事件", "Monitor 3.0｜安全事件通知\n\n" + EVENT),
    "security_alert": ("安全告警", "Monitor 3.0｜安全告警通知\n\n" + EVENT),
    "asset_offline": ("资产掉线", "Monitor 3.0｜{{asset_type}}离线告警\n\n" + ASSET +
                      "\n【故障开始】{{offline_at}}\n【告警时间】{{alert_at}}（北京时间）\n\n" + PROBES),
    "asset_online": ("资产首次上线", "Monitor 3.0｜{{asset_type}}上线通知\n\n" + ASSET +
                     "\n【上线时间】{{checked_at}}（北京时间）\n\n" + PROBES),
    "asset_recovered": ("资产恢复", "Monitor 3.0｜{{asset_type}}恢复通知\n\n" + ASSET +
                        "\n【故障开始】{{offline_at}}\n【告警时间】{{alert_at}}\n【恢复时间】{{checked_at}}（北京时间）"
                        "\n【持续时间】{{duration}}\n\n" + PROBES),
    "offline_duration": ("持续离线提醒", "Monitor 3.0｜持续离线提醒\n\n【资源名称】{{name}}\n【IP地址】{{ip}}"
                         "\n【确认离线时间】{{offline_at}}（北京时间）\n【提醒条件】{{condition}}"
                         "\n【备忘】{{note}}"),
    "offline_daily": ("每日离线提醒", "Monitor 3.0｜每日离线提醒\n\n【工作空间】{{workspace}}"
                      "\n【检查时间】{{daily_time}}（北京时间）\n【仍离线】{{count}} 台\n\n【离线资产清单】\n{{assets}}"),
    "vmware_recovery": ("VMware 自动恢复结果", "Monitor 3.0｜VMware 恢复与配置通知\n\n【执行结果】{{result}}"
                        "\n【执行时间】{{time}}（北京时间）\n\n【资源名称】{{name}}\n【IP地址】{{ip}}\n【剧本】{{playbook}}"),
    "firewall_action": ("防火墙处置结果", "Monitor 3.0｜防火墙处置通知\n\n【执行结果】{{result}}"
                        "\n【执行时间】{{time}}（北京时间）\n\n【处置IP】{{ip}}\n【事件分类】{{category}}"),
    "backup_failure": ("备份或恢复演练失败", "Monitor 3.0｜备份或恢复演练告警\n\n【执行结果】失败"
                       "\n【告警时间】{{time}}（北京时间）\n\n【失败阶段】{{phase}}\n【错误详情】{{error}}\n【查看位置】安全数据"),
    "channel_test": ("通知渠道测试", "Monitor 3.0｜通知渠道测试\n\n【通知渠道】{{channel}}"
                     "\n【测试时间】{{time}}（北京时间）\n【测试结果】收到此消息即表示渠道可用。"),
    "vpn_duplicate": ("VPN 重复登录告警", "Monitor 3.0｜VPN 重复登录告警\n\n【登录账号】{{username}}"
                      "\n【登录时间】{{time}}（北京时间）\n【告警原因】{{reason}}\n\n"
                      "【原会话】\n{{old_session}}\n\n【新会话】\n{{new_session}}"),
}
SEVERITY_LABELS = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
DECISION_LABELS = {"IGNORE": "忽略", "OBSERVE": "观察", "NOTIFY": "通知",
                   "MANUAL_REVIEW": "待人工研判", "BLOCK": "封禁判定"}
EXAMPLES = {
    "name": ("资源名称", "数据服务虚拟机"), "asset_type": ("资源类型", "虚拟机"),
    "ip": ("资源或处置 IP", "192.0.2.10"), "site": ("机房名称", "示例机房"),
    "physical_host_ip": ("归属物理机 IP", "192.0.2.20"), "mac_address": ("MAC 地址", "02:00:00:00:00:01"),
    "asset_details": ("宿主机、MAC 和机房（按配置显示）", "【所属机房】示例机房"),
    "offline_at": ("故障开始或确认离线时间", "2026-12-04 08:00:00"),
    "alert_at": ("确认告警时间", "2026-12-04 08:30:00"),
    "checked_at": ("本轮检测时间", "2026-12-04 08:39:12"),
    "duration": ("故障持续时间", "39分12秒"),
    "probe_results": ("本轮实际执行的探测结果", "ICMP / Ping：失败，丢包率 100%\nTCP 443：成功"),
    "condition": ("上线、离线或恢复判定条件", "连续2轮至少一项探测成功"),
    "playbook": ("命中剧本的通知说明", "资产上线通知"),
    "source": ("日志来源", "TOPSEC_WAF"), "device_id": ("采集设备 ID", "waf-01"),
    "category": ("事件分类", "业务风险"), "severity": ("事件级别", "high"),
    "decision": ("策略判定", "BLOCK"), "src_ip": ("源 IP", "203.0.113.20"),
    "dst_ip": ("目的 IP", "192.0.2.10"), "reason": ("通知原因", "高危事件进入研判、封禁判定或策略通知"),
    "occurred_at": ("事件发生时间（北京时间）", "2026-12-04 03:55:57"),
    "received_at": ("日志接收时间（北京时间）", "2026-12-04 03:55:58"),
    "location": ("源 IP 归属地", "中国/四川/成都"),
    "hours": ("提醒阈值（小时）", "6"), "note": ("离线提醒备忘", "请确认虚拟机状态"),
    "workspace": ("工作空间", "default"), "daily_time": ("每日提醒时间", "09:00"),
    "count": ("仍离线数量", "2"), "assets": ("仍离线资产清单", "示例名称 · 192.0.2.11\n示例名称 · 192.0.2.12"),
    "result": ("处置结果", "已接受软重启命令"), "time": ("消息相关时间（北京时间）", "2026-12-04 08:39:12"),
    "phase": ("失败阶段", "校验备份数据库"), "error": ("错误摘要", "校验超时"),
    "channel": ("通知渠道名称", "企业微信机器人"),
    "severity_label": ("事件级别（中文）", "高危"),
    "decision_label": ("策略判定（中文）", "封禁判定"),
    "username": ("VPN 登录账号", "vpn-user"),
    "old_session": ("原 VPN 会话", "公网IP：203.0.113.20\n虚拟IP：192.0.2.10\n归属地：中国/四川"),
    "new_session": ("新 VPN 会话", "公网IP：203.0.113.21\n虚拟IP：192.0.2.11\n归属地：中国/北京"),
}
EXTRA_FIELDS = {
    "security_event": ("received_at", "severity", "decision"),
    "security_alert": ("received_at", "severity", "decision"),
    "offline_duration": ("hours",),
    **{kind: ("site", "physical_host_ip", "mac_address", "checked_at") for kind in
       ("asset_offline", "asset_online", "asset_recovered")},
}


def readable_time(value):
    if not value:
        return "--"
    try:
        parsed = value if isinstance(value, datetime) else datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return str(value)
    return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(CHINA_TIME).strftime("%Y-%m-%d %H:%M:%S")


def fields(kind):
    return list(dict.fromkeys(PLACEHOLDER.findall(TEMPLATES[kind][1]) + list(EXTRA_FIELDS.get(kind, ()))))


def validate_template(kind, template):
    if not isinstance(template, str) or not template.strip() or len(template.encode("utf-8")) > 1800:
        raise ValueError("模板需填写正文，且不得超过 1800 字节")
    unknown = set(PLACEHOLDER.findall(template)) - set(fields(kind))
    if unknown:
        raise ValueError("该模板不支持字段：" + "、".join(sorted(unknown)))
    literals = PLACEHOLDER.sub("", template)
    if "{{" in literals or "}}" in literals:
        raise ValueError("变量格式应为 {{字段名}}")
    return template.strip()


def render(kind, values, template=None):
    values = dict(values)
    if kind in {"security_event", "security_alert"}:
        severity = str(values.get("severity") or "--")
        decision = str(values.get("decision") or "--")
        values["severity_label"] = SEVERITY_LABELS.get(severity.lower(), severity)
        values["decision_label"] = DECISION_LABELS.get(decision.upper(), decision)
    text = PLACEHOLDER.sub(
        lambda match: str(values.get(match[1], "--")) if values.get(match[1]) is not None else "--",
        TEMPLATES[kind][1] if template is None else template,
    ).strip()
    if template is None or template == TEMPLATES[kind][1]:
        text = re.sub(r"\n{3,}", "\n\n", text)
    if not text and template is not None:
        return render(kind, values)
    encoded = text.encode("utf-8")
    if len(encoded) > 1920:
        return encoded[:1870].decode("utf-8", errors="ignore").rstrip() + "\n…（消息已截断）"
    return text


def payload(kind, values):
    return {"template_kind": kind, "template_values": values, "content": render(kind, values)}


def configured_template(conn, kind):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name=?", (PREFIX + kind,)).fetchone()
    if row:
        try:
            return validate_template(kind, json.loads(row[0]))
        except ValueError:
            pass
    return None


def render_delivery(db, message):
    kind, values = message.get("template_kind"), message.get("template_values")
    if kind not in TEMPLATES or not isinstance(values, dict):
        return message.get("content")
    with db.connect() as conn:
        return render(kind, values, configured_template(conn, kind))


def view_template(conn, kind):
    label, default = TEMPLATES[kind]
    custom = configured_template(conn, kind)
    return {
        "kind": kind, "name": label, "text": custom or default, "default": default, "custom": custom is not None,
        "variables": [{"name": field, "label": EXAMPLES[field][0]} for field in fields(kind)],
    }


def preview(kind, template):
    values = {field: EXAMPLES[field][1] for field in fields(kind)}
    if kind == "asset_offline":
        values.update(condition="连续30分钟所有已配置探测均失败", probe_results="ICMP / Ping：失败\nTCP 443：失败")
    if kind == "offline_duration":
        values["condition"] = "持续离线至少 6 小时，本轮仍未恢复"
    if kind == "firewall_action":
        values["result"] = "封禁成功（已回读确认）"
    return render(kind, values, template)
