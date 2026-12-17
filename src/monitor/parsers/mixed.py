"""Discriminate mixed firewall Syslog records before any policy evaluation."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from monitor.common.errors import IgnoredLog, ParseError
from monitor.domain.models import SecurityEvent
from .base import valid_ip
from .vendor_time import syslog_time


class AuditLog(IgnoredLog):
    """A recognized non-attack record, never submitted to EventService."""
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def decode_log(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gb18030", errors="replace")


HUAWEI_TYPES = {
    "POLICYPERMIT": "permit", "POLICYDENY": "deny", "PACKET_DENY": "deny",
    "SESSION_TEARDOWN": "session", "SESSION_BUILD": "session",
    "SESSION_SETUP": "session", "SESSION_CREATE": "session", "SESSION_AGING": "session", "STREAM": "session",
    "USERLOGINSUCC": "vpn_login", "USERLOGOUT": "vpn_logout", "USERLOGINFAIL": "vpn_failure",
    "USER_ACCESSRESULT": "authentication", "CMDRECORD": "admin", "DISPLAY_CMDRECORD": "admin",
    "SUPPRESS_LOG": "system",
}
HW_TAG = re.compile(r'(?:^|\s)%%(?:\d{1,2})?([A-Z0-9_]+)/\d/([A-Z0-9_]+)\b', re.I)
HW_ATTACK = re.compile(r'(?:^|\s)(?:%%(?:\d{1,2})?)?ATK/\d/FIREWALLAT(?:C|TAC)K\b', re.I)
HW_PAIR = re.compile(r'(?:^|[:,，])\s*([\w \-]{1,40})\s*=\s*(?:"([^"]{0,8192})"|([^,，\r\n]{1,300}))')


def huawei_attack(line, device_id, source):
    fields = {k.strip().casefold(): (a or b).strip() for k, a, b in HW_PAIR.findall(line)}
    def field(*names):
        return next((fields[name] for name in names if fields.get(name)), "")
    address = field("攻击地址", "attack address", "attackaddress", "attack ip")
    pairs = []
    def endpoint(text):
        value = text.strip()
        match = re.fullmatch(r"(?:\[([a-fA-F0-9:.]+)\]|([0-9.]+)):(\d{1,5})", value)
        if match:
            if int(match[3]) > 65535:
                raise ParseError("invalid Huawei ATK port")
            value = match[1] or match[2]
        return valid_ip(value)
    if address:
        for part in re.split("[;；]", address):
            if not part.strip():
                continue
            left, arrow, right = part.partition("->")
            if not arrow or len(pairs) >= 128:
                raise ParseError("invalid Huawei ATK address list")
            pairs.append((endpoint(left), endpoint(right)))
        if not pairs:
            raise ParseError("empty Huawei ATK address list")
        src, dst = pairs[0]
    else:
        src, dst = field("源地址", "sourceip", "srcip", "source ip"), field("目的地址", "destinationip", "dstip", "destination ip")
    category = field("攻击类型", "attack type", "attacktype")
    if not src or not dst or not category:
        raise ParseError("Huawei ATK requires an attack type and an address pair")
    when = syslog_time(line)
    start = field("攻击开始时间", "attack start time")
    if start:
        try:
            when = datetime.strptime(start, "%Y/%m/%d %H:%M:%S").replace(
                tzinfo=timezone(timedelta(hours=8))).astimezone(timezone.utc)
        except ValueError:
            pass
    level = field("安全级别", "severity", "security level").casefold()
    count = field("攻击报文个数", "attack packets", "packet count")
    return SecurityEvent(
        source=source, device_id=device_id, event_type="attack", occurred_at=when,
        src_ip=valid_ip(src), dst_ip=valid_ip(dst), category=category[:200],
        vendor_category=category[:200], raw_line=line.rstrip(),
        severity=level if level in {"low", "medium", "high", "critical"} else "high",
        attributes={"vendor": "Huawei", "device_type": "Firewall", "format": "ATK/FIREWALLATCK",
                    "protocol": field("协议", "protocol")[:32], "action": field("动作", "action")[:64],
                    "address_pairs": pairs, "multiple_sources": len({a for a, _ in pairs}) > 1,
                    "signature": category[:200], "log_id": field("日志id", "log id")[:64],
                    "packet_count": int(count) if re.fullmatch(r"[0-9]{1,15}", count) else None})


def classify_huawei(line):
    tag = HW_TAG.search(line[:512])
    if tag:
        module, code = (s.upper() for s in tag.groups())
        if module == "ATK" and code in ("FIREWALLATCK", "FIREWALLATTACK"):
            return "attack"
        if module in {"POLICY", "SECLOG", "SECIF", "SHELL", "CM", "INFO", "SSLVPN"}:
            kind = HUAWEI_TYPES.get(code, "other")
            if kind.startswith("vpn_") and module != "SSLVPN":
                kind = "authentication"
            raise AuditLog(kind)
        if (module, code) not in {("IPS", "DETECT"), ("ASSOC", "ATTACK")}:
            raise AuditLog("other")
    elif HW_ATTACK.search(line[:512]):
        return "attack"
    return None


def audit_action(action, category, explicit=False):
    """An ACL disposition alone does not establish a threat."""
    if explicit:
        return
    action = action.strip().casefold()
    category = (category or "").strip().casefold()
    if action in {"session", "traffic", "connection"} and not category:
        raise AuditLog("session")
    if category in {"system", "heartbeat", "health", "status"}:
        raise AuditLog("system")
    if category in {"login", "logout", "authentication", "admin", "configuration", "config"}:
        raise AuditLog("authentication" if category in {"login","logout","authentication"} else "admin")
    if category in {"session", "traffic", "connection", "flow", "access", "policy", "acl",
                    "normal access", "traffic log", "connection allowed", "connection denied",
                    "policy permit", "policy deny", "session end", "session start", "network session",
                    "firewall", "filter", "network traffic", "permit", "deny", "allow", "accept",
                    "block", "blocked", "drop", "reject", "pass", "forward", "normal", "close", ""}:
        if action in {"deny","drop","block","blocked","reject","discard"} or category in {"deny","drop","block","blocked","reject"}:
            raise AuditLog("deny")
        if action in {"permit","allow","accept","pass","forward","normal"} or category in {"allow","permit","accept","pass","forward"}:
            raise AuditLog("permit")
        raise AuditLog("session" if category else "other")


class MixedParser:
    def __init__(self, name, parser):
        self.name, self.parser, self.source = name, parser, parser.source

    def parse(self, line, device_id):
        name = self.name
        if name in {"huawei_waf", "huawei_ips"}:
            if classify_huawei(line) == "attack":
                return huawei_attack(line, device_id, self.source)
            if name == "huawei_ips" and "ASSOC/4/ATTACK" in line.upper():
                from .huawei_waf import HuaweiWafParser
                event = HuaweiWafParser().parse(line, device_id)
                event.source = self.source
                return event
        elif name in {"dptech_ips", "dptech_waf"}:
            head = line[:512].lower()
            if "%%waf/audit" in head or ("log-type:audit" in head and "%%waf/webattack" not in head):
                raise AuditLog("web_access")
            if "%%waf/webattack" in head or "log-type:basic-attack" in head:
                from .dptech_waf import DPTechWafParser
                if name == "dptech_ips" and "%%waf/webattack" not in head:
                    return self.parser.parse(line, device_id)
                event = DPTechWafParser().parse(line, device_id)
            elif "log-type:url_class" in head or "log-type:attack-protect" in head:
                from .dptech_ips import DPTechIpsParser
                try:
                    event = DPTechIpsParser().parse(line, device_id)
                except IgnoredLog:
                    if "log-type:url_class" in head:
                        raise AuditLog("url_access") from None
                    raise
            else:
                return self.parser.parse(line, device_id)
            event.source = self.source
            return event
        elif name in {"h3c_waf", "h3c_security"}:
            if "H3CWAF:" in line[:300].upper():
                from .h3c_waf import H3cWafParser
                event = H3cWafParser().parse(line, device_id)
                audit_action("", event.category)
                event.source = self.source
                return event
            if "%%" in line[:256]:
                from .vendor_security import _h3c_value, VendorSecurityParser
                kind = _h3c_value(line, "Type") or ""
                action = _h3c_value(line, "Event") or _h3c_value(line, "Action") or ""
                if any(re.fullmatch(r"(?:\(\d+\))?Session", value, re.I) for value in (kind, action)):
                    raise AuditLog("session")
                if re.search(r"\b(?:NAT|SESSION)/\d/", line[:256], re.I) and not kind:
                    raise AuditLog("session")
                if "FILTER/" in line[:256].upper() or kind.upper() == "ACL":
                    audit_action(action, "acl")
                if not kind and action:
                    audit_action(re.sub(r"^\(\d+\)", "", action), re.sub(r"^\(\d+\)", "", action))
                if not kind and not action:
                    raise AuditLog("other")
                if name == "h3c_waf":
                    return VendorSecurityParser(self.source, "H3C", ("%%",)).parse(line, device_id)
            elif not re.search(r"(?:CEF:|SrcIPAddr\(|\b(?:src|srcip|sip|source-ip|client_ip)\s*[=:])", line, re.I):
                raise AuditLog("other")
        elif name == "topsec_waf":
            head = line[:1200]
            fields = dict(re.findall(r"""(?:^|[\s,;])([a-z_]+)=["']?([a-z0-9_-]+)""", head.casefold().split("msg=",1)[0]))
            recorder = fields.get("recorder", "")
            if recorder in ("system", "admin", "operate", "operation", "config", "auth"):
                raise AuditLog("admin" if recorder != "auth" else "authentication")
            if recorder in ("access", "traffic", "session", "policy", "flow", "audit"):
                audit_action(fields.get("action", ""), recorder if recorder != "audit" else "access")
            if recorder in ("attack", "thrint") and "msg=" not in line:
                raise ParseError("Topsec attack missing msg")
            if "msg=" not in line and recorder not in {"attack", "thrint"}:
                raise AuditLog("other")
        return self.parser.parse(line, device_id)
