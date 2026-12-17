import pytest

from monitor.common.errors import IgnoredLog, ParseError
from monitor.parsers import get_parser
from monitor.parsers.mixed import AuditLog, decode_log
from monitor.services.syslog_audit import parse_record
from monitor.services.event_service import EventService
from monitor.sources import FileTailSource
from test_access_fleet import ADMIN, URL, setup_sources


ATTACK = ('%%01ATK/4/FIREWALLATCK(l): 攻击类型="Trace route attack", 协议="ICMP", '
          '攻击地址="198.51.100.8->192.0.2.2", 攻击开始时间=2026/12/16 15:54:54 , '
          '攻击报文个数="500", 动作="discard", 日志ID=2877, 安全级别="high"')
LOGIN = ('%%01SSLVPN/6/USERLOGINSUCC: User Name=demo, Virtual IP=10.0.1.8, Client IP=192.0.2.51')
DENY = '%%01SECLOG/4/PACKET_DENY: SourceIP=198.51.100.1, DestinationIP=192.0.2.2'
NAT = ('%%10 VsysId:1 nat/6/NAT_IPV4_MAT: SrcIPAddr(5)=203.0.113.8;'
       'DstIPAddr(5)=192.0.2.1;Event(1048)=(8)Session created;')


@pytest.mark.parametrize("name", ["huawei_waf", "huawei_ips"])
def test_firewall(name):
    parser = get_parser(name)
    for charset in ("utf8", "gb18030"):
        e = parser.parse(decode_log(ATTACK.encode(charset)), "device")
        assert (e.src_ip, e.dst_ip, e.category) == ("198.51.100.8", "192.0.2.2", "Trace route attack")
        assert e.occurred_at.isoformat() == "2026-12-16T07:54:54+00:00"
        assert e.attributes["packet_count"] == 500 and e.attributes["action"] == "discard"
    with pytest.raises(ParseError):
        parser.parse(ATTACK.replace("192.0.2.2", "999.0.0.1"), "device")


def test_many_sources_observe_only(tmp_path):
    db, _, _, _ = setup_sources(tmp_path)
    addresses = "; ".join(f"198.51.100.{i}:1234->192.0.2.2:80" for i in range(1, 16))
    event = get_parser("huawei_waf").parse(ATTACK.replace("198.51.100.8->192.0.2.2", addresses), "manual")
    assert len(event.attributes["address_pairs"]) == 15
    service = EventService(db, {"defaults": {}})
    assert service.submit(event).rule_id == "aggregate-attack"
    assert service.submit(event) is None
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_outbox").fetchone()[0] == 0


@pytest.mark.parametrize("name,line,kind", [
    ("huawei_waf", "%%01POLICY/6/POLICYPERMIT: access", "permit"),
    ("huawei_ips", DENY, "deny"),
    ("huawei_waf", "%%01SHELL/5/CMDRECORD: IPS/4/DETECT SrcIp=192.0.2.2", "admin"),
    ("huawei_waf", LOGIN, "vpn_login"),
    ("huawei_ips", "%%01SECLOG/6/SESSION_TEARDOWN: closed", "session"),
    ("h3c_security", "router-h3c startup", "other"),
    ("h3c_security", NAT, "session"),
    ("h3c_waf", NAT.replace("Event(1048)", "Type(1048)"), "session"),
    ("h3c_security", "%%10FILTER/6/FILTER: SrcIPAddr(5)=203.0.113.8;DstIPAddr(5)=192.0.2.1;Event(5)=Deny;", "deny"),
    ("topsec_waf", "recorder='access' action='allow' sip='192.0.2.2' msg='normal'", "permit"),
    ("dptech_waf", "%%WAF/AUDIT url:/login", "web_access"),
    ("cef_security", "CEF:0|Vendor|FW|1|2|Traffic|3|src=192.0.2.1 act=deny", "deny"),
    ("sangfor_ngaf", "Sangfor type=session src=192.0.2.1 action=allow", "permit"),
    ("hillstone_ngfw", "Hillstone log_type=traffic src=192.0.2.1 action=drop", "deny"),
    ("qianxin_ngfw", "legendsec event=login src=192.0.2.1", "authentication"),
    ("nsfocus_waf", "nsfocus type=access src=192.0.2.1 action=permit", "permit"),
    ("venustech_utm", "venustech type=system src=192.0.2.1", "system"),
])
def test_audit_classes(name, line, kind):
    with pytest.raises(AuditLog) as error:
        get_parser(name).parse(line, "sample")
    assert error.value.kind == kind


def test_cross_family_and_explicit_threats():
    fields = "event:alert;source-ip:192.0.2.1;destination-ip:192.0.2.2;"
    ips = get_parser("dptech_ips")
    assert ips.parse("%%WAF/WEBATTACK "+fields+"att_level1:XSS;", "test").source == "DPTECH_IPS"
    waf = get_parser("dptech_waf")
    assert waf.parse("log-type:attack-protect;"+fields+"attack-name:Example;", "test").category == "Example"
    assert get_parser("qianxin_waf").parse("Qianxin type=traffic src=192.0.2.1 signature=XSS action=allow", "test").category == "XSS"


def test_sample_then_commit(tmp_path):
    db, client, settings, path = setup_sources(tmp_path)
    path.write_bytes((ATTACK+"\n"+DENY+"\n"+LOGIN+"\n").encode("gb18030"))
    quality = client.get(URL+"/quality?id=manual", headers=ADMIN).json["data"]["manual"]
    assert quality["audit"] == {"deny": 1, "vpn_login": 1} and quality["parsed_count"] == 1
    with db.connect() as conn:
        assert not conn.execute("SELECT * FROM vpn_sessions").fetchone()
    for device, file in [("manual", path), ("fixed", path.parent.parent / "192.0.2.20" / "input.log")]:
        file.parent.mkdir(exist_ok=True)
        if device == "fixed":
            file.write_text(LOGIN+"\n")
        src = FileTailSource(db, device, str(file))
        rows = list(src.poll(20))
        bucket = {}
        for record in rows:
            try:
                parse_record(get_parser("huawei_waf"), record, device, bucket, db, None, settings, {})
            except IgnoredLog:
                continue
        cp = rows[-1].checkpoint
        cp["audit_counts"] = bucket
        src.commit(cp)
        src.commit(cp)
    with db.connect() as conn:
        assert [r[0] for r in conn.execute("SELECT device_id FROM vpn_sessions")] == ["manual"]
        assert not conn.execute("SELECT * FROM action_outbox").fetchone()
    fleet = client.get(URL+"/fleet", headers=ADMIN).json["data"]
    assert fleet["parser_labels"]["huawei_waf"] == "华为防火墙综合解析器"
    part = next(i for i in fleet["items"] if i["id"] == "manual")
    assert {r["kind"]: r["lines"] for r in part["audit"]} == {"deny": 1, "vpn_login": 1}
