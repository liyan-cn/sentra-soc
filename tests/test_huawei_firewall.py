import pytest

from monitor.common.errors import ExternalServiceError
from monitor.infrastructure.firewall import HuaweiFirewallClient


class StubFirewall(HuaweiFirewallClient):
    def __init__(self, outputs):
        super().__init__({}, "secret")
        self.outputs = outputs
        self.commands = None
    def _commands(self, commands):
        self.commands = commands
        return self.outputs


SOURCE = "Current Total Number : 1\n8.8.8.8 / any (src) / any Manual 2026-08-04 22:34:23 Permanent 0"
DESTINATION = SOURCE.replace("(src)", "(dst)")


@pytest.mark.parametrize("kind", ["blacklist", "whitelist"])
def test_manual_direction_uses_exact_device_keyword(kind):
    client = StubFirewall([DESTINATION])
    assert client.write_list_item(kind, "8.8.8.8", direction="dst")[0]["direction"] == "dst"
    assert client.commands[1] == f"firewall {kind} item destination-ip 8.8.8.8"
    client.outputs = [SOURCE]
    client.write_list_item(kind, "8.8.8.8", direction="dst", remove=True)
    assert client.commands[1] == f"undo firewall {kind} item destination-ip 8.8.8.8"
    client.write_list_item(kind, "8.8.8.8")
    assert client.commands[1] == f"firewall {kind} item source-ip 8.8.8.8"
    with pytest.raises(ValueError):
        client.write_list_item(kind, "8.8.8.8", direction="all")


def test_block_does_not_treat_command_echo_as_confirmation():
    client = StubFirewall(["> sys", "> firewall blacklist item source-ip 8.8.8.8", "> display\nTotal: 0"])
    with pytest.raises(ExternalServiceError, match="did not confirm"):
        client.block("8.8.8.8", 10, "scanner")


def test_block_uses_only_query_output_and_sanitizes_description():
    client = StubFirewall(["> sys", "> command accepted", SOURCE])
    client.block("8.8.8.8", 10, "scan; quit\nreboot")
    assert client.commands[1].endswith("description scan__quit_reboot")


def test_unblock_requires_query_to_confirm_address_is_absent():
    still_present = StubFirewall(["> sys", "> undo accepted", SOURCE])
    with pytest.raises(ExternalServiceError, match="did not confirm unblocked"):
        still_present.unblock("8.8.8.8")
    removed = StubFirewall(["> sys", "> undo accepted", "Total: 0"])
    removed.unblock("8.8.8.8")


@pytest.mark.parametrize("snapshot", [DESTINATION, SOURCE.replace("8.8.8.8", "1.1.1.1") + " note 8.8.8.8"])
def test_verify_source_rule_ignores_destination_and_description(snapshot):
    client = StubFirewall(["sys", "ok", snapshot])
    client.unblock("8.8.8.8")
    with pytest.raises(ExternalServiceError, match="did not confirm blocked"):
        client.block("8.8.8.8", 10, "test")


@pytest.mark.parametrize("snapshot", ["", "No entries", "Total: 3\n", DESTINATION.replace(": 1", ": 2")])
def test_unblock_and_sync_reject_incomplete_reads(snapshot):
    with pytest.raises(ExternalServiceError):
        StubFirewall(["sys", "ok", snapshot]).unblock("8.8.8.8")
    with pytest.raises(ExternalServiceError):
        StubFirewall([snapshot]).list_items("whitelist")


def test_firewall_rejects_invalid_ip_and_duration_before_transport():
    client = StubFirewall([])
    with pytest.raises(ValueError):
        client.block("8.8.8.8; reboot", 10, "x")
    with pytest.raises(ValueError, match="duration"):
        client.block("8.8.8.8", 0, "x")
    with pytest.raises(ValueError, match="duration"):
        client.block("8.8.8.8", 525601, "x")


def test_firewall_error_detection_avoids_description_false_positive():
    assert HuaweiFirewallClient._failed("description error_scanner accepted") is False
    assert HuaweiFirewallClient._failed("\n% Error: invalid parameter") is True
    assert HuaweiFirewallClient._failed("\n Invalid command: firewall") is True


def test_verified_device_list_needs_authoritative_total():
    client = StubFirewall(["Total:1\nUnexpected format"])
    with pytest.raises(ExternalServiceError, match="设备报告 1 条，Monitor 仅解析到 0 条"):
        client.verified_items("whitelist")
    assert StubFirewall(["Total: 0\n"]).verified_items("whitelist") == []


def test_verified_device_list_reads_current_total_number_and_rejects_partial_pages():
    header = "IP/port/protocol  Reason  Insert Time  Age Time  HitTimes  Description"
    lines = [
        f"192.0.2.{i} / any (src) / any Manual 2026-12-08 13:42:01 20 0 Monitor_manual"
        for i in range(1, 59)
    ]
    output = "\r\n".join([
        "HRP_M<FW_M>display firewall blacklist item",
        "2026-12-08 14:56:23.738 +08:00",
        " Current Total Number :         58",
        "------", header, "------", *lines[:19], "  ---- More ----",
    ])
    client = StubFirewall([output])
    with pytest.raises(ExternalServiceError, match="设备报告 58 条，Monitor 仅解析到 19 条"):
        client.verified_items("blacklist")
    client.outputs = [output + "\r\n" + "\r\n".join([*lines[19:], "------", "HRP_M<FW_M>"])]
    assert len(client.verified_items("blacklist")) == 58
    assert StubFirewall([" Current Total Number : 0\r\nHRP_M<FW_M>"]).verified_items("whitelist") == []


def test_verified_device_list_without_total_checks_every_row_and_terminal_prompt():
    header = "IP/port/protocol  Reason  Insert Time  Age Time  HitTimes  Description"
    row = "192.0.2.10 / any (src) / any Manual 2026-12-08 13:42:01 20 0 Monitor_manual"
    prompt = "\x1b[0m<USG> "
    output = "\r\n".join([header, "------", row, prompt])
    client = StubFirewall([output])
    assert client.verified_items("blacklist")[0]["ip"] == "192.0.2.10"
    client.outputs = [output.replace(row, "Info: No whitelist entries.")]
    assert client.verified_items("whitelist") == []
    client.outputs = [output.replace(row, row + "\r\n192.0.2.11 / any (src)")]
    with pytest.raises(ExternalServiceError, match="无法完整解析"):
        client.verified_items("blacklist")
    client.outputs = [output.removesuffix(prompt)]
    with pytest.raises(ExternalServiceError, match="结束提示"):
        client.verified_items("blacklist")


@pytest.mark.parametrize("prompt", ["HRP_M<USG>", "HRP_S[USG]"])
def test_verified_device_list_reads_ha_prompt_and_split_ssh_packets(monkeypatch, prompt):
    import paramiko
    from collections import deque

    header = b"IP/port/protocol  Reason  Insert Time  Age Time  HitTimes  Description\r\n"
    row = b"192.0.2.10 / any (src) / any Manual 2026-12-08 13:42:01 20 0 "
    packets = deque()
    sent = []

    class Channel:
        def send(self, data):
            sent.append(data)
            if data == "display firewall blacklist item\n":
                packets.extend([header, b"---- Mo", b"re ----"])
            elif data == " ":
                description = "测试".encode()
                packets.extend([b"\r\n" + row + description[:2], description[2:] + b"\r\n",
                                b"\x1b]0;USG\x07\x1b[0m" + prompt[:5].encode(),
                                prompt[5:].encode() + b"\x00 \r\n"])

        def recv_ready(self):
            return bool(packets)

        def recv(self, size):
            return packets.popleft()

    class SSH:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, *args, **kwargs):
            pass

        def invoke_shell(self, *, width, height):
            assert width > 80 and height > 24
            return Channel()

        def close(self):
            pass

    monkeypatch.setattr(paramiko, "SSHClient", SSH)
    firewall = HuaweiFirewallClient({"host": "192.0.2.1", "username": "test"}, "fixture")
    items = firewall.verified_items("blacklist")
    assert len(items) == 1
    assert items[0]["description"] == "测试"
    assert sent == ["display firewall blacklist item\n", " "]
