from __future__ import annotations

import base64
import codecs
import ipaddress
import re
import time
from datetime import datetime, timedelta

from monitor.common.errors import ExternalServiceError


_PROMPT = re.compile(r"(?:^|\n)[ \t]*(?:HRP_[MS][ \t]*)?(?:<[^<>\r\n]+>|\[[^\[\]\r\n]+\])[ \t\n]*\Z")
_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_PAGER = re.compile(r"-{2,}[ \t]*More[ \t]*-{2,}", re.IGNORECASE)
_LIST_HEADER = re.compile(r"^[ \t]*IP\s*/\s*port\s*/\s*protocol\b[^\r\n]*$", re.IGNORECASE | re.MULTILINE)
_LIST_TOTAL = re.compile(r"^[ \t]*(?:Total|Current[ \t]+Total[ \t]+Number)[ \t]*[:：][ \t]*(\d+)\b",
                         re.IGNORECASE | re.MULTILINE)


def _clean_output(output):
    output = _ANSI_CSI.sub("", _ANSI_OSC.sub("", output)).replace("\x00", "").replace("\x07", "")
    output = re.sub(r"-{2,}[ \t]*More[ \t]*-{2,}[\x08 \t]*", "", output, flags=re.IGNORECASE)
    return output.replace("\r\n", "\n").replace("\r", "\n")


class HuaweiFirewallClient:
    def __init__(self, config: dict, password: str):
        self.config = config
        self.password = password

    def block(self, ip: str, minutes: int, description: str) -> None:
        ip = str(ipaddress.ip_address(ip))
        minutes = int(minutes)
        if not 1 <= minutes <= 525600:
            raise ValueError("firewall block duration must be between 1 and 525600 minutes")
        description = re.sub(r"[^A-Za-z0-9_-]", "_", description)[:63]
        command = f"firewall blacklist item source-ip {ip} timeout {minutes} description {description}"
        outputs = self._commands(["sys", command, "display firewall blacklist item"])
        if not self._contains_ip(outputs[-1], ip):
            raise ExternalServiceError("firewall did not confirm blocked IP")

    def unblock(self, ip: str) -> None:
        ip = str(ipaddress.ip_address(ip))
        outputs = self._commands(["sys", f"undo firewall blacklist item source-ip {ip}",
                                  "display firewall blacklist item"])
        if self._contains_ip(outputs[-1], ip):
            raise ExternalServiceError("firewall did not confirm unblocked IP")

    def list_items(self, list_type: str) -> list[dict]:
        if list_type not in {"blacklist", "whitelist"}:
            raise ValueError("list_type must be blacklist or whitelist")
        output = self._commands([f"display firewall {list_type} item"])[0]
        return self.parse_list_output(output, list_type)

    def verified_items(self, list_type: str) -> list[dict]:
        if list_type not in {"blacklist", "whitelist"}:
            raise ValueError("unsupported firewall list")
        output = self._commands([f"display firewall {list_type} item"])[0]
        return self._verified_list_output(output, list_type)

    def _verified_list_output(self, output, list_type):
        output = _clean_output(output)
        count = _LIST_TOTAL.search(output)
        if count is not None:
            rows = self.parse_list_output(output, list_type)
            if int(count[1]) != len(rows):
                raise ExternalServiceError(f"设备报告 {count[1]} 条，Monitor 仅解析到 {len(rows)} 条，无法确认回读完整")
            return rows
        header, prompt = _LIST_HEADER.search(output), _PROMPT.search(output)
        if not header or not prompt or header.end() > prompt.start():
            raise ExternalServiceError("名单没有总数，且缺少可校验的表头或结束提示，未确认回读完整")
        lines = [line.strip() for line in output[header.end():prompt.start()].splitlines()
                 if line.strip() and not re.fullmatch(r"[-= ]+", line.strip())]
        rows = self.parse_list_output("\n".join(lines), list_type)
        if rows and len(lines) == len(rows):
            return rows
        if not rows and len(lines) == 1 and re.fullmatch(
            r"(?:Info:\s*)?No\s+(?:(?:blacklist|whitelist)\s+)?(?:items?|entries)\.?", lines[0], re.I,
        ):
            return []
        raise ExternalServiceError("名单没有总数，且含无法完整解析的表项，未确认回读完整")

    def write_list_item(self, list_type: str, ip: str, *, remove=False, minutes=None, description=""):
        if list_type not in {"blacklist", "whitelist"}:
            raise ValueError("unsupported firewall list")
        address = str(ipaddress.IPv4Address(ip))
        command = f"firewall {list_type} item source-ip {address}"
        if remove:
            command = f"undo {command}"
        elif list_type == "blacklist":
            if minutes is not None:
                if type(minutes) is not int or not 1 <= minutes <= 525600:
                    raise ValueError("invalid duration")
                command += f" timeout {minutes}"
            if description:
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", description):
                    raise ValueError("invalid device description")
                command += f" description {description}"
        output = self._commands(["system-view", command, f"display firewall {list_type} item"])[-1]
        return self._verified_list_output(output, list_type)

    @staticmethod
    def parse_list_output(output: str, list_type: str) -> list[dict]:
        pattern = re.compile(
            r"^[ \t]*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})[ \t]*/[ \t]*any[ \t]*"
            r"\((?P<direction>src|dst)\)[ \t]*/[ \t]*(?P<protocol>\S+)[ \t]+"
            r"(?P<reason>\S+)[ \t]+(?P<inserted>\d{4}-\d{2}-\d{2}[ \t]+\d{2}:\d{2}:\d{2})[ \t]+"
            r"(?P<age>Permanent|\d+)[ \t]+(?P<hits>\d+)[ \t]*(?P<description>[^\r\n]*)\r?$",
            re.MULTILINE,
        )
        items = []
        for match in pattern.finditer(output):
            values = match.groupdict()
            ip = str(ipaddress.ip_address(values["ip"]))
            inserted = datetime.strptime(values["inserted"], "%Y-%m-%d %H:%M:%S")
            permanent = values["age"] == "Permanent"
            expires = None if permanent else (inserted + timedelta(minutes=int(values["age"]))).isoformat()
            items.append({
                "list_type": list_type, "direction": values["direction"], "ip": ip,
                "protocol": values["protocol"], "reason": values["reason"],
                "inserted_at": inserted.isoformat(), "age_time": values["age"],
                "expires_at": expires, "permanent": permanent,
                "hit_count": int(values["hits"]), "description": values["description"].strip(),
            })
        return items

    @staticmethod
    def _contains_ip(output: str, expected: str) -> bool:
        candidates = re.findall(r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f:.]+)(?![0-9A-Fa-f:.])", output)
        for candidate in candidates:
            try:
                if str(ipaddress.ip_address(candidate)) == expected:
                    return True
            except ValueError:
                continue
        return False

    @staticmethod
    def _failed(output: str) -> bool:
        return re.search(r"(?:^|\n)\s*(?:%\s*)?(?:error|invalid command|failed)\s*[: ]", output, re.I) is not None

    def _commands(self, commands: list[str]) -> list[str]:
        try:
            import paramiko
        except ImportError as exc:
            raise ExternalServiceError("paramiko is required for the Huawei firewall provider") from exc
        client = paramiko.SSHClient()
        known_hosts = self.config.get("known_hosts")
        if self.config.get("origin") == "web":
            key_type, encoded = self.config["host_key"].split()
            key = paramiko.PKey.from_type_string(key_type, base64.b64decode(encoded, validate=True))
            host = self.config["host"]
            port = int(self.config.get("port", 22))
            client.get_host_keys().add(host if port == 22 else f"[{host}]:{port}", key.get_name(), key)
        elif known_hosts:
            client.load_host_keys(known_hosts)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(self.config["host"], port=int(self.config.get("port", 22)),
                           username=self.config["username"], password=self.password,
                           timeout=10, allow_agent=False, look_for_keys=False)
            channel = client.invoke_shell(width=240, height=1000)
            command_timeout = max(1.0, min(float(self.config.get("command_timeout_seconds", 10)), 60.0))
            time.sleep(0.2)
            while channel.recv_ready():
                channel.recv(8192)
            outputs = []
            for command in commands:
                channel.send(command + "\n")
                output = ""
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                pages_advanced = 0
                is_list = command.startswith(("display firewall blacklist item", "display firewall whitelist item"))
                deadline = time.monotonic() + (max(15.0, command_timeout) if is_list else command_timeout)
                last_data = time.monotonic()
                while time.monotonic() < deadline:
                    if channel.recv_ready():
                        chunk = channel.recv(8192)
                        if not chunk:
                            break
                        output += decoder.decode(chunk)
                        page_count = len(_PAGER.findall(_ANSI_CSI.sub("", output)))
                        if page_count > pages_advanced:
                            channel.send(" ")
                            pages_advanced = page_count
                        last_data = time.monotonic()
                        continue
                    if _PROMPT.search(_clean_output(output)):
                        break
                    if not is_list and output and time.monotonic() - last_data >= 0.25:
                        break
                    time.sleep(0.05)
                if not output:
                    raise ExternalServiceError("firewall command timed out without response")
                if self._failed(output):
                    raise ExternalServiceError("firewall command failed")
                output = _clean_output(output)
                if is_list and not _PROMPT.search(output):
                    raise ExternalServiceError("读取防火墙名单超时，设备未返回结束提示")
                outputs.append(output)
            return outputs
        finally:
            client.close()
