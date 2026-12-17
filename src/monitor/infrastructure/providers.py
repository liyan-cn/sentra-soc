from __future__ import annotations

from monitor.infrastructure.firewall import HuaweiFirewallClient
from monitor.plugins.contracts import ActionResult


class HuaweiActionProvider:
    def __init__(self, config: dict, password: str):
        self.client = HuaweiFirewallClient(config, password)

    def apply(self, payload: dict) -> ActionResult:
        if payload.get("category") == "MANUAL" or payload.get("block_rule"):
            from monitor.services.firewall_lists import apply_change
            rows = self.client.verified_items("blacklist")
            apply_change(self.client, "blacklist", rows, "POST", payload)
        else:
            self.client.block(payload["ip"], int(payload["minutes"]), payload.get("category", "monitor3"))
        return ActionResult(True, "blocked")

    def revoke(self, payload: dict) -> ActionResult:
        self.client.unblock(payload["ip"])
        return ActionResult(True, "unblocked")

    def inspect(self, subject: str) -> ActionResult:
        return ActionResult(False, "unknown", details={"reason": "standalone inspect not implemented"})


def create_huawei_action(config: dict, **secrets):
    return HuaweiActionProvider(config, secrets.get("password", ""))

