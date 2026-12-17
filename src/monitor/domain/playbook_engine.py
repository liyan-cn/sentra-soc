from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from typing import Any

from monitor.domain.models import SecurityEvent
from monitor.domain.playbook_fields import matches_filter


PLAYBOOK_ACTIONS = {
    "event_block": "BLOCK",
    "risk_feed": "hide_risk",
    "review_created": "close_review",
    "whitelist_alert_created": "close_alert",
    "internal_whitelist_alert": "close_alert",
    "event_received": "notify",
    "alert_created": "notify",
    "asset_online": "notify",
    "asset_offline": "notify",
    "vmware_recovery_finished": "notify",
    "block_proposed": "require_review",
    "block_decided": "sync_firewall",
}

RECOVERY_RESULTS = {"RESET_OK": "已接受软重启命令，等待存活探测确认上线", "HARD_RESET_OK": "已接受强制重置命令，等待存活探测确认上线",
                    "START_OK": "已接受启动命令，等待存活探测确认上线", "FAILED": "执行失败或结果待核对"}

@dataclass(frozen=True, slots=True)
class PlaybookContext:
    decision: str
    window_count: int
    location: str = "UNKNOWN"
    threat_tags: tuple[str, ...] = ()
    threat_confidence: int = 0
    rule_id: str = ""

    @property
    def geo_status(self) -> str:
        return "unknown" if self.location in ("", "UNKNOWN") else "known"


class PlaybookEngine:
    """Priority-ordered rules for closures and notifications."""

    def __init__(self, playbooks: list[dict[str, Any]]):
        self.playbooks = sorted(
            (item for item in playbooks if item.get("enabled", False)),
            key=lambda item: int(item.get("priority", 0)), reverse=True,
        )

    def match_event(self, event: SecurityEvent, context: PlaybookContext,
                         trigger: str = "review_created", *, counter=None) -> dict[str, Any] | None:
        if trigger == "event_block":
            addr = ipaddress.ip_address(event.src_ip)
            if (addr.version != 4 or not addr.is_global or addr.is_multicast
                    or context.decision == "IGNORE" or context.rule_id == "observation-mode"
                    or context.rule_id.startswith("whitelist:")):
                return None
            counts = {}
            def matches(match):
                excluded = match.get("exclude_cities", [])
                parts = [part.strip() for part in (context.location or "").split("/")]
                if excluded and (len(parts) < 3 or normalize_city(parts[-1]) in
                        {"", "unknown", "未知", "未知城市", "n/a", "-", "--", "none", "null", "0"}
                        or any(normalize_city(p) == normalize_city(city) for p in parts for city in excluded)):
                    return False
                if "window_seconds" in match:
                    seconds = match["window_seconds"]
                    if counter is None:
                        return False
                    if seconds not in counts:
                        counts[seconds] = counter(seconds)
                    return self._matches(match, event, replace(context, window_count=counts[seconds]))
                return self._matches(match, event, context)
            hit = self.match_trigger(trigger, matches)
            if hit and "window_seconds" in hit["playbook"]["match"]:
                hit["window_count"] = counts[hit["playbook"]["match"]["window_seconds"]]
            return hit
        return self.match_trigger(trigger, lambda match: self._matches(match, event, context))

    def match_asset(self, trigger: str, asset: dict, transition: str | None = None) -> dict[str, Any] | None:
        def matches(match):
            fields = {"asset_type": str(asset.get("kind", "")), "site": str(asset.get("site") or ""),
                      "name": str(asset.get("name") or "")}
            if any(values(match, field) and value not in values(match, field) for field, value in fields.items()):
                return False
            if transition and values(match, "transition") and transition not in values(match, "transition"):
                return False
            networks = values(match, "src_network")
            return not networks or any(ipaddress.ip_address(asset["ip"]) in ipaddress.ip_network(network, strict=False)
                                       for network in networks)

        return self.match_trigger(trigger, matches)

    def match_trigger(self, trigger, matches) -> dict[str, Any] | None:
        action_type = PLAYBOOK_ACTIONS[trigger]
        for playbook in self.playbooks:
            if playbook.get("trigger", "review_created") != trigger:
                continue
            if not matches(playbook.get("match", {})):
                continue
            for action in playbook.get("actions", []):
                if action.get("type") == action_type:
                    return {"playbook": playbook, "action": action}
        return None

    def match_recovery_result(self, result: str) -> dict[str, Any] | None:
        if result not in RECOVERY_RESULTS:
            return None
        return self.match_trigger("vmware_recovery_finished", lambda match: result in values(match, "result")
                                  or (result == "HARD_RESET_OK" and "RESET_OK" in values(match, "result")))

    def match_block_city(self, location: str) -> dict[str, Any] | None:
        city = normalize_city(location)
        return self.match_trigger("block_proposed", lambda match: city in {
            normalize_city(value) for value in values(match, "location_city")
        })

    @staticmethod
    def _matches(match: dict[str, Any], event: SecurityEvent, context: PlaybookContext) -> bool:
        if cities := values(match, "location_city"):
            if normalize_city(context.location) not in {normalize_city(city) for city in cities}:
                return False
        if choices := values(match, "decision"):
            if context.decision not in {item.upper() for item in choices}:
                return False
        if choices := values(match, "source"):
            if event.source not in choices:
                return False
        if choices := values(match, "category"):
            if event.category not in choices:
                return False
        if pattern := match.get("category_regex"):
            if not re.search(str(pattern), event.category, re.IGNORECASE):
                return False
        if choices := values(match, "severity"):
            if event.severity not in choices:
                return False
        if context.window_count < int(match.get("count_gte", 0)):
            return False
        if "count_lte" in match and context.window_count > int(match["count_lte"]):
            return False
        if status := match.get("geo_status"):
            if context.geo_status != str(status):
                return False
        if networks := values(match, "src_network"):
            address = ipaddress.ip_address(event.src_ip)
            if not any(address in ipaddress.ip_network(network, strict=False) for network in networks):
                return False
        if tags := values(match, "threat_tag"):
            if set(tags).isdisjoint(context.threat_tags):
                return False
        if context.threat_confidence < int(match.get("threat_confidence_gte", 0)):
            return False
        return all(matches_filter(item, event, context) for item in match.get("filters", []))


def normalize_city(location: str) -> str:
    return location.split("/")[-1].strip().casefold().removesuffix("市").removesuffix(" city")


def values(match: dict, name: str) -> list[str]:
    value = match.get(name)
    if value is None:
        return []
    return [str(value)] if isinstance(value, str) else [str(item) for item in value]
