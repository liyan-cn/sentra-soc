from __future__ import annotations

import hashlib
import re
import ipaddress
from pathlib import Path

import yaml

from monitor.common.errors import ConfigError
from monitor.common.config import runtime_root
from monitor.domain.playbook_engine import PLAYBOOK_ACTIONS, RECOVERY_RESULTS, values
from monitor.domain.playbook_fields import LOG_TRIGGERS, validate_filters


class PlaybookLoader:
    """Validated, hot-reloadable playbook configuration loader."""

    def __init__(self, settings, database=None):
        configured = settings.section("playbooks").get("file", "./config/playbooks.yaml")
        path = Path(configured)
        self.path = path if path.is_absolute() else (runtime_root(settings) / path).resolve()
        self.playbooks: list[dict] | None = None
        self.version = ""
        self.last_error = ""
        self.database = database

    def load(self) -> list[dict]:
        if self.database is not None:
            with self.database.connect() as conn:
                try:
                    rows = conn.execute("SELECT definition_json,updated_at FROM managed_playbooks ORDER BY id").fetchall()
                except Exception:
                    rows = []
            if rows:
                import json
                content = "\n".join(row["definition_json"] + row["updated_at"] for row in rows).encode()
                version = hashlib.sha256(content).hexdigest()[:12]
                if self.playbooks is not None and version == self.version:
                    return self.playbooks
                candidate = [json.loads(row["definition_json"]) for row in rows]
                self._validate(candidate)
                self.playbooks, self.version, self.last_error = candidate, version, ""
                return candidate
        if not self.path.exists():
            self.playbooks, self.version, self.last_error = [], "", ""
            return []
        content = self.path.read_bytes()
        version = hashlib.sha256(content).hexdigest()[:12]
        if self.playbooks is not None and version == self.version:
            return self.playbooks
        try:
            document = yaml.safe_load(content.decode("utf-8")) or {}
            candidate = document.get("playbooks", [])
            self._validate(candidate)
        except Exception as exc:
            self.last_error = str(exc)
            if self.playbooks is not None:
                return self.playbooks
            raise ConfigError(f"invalid playbook file: {exc}") from exc
        self.playbooks, self.version, self.last_error = candidate, version, ""
        return candidate

    def reload_if_changed(self) -> tuple[bool, list[dict]]:
        previous = self.version
        playbooks = self.load()
        return bool(self.version and self.version != previous), playbooks

    @staticmethod
    def _validate(playbooks) -> None:
        if not isinstance(playbooks, list):
            raise ConfigError("playbooks must be a list")
        ids: set[str] = set()
        for item in playbooks:
            if not isinstance(item, dict) or not item.get("id"):
                raise ConfigError("each playbook requires an id")
            if item["id"] in ids:
                raise ConfigError(f"duplicate playbook id: {item['id']}")
            ids.add(str(item["id"]))
            trigger = item.get("trigger", "review_created")
            actions = item.get("actions")
            if trigger == "event_received" and isinstance(actions, list) and any(
                    isinstance(a, dict) and a.get("type") == "BLOCK" for a in actions):
                item["trigger"] = trigger = "event_block"
            action_type = PLAYBOOK_ACTIONS.get(trigger)
            if action_type is None:
                raise ConfigError(f"unsupported trigger in playbook {item['id']}")
            match = item.get("match")
            if not isinstance(match, dict) or (not match and trigger not in {"whitelist_alert_created", "internal_whitelist_alert", "asset_offline"}):
                raise ConfigError(f"playbook {item['id']} requires a non-empty match")
            if trigger == "event_block":
                if not isinstance(item.get("enabled", False), bool):
                    raise ConfigError("BLOCK 的 enabled 必须是布尔值")
                if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], dict):
                    raise ConfigError("封禁剧本仅允许一个 BLOCK 动作")
                act = actions[0]
                desc = act.get("description", "SOC_playbook")
                if not isinstance(desc,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,63}",desc):
                    raise ConfigError("封禁设备备注 description 限 1–63 位英文字母、数字、下划线或连字符")
                minutes = act.get("duration_minutes")
                if (set(act) - {"type","reason","duration_minutes","description"} or type(minutes) is not int
                        or not 1 <= minutes <= 525600 or not isinstance(act.get("reason"), str)
                        or len(act["reason"]) > 160):
                    raise ConfigError("BLOCK 须提供 1–525600 分钟的 duration_minutes 和 160 字以内的 reason")
                seconds = match.get("window_seconds", 300)
                if type(seconds) is not int or not 1 <= seconds <= 86400:
                    raise ConfigError("window_seconds 须为 1–86400 的整数秒")
                if (set(match) - {"count_gte","window_seconds","exclude_cities","source","category","severity","filters"}
                        or type(match.get("count_gte")) is not int or match["count_gte"] < 1):
                    raise ConfigError("封禁须设置正整数 count_gte，其他条件支持 exclude_cities、source、category、severity、filters")
                for field in ("exclude_cities","source","category","severity"):
                    if field not in match:
                        continue
                    parts = match[field]
                    if field != "exclude_cities" and isinstance(parts, str):
                        parts = [parts]
                    if not isinstance(parts,list) or not parts or not all(isinstance(v,str) and v.strip() for v in parts):
                        raise ConfigError(f"{field} 须为非空文本列表")
            if trigger == "risk_feed":
                scopes = match.get("source_scope")
                if (set(match) != {"source_scope"} or not isinstance(scopes, list) or not scopes
                        or any(scope not in ("internal", "whitelist") for scope in scopes)):
                    raise ConfigError("实时风险 source_scope 仅支持 internal 和 whitelist")
            if "filters" in match:
                if trigger not in LOG_TRIGGERS:
                    raise ConfigError("此触发类型不支持日志字段条件")
                validate_filters(match["filters"])
            if "notification_group" in item and (
                trigger not in {"event_received", "alert_created"} or
                item["notification_group"] not in ("source_ip_category", "device_decision")
            ):
                raise ConfigError("通知合并方式须为 source_ip_category 或 device_decision，仅适用于日志通知")
            if trigger == "block_decided" and (
                set(match) != {"source"} or not isinstance(match["source"], str)
                or not match["source"].strip()
            ):
                raise ConfigError("同步防火墙剧本须填写一个明确的日志来源 source")
            if trigger == "block_proposed" and (set(match) != {"location_city"} or
                    not isinstance(match["location_city"], (str, list)) or
                    not values(match, "location_city") or any(
                        not isinstance(part, str) or not part.strip() or "/" in part or len(part) > 80
                        for part in (match["location_city"] if isinstance(match["location_city"], list)
                                     else [match["location_city"]]))):
                raise ConfigError("区域封禁复核须填写一个或多个城市名称")
            if action_type == "notify":
                if trigger in {"asset_online", "asset_offline"}:
                    allowed = {"asset_type", "site", "name", "src_network"}
                    if trigger == "asset_online":
                        allowed.add("transition")
                elif trigger == "vmware_recovery_finished":
                    allowed = {"result"}
                else:
                    allowed = {"source", "category", "severity", "decision", "src_network", "filters"}
                if (set(match).difference(allowed) or any(
                        not (isinstance(value, str) and value.strip() or isinstance(value, list) and value
                             and all(isinstance(part, str) and part.strip() for part in value))
                        for key, value in match.items() if key != "filters")):
                    raise ConfigError("通知条件须为受支持且非空的文本或文本列表")
                if set(values(match, "transition")) - {"initial", "recovered"}:
                    raise ConfigError("上线类型须为 initial 或 recovered")
                if set(values(match, "result")) - RECOVERY_RESULTS.keys():
                    raise ConfigError("恢复结果须为 RESET_OK、HARD_RESET_OK、START_OK 或 FAILED")
                try:
                    for network in values(match, "src_network"):
                        ipaddress.ip_network(network, strict=False)
                except ValueError as exc:
                    raise ConfigError("IP 或网段条件无效") from exc
            actions = item.get("actions")
            if not isinstance(actions, list) or not actions:
                raise ConfigError(f"playbook {item['id']} requires actions")
            for action in actions:
                if not isinstance(action, dict) or action.get("type") != action_type:
                    raise ConfigError(f"unsupported action in playbook {item['id']}")
                if not str(action.get("reason", "")).strip():
                    raise ConfigError(f"{action_type} in {item['id']} requires reason")
                if action_type in {"notify", "require_review"} and (not isinstance(action["reason"], str) or len(action["reason"]) > 160):
                    raise ConfigError("通知说明须为 160 字以内的文本")
