from __future__ import annotations

import os
from importlib import resources
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ConfigError

DEFAULT_DATABASE_PATHS = {Path("data/monitor.db"), Path("~/.monitor3/monitor.db")}


def _merge(base: dict, override: dict) -> dict:
    result = deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


@dataclass(frozen=True)
class Settings:
    raw: dict[str, Any]
    config_path: Path
    default_root: Path | None = None

    @property
    def runtime_root(self) -> Path:
        value = os.getenv("MONITOR_ROOT")
        if value:
            return Path(value).expanduser().resolve()
        return self.default_root or self.config_path.parent.parent

    def section(self, name: str) -> dict[str, Any]:
        value = self.raw.get(name, {})
        return value if isinstance(value, dict) else {}

    @property
    def database_path(self) -> Path:
        override = os.getenv("MONITOR_DB_PATH")
        raw = override or self.section("database").get("path", "./data/monitor.db")
        if not override and os.getenv("MONITOR_DATA_DIR") and Path(raw) in DEFAULT_DATABASE_PATHS:
            return self.data_dir / "monitor.db"
        return _resolve(self.runtime_root, raw)

    @property
    def data_dir(self) -> Path:
        raw = os.getenv("MONITOR_DATA_DIR") or self.section("app").get("data_dir", "./data")
        return _resolve(self.runtime_root, raw)

    @property
    def admin_token(self) -> str:
        return os.getenv("MONITOR_ADMIN_TOKEN") or str(self.section("api").get("admin_token", ""))

    @property
    def webhook(self) -> str:
        return os.getenv("MONITOR_WECHAT_WEBHOOK") or str(self.section("notification").get("webhook", ""))

    @property
    def generic_webhook_url(self) -> str:
        return os.getenv("MONITOR_WEBHOOK_URL") or str(self.section("notification").get("url", ""))

    @property
    def firewall_password(self) -> str:
        return os.getenv("MONITOR_FIREWALL_PASSWORD") or str(self.section("firewall").get("password", ""))

    @property
    def smtp_password(self) -> str:
        return os.getenv("MONITOR_SMTP_PASSWORD") or ""

    @property
    def webhook_secret(self) -> str:
        return os.getenv("MONITOR_WEBHOOK_SECRET") or ""

    def device(self, device_id: str) -> dict[str, Any]:
        for device in self.raw.get("devices", []):
            if device.get("id") == device_id:
                return device
        raise ConfigError(f"Unknown device: {device_id}")


def _resolve(root: Path, value: str | os.PathLike) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else (root / path).resolve()


def runtime_root(settings) -> Path:
    return getattr(settings, "runtime_root", settings.config_path.parent.parent)


def _read_mapping(yaml, path) -> dict:
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"Unable to read configuration {path}: {exc}") from exc
    if document is None:
        return {}
    if not isinstance(document, dict):
        raise ConfigError(f"Configuration root must be a mapping: {path}")
    return document


def load_settings(path: str | None = None) -> Settings:
    try:
        import yaml
    except ImportError as exc:
        raise ConfigError("PyYAML is required; install project dependencies first") from exc
    bundled = resources.files("monitor.resources").joinpath("base.yaml")
    defaults = _read_mapping(yaml, bundled)
    root_override = os.getenv("MONITOR_ROOT")
    working_root = Path(root_override).expanduser().resolve() if root_override else Path.cwd()
    candidate = path or os.getenv("MONITOR_CONFIG")
    if not candidate:
        source_tree = Path(__file__).resolve().parents[3] / "config" / "base.yaml"
        working_tree = working_root / "config" / "base.yaml"
        if working_tree.is_file():
            candidate = working_tree
        elif not root_override and Path(__file__).resolve().parents[2].name == "src" and source_tree.is_file():
            candidate = source_tree
    config_path = _resolve(working_root, candidate) if candidate else Path(str(bundled))
    if candidate and not config_path.is_file():
        raise ConfigError(f"Config file not found: {config_path}")
    raw = _merge(defaults, _read_mapping(yaml, config_path)) if candidate else defaults
    extra = os.getenv("MONITOR_DEVICES_CONFIG")
    if extra:
        raw = _merge(raw, _read_mapping(yaml, _resolve(working_root, extra)))
    return Settings(raw=raw, config_path=config_path, default_root=None if candidate else working_root)
