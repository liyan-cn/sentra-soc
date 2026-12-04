from pathlib import Path

import pytest

from monitor.common.config import ConfigError, Settings, load_settings


def test_generic_webhook_url_prefers_environment(monkeypatch):
    settings = Settings({"notification": {"url": "https://config.invalid"}}, Path("config/base.yaml"))
    monkeypatch.setenv("MONITOR_WEBHOOK_URL", "https://environment.invalid")
    assert settings.generic_webhook_url == "https://environment.invalid"


def test_partial_configuration_inherits_packaged_defaults(tmp_path):
    override = tmp_path / "production.yaml"
    override.write_text("api:\n  port: 9000\nfirewall:\n  mode: dry_run\n", encoding="utf-8")
    settings = load_settings(str(override))
    assert settings.section("api")["port"] == 9000
    assert settings.section("api")["max_request_bytes"] == 1048576
    assert settings.section("firewall")["mode"] == "dry_run"
    assert settings.section("retention")["security_events_days"] == 180
    assert settings.section("geolocation")["failure_threshold"] == 5


def test_configuration_root_must_be_mapping(tmp_path):
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("- not\n- a\n- mapping\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="root must be a mapping"):
        load_settings(str(invalid))


def test_packaged_defaults_use_writable_runtime_root(tmp_path, monkeypatch):
    from monitor.common.rules import RuleLoader

    home = tmp_path / "home with spaces"
    home.mkdir()
    monkeypatch.setenv("MONITOR_ROOT", str(home))
    for name in ("MONITOR_CONFIG", "MONITOR_DEVICES_CONFIG", "MONITOR_DB_PATH", "MONITOR_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    settings = load_settings()
    assert settings.runtime_root == home
    assert settings.database_path == Path.home() / ".monitor3" / "monitor.db"
    assert settings.data_dir == Path.home() / ".monitor3"
    assert RuleLoader(settings).load()["defaults"]
    monkeypatch.setenv("MONITOR_DATA_DIR", "./state")
    assert settings.database_path == home / "state" / "monitor.db"
    monkeypatch.setenv("MONITOR_DB_PATH", "./overrides/custom.db")
    assert settings.database_path == home / "overrides" / "custom.db"


def test_device_overlay_uses_runtime_root_and_requires_mapping(tmp_path, monkeypatch):
    monkeypatch.setenv("MONITOR_ROOT", str(tmp_path))
    monkeypatch.setenv("MONITOR_DEVICES_CONFIG", "devices.yaml")
    path = tmp_path / "devices.yaml"
    path.write_text("devices: [{id: test-device}]", encoding="utf-8")
    assert load_settings().device("test-device")["id"] == "test-device"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"mapping: .*devices.yaml"):
        load_settings()
