import requests

from monitor.infrastructure.database import Database
from monitor.infrastructure.event_geolocation import enrich_source_locations
from monitor.infrastructure.geolocation import GeoLocationService


def test_private_address_never_calls_external_service(tmp_path, monkeypatch):
    db = Database(tmp_path / "geo.db"); db.initialize()
    monkeypatch.setattr(requests, "get", lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError()))
    assert GeoLocationService(db).lookup("10.0.0.1") == "INTERNAL"


def test_outage_opens_circuit_and_failures_are_cached(tmp_path, monkeypatch):
    db = Database(tmp_path / "geo.db"); db.initialize()
    calls = []

    def unavailable(url, **_kwargs):
        calls.append(url)
        raise requests.Timeout("provider unavailable")

    monkeypatch.setattr(requests, "get", unavailable)
    service = GeoLocationService(db, failure_threshold=2, circuit_breaker_seconds=3600,
                                 failure_ttl_minutes=10)
    assert service.lookup("8.8.8.8") == "UNKNOWN"
    assert service.lookup("1.1.1.1") == "UNKNOWN"
    assert service.lookup("9.9.9.9") == "UNKNOWN"
    assert service.lookup("8.8.8.8") == "UNKNOWN"
    assert len(calls) == 2
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM ip_geo_cache WHERE status='error'").fetchone()[0] == 2


def test_successful_lookup_is_cached(tmp_path, monkeypatch):
    db = Database(tmp_path / "geo.db"); db.initialize()
    calls = []

    class Response:
        status_code = 200
        headers = {}

        def raise_for_status(self):
            return None
        def json(self):
            return {"status": "success", "country": "US", "regionName": "CA", "city": "LA"}

    monkeypatch.setattr(requests, "get", lambda url, **_kwargs: calls.append(url) or Response())
    service = GeoLocationService(db)
    assert service.lookup("8.8.4.4") == "US/CA/LA"
    assert service.lookup("8.8.4.4") == "US/CA/LA"
    assert len(calls) == 1
    with db.transaction() as conn:
        conn.execute("UPDATE ip_geo_cache SET expires_at='2000-01-01' WHERE ip='8.8.4.4'")

    def unavailable(*_args, **_kwargs):
        raise requests.Timeout("provider unavailable")

    monkeypatch.setattr(requests, "get", unavailable)
    assert service.lookup("8.8.4.4") == "US/CA/LA"
    assert service.lookup("8.8.4.4") == "US/CA/LA"



def test_event_location_fallbacks_use_local_data(tmp_path, monkeypatch):
    db = Database(tmp_path / "geo.db")
    db.initialize()
    calls = []

    def offline_lookup(_db, address):
        calls.append(str(address))
        return ("中国", "四川", "成都") if str(address) == "1.1.1.1" else None

    monkeypatch.setattr("monitor.infrastructure.event_geolocation.xdb_region", offline_lookup)
    rows = [{"src_ip": ip, "source_location": "UNKNOWN"} for ip in
            ("8.8.8.8", "1.1.1.1", "::ffff:1.1.1.1", "9.9.9.9", "10.0.0.1", "", "broken")]
    with db.transaction() as conn:
        conn.execute("INSERT INTO ip_geo_cache VALUES(?,?,?,?,?,?,?)",
                     ("8.8.8.8", "US", "California", "", "ok", "2030-01-01", "2026-01-01"))
        enrich_source_locations(db, conn, rows)
    assert [row["source_location"] for row in rows] == [
        "US/California", "中国/四川/成都", "中国/四川/成都", "UNKNOWN",
        "INTERNAL", "NO_SOURCE_IP", "INVALID_SOURCE_IP",
    ]
    assert calls == ["1.1.1.1", "9.9.9.9"]


def test_provider_quotas_are_shared_across_workers(tmp_path, monkeypatch):
    from datetime import timedelta
    from types import SimpleNamespace
    from monitor.infrastructure import geolocation

    db = Database(tmp_path / "geo.db")
    db.initialize()
    calls = []
    now = [geolocation.utc_now()]
    monkeypatch.setattr(geolocation, "utc_now", lambda: now[0])
    monkeypatch.setenv("MONITOR_IPINFO_TOKEN", "test-token")
    monkeypatch.delenv("MONITOR_DB_IP_KEY", raising=False)

    def request(url, **kwargs):
        calls.append(url)
        if "ip-api.com" in url:
            if url.endswith("8.8.8.8?lang=zh-CN"):
                return SimpleNamespace(status_code=200, headers={"X-Rl": "0", "X-Ttl": "30"},
                                       json=lambda: {"status": "success", "country": "US"})
            return SimpleNamespace(status_code=429, headers={"Retry-After": "60"}, json=lambda: {})
        if "api.db-ip.com" in url:
            if url.endswith("1.1.1.1"):
                return SimpleNamespace(status_code=200, headers={},
                    json=lambda: {"countryName": "Australia", "stateProv": "Queensland", "city": "Brisbane"})
            return SimpleNamespace(status_code=400, headers={}, json=lambda: {"errorCode": "OVER_QUERY_LIMIT"})
        return SimpleNamespace(status_code=200, headers={}, json=lambda: {"country": "US"})

    monkeypatch.setattr(requests, "get", request)
    def service():
        return GeoLocationService(db, fallbacks=["db_ip", "ipinfo_lite"])

    assert service().lookup("8.8.8.8") == "US"
    assert service().lookup("1.1.1.1") == "Australia/Queensland/Brisbane"
    assert service().lookup("9.9.9.9") == "US"
    assert service().lookup("8.8.4.4") == "US"
    assert ["ip-api.com" in url for url in calls] == [True, False, False, False, False]
    assert sum("api.db-ip.com" in url for url in calls) == 2
    now[0] += timedelta(seconds=31)
    assert service().lookup("1.0.0.1") == "US"
    assert "ip-api.com" in calls[-2]
    assert "api.ipinfo.io" in calls[-1]
