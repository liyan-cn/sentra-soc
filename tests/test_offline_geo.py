from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import struct

import requests

from monitor.api.app import create_app
from monitor.common.config import Settings
from monitor.infrastructure.database import Database
from monitor.infrastructure import geolocation
from monitor.infrastructure.offline_geo import DATA_START, geo_file, xdb_region


def mini_xdb(city):
    data = f"China|Sichuan|{city}|Provider|CN".encode()
    index = DATA_START + len(data)
    buffer = bytearray(DATA_START)
    struct.pack_into("<HHIIIHH", buffer, 0, 3, 1, 1795500917, index, index, 4, 4)
    struct.pack_into("<II", buffer, 256 + (8 * 256 + 8) * 8, index, index + 14)
    record = struct.pack("<IIHI", int(ip_address("8.8.8.0")), int(ip_address("8.8.8.255")), len(data), DATA_START)
    return bytes(buffer) + data + record


def test_database_upload_validates_before_replacement_and_daily_cache_avoids_api_calls(tmp_path, monkeypatch):
    db = Database(tmp_path / "monitor.db")
    db.initialize()
    settings = Settings({"api": {"admin_token": "test-token"}}, tmp_path / "config/base.yaml")
    client = create_app(settings, db).test_client()
    path = "/api/v1/data/ip-geolocation"
    headers = {"Authorization": "Bearer test-token", "Content-Type": "application/octet-stream"}
    first = mini_xdb("Chengdu")
    assert client.put(path, data=first).status_code == 401
    assert client.put(path, headers=headers, data=first).json["data"]["family"] == 4
    assert xdb_region(db, ip_address("8.8.8.8")) == ("China", "Sichuan", "Chengdu")
    assert client.put(path, headers=headers, data=mini_xdb("Bad")[:-1]).status_code == 400
    assert geo_file(db, 4).read_bytes() == first
    status = client.get(path, headers=headers).json["data"]["databases"][0]
    assert status["loaded"] is True and status["updated_at"] and status["built_at"]

    current = [datetime.now(timezone.utc)]
    monkeypatch.setattr(geolocation, "utc_now", lambda: current[0])
    calls = []

    class Response:
        status_code = 200
        headers = {}

        def raise_for_status(self):
            pass

        def json(self):
            return {"status": "success", "country": "China", "regionName": "Sichuan", "city": "Mianyang"}

    def lookup(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise requests.Timeout()
        return Response()

    monkeypatch.setattr(geolocation.requests, "get", lookup)
    service = geolocation.GeoLocationService(db)
    assert service.lookup("8.8.8.8") == "China/Sichuan/Chengdu"
    assert service.lookup("8.8.8.8") == "China/Sichuan/Chengdu"
    assert len(calls) == 1
    current[0] += timedelta(days=1)
    assert service.lookup("8.8.8.8") == "China/Sichuan/Mianyang"
    assert service.lookup("8.8.8.8") == "China/Sichuan/Mianyang"
    assert len(calls) == 2
