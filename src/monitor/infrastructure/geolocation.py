from __future__ import annotations

import ipaddress
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from monitor.domain.models import utc_now
from monitor.infrastructure.offline_geo import geo_file, xdb_region


CHINA_TIME = timezone(timedelta(hours=8))


class GeoLocationService:
    def __init__(self, database, endpoint: str = "http://ip-api.com/json/{ip}?lang=zh-CN", ttl_days: int = 7,
                 timeout_seconds: float = 3, failure_ttl_minutes: int = 60,
                 failure_threshold: int = 5, circuit_breaker_seconds: int = 60):
        self.db = database
        self.endpoint = endpoint
        self.ttl_days = ttl_days
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self.failure_ttl_minutes = max(1, int(failure_ttl_minutes))
        self.failure_threshold = max(1, int(failure_threshold))
        self.circuit_breaker_seconds = max(1, int(circuit_breaker_seconds))
        self._failures = 0
        self._open_until = 0.0
        self._lock = threading.Lock()

    def _circuit_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._open_until

    def _record_result(self, success: bool) -> None:
        with self._lock:
            if success:
                self._failures = 0
                self._open_until = 0.0
                return
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._open_until = time.monotonic() + self.circuit_breaker_seconds

    def lookup(self, ip: str) -> str:
        address = ipaddress.ip_address(ip)
        if not address.is_global or address.is_multicast:
            return "INTERNAL"
        ip = str(address)
        now = utc_now()
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM ip_geo_cache WHERE ip=?", (ip,)).fetchone()
        fallback = "/".join(row[key] for key in ("country", "region", "city") if row[key]) if row else ""
        if row:
            updated = datetime.fromisoformat(row["updated_at"])
            today = updated.astimezone(CHINA_TIME).date() == now.astimezone(CHINA_TIME).date()
            if today and row["status"] == "ok" and fallback:
                return fallback
            library = geo_file(self.db, address.version)
            try:
                installed_after_lookup = library.stat().st_mtime > updated.timestamp()
            except OSError:
                installed_after_lookup = False
            if today and row["status"] == "offline" and fallback and not installed_after_lookup:
                return fallback
            if row["status"] == "error" and row["expires_at"] > now.isoformat():
                if not installed_after_lookup:
                    return fallback or "UNKNOWN"
        status, country, region, city = "error", "", "", ""
        api_skipped = self._circuit_open()
        if not api_skipped:
            try:
                response = requests.get(
                    self.endpoint.format(ip=ip), timeout=self.timeout_seconds,
                    headers={"User-Agent": "Monitor3-SOC/3.0"},
                )
                response.raise_for_status()
                data = response.json()
                if isinstance(data, dict) and data.get("status") == "success":
                    country, region, city = (str(data.get(key) or "").strip()
                                             for key in ("country", "regionName", "city"))
                    if country or region or city:
                        status = "ok"
            except (requests.RequestException, ValueError, TypeError):
                pass
            self._record_result(status == "ok")
        if status != "ok":
            local = xdb_region(self.db, address)
            if local and any(local):
                country, region, city = local
                status = "offline"
            elif api_skipped:
                return fallback or "UNKNOWN"
        expires = (now + timedelta(days=self.ttl_days)) if status == "ok" else (
            now + timedelta(minutes=self.failure_ttl_minutes))
        with self.db.transaction(immediate=True, retries=8) as conn:
            conn.execute(
                """INSERT INTO ip_geo_cache(ip,country,region,city,status,expires_at,updated_at)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET
                country=CASE WHEN excluded.status='ok' THEN excluded.country ELSE ip_geo_cache.country END,
                region=CASE WHEN excluded.status='ok' THEN excluded.region ELSE ip_geo_cache.region END,
                city=CASE WHEN excluded.status='ok' THEN excluded.city ELSE ip_geo_cache.city END,
                status=excluded.status,expires_at=excluded.expires_at,updated_at=excluded.updated_at
                WHERE excluded.updated_at>=ip_geo_cache.updated_at""",
                (ip, country, region, city, status, expires.isoformat(), now.isoformat()),
            )
        return "/".join(x for x in (country, region, city) if x) or fallback or "UNKNOWN"
