from __future__ import annotations

import ipaddress
import os
from email.utils import parsedate_to_datetime
from urllib.parse import quote
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from monitor.domain.models import utc_now
from monitor.infrastructure.offline_geo import geo_file, xdb_region


CHINA_TIME = timezone(timedelta(hours=8))
DEFAULT_ENDPOINT = "http://ip-api.com/json/{ip}?lang=zh-CN"
PROVIDERS = {
    "db_ip": ("https://api.db-ip.com/v2/{key}/{ip}", ("countryName", "stateProv", "city")),
    "ipinfo_lite": ("https://api.ipinfo.io/lite/{ip}?token={key}", ("country", "", "")),
}


def quota_delay(response, headers, data, now):
    daily_limit = data.get("errorCode") == "OVER_QUERY_LIMIT"
    if response.status_code != 429 and headers.get("X-Rl") != "0" and not daily_limit:
        return 0
    retry_after = headers.get("Retry-After") or headers.get("X-Ttl", "")
    try:
        return max(1, int(retry_after))
    except ValueError:
        try:
            return max(1, (parsedate_to_datetime(retry_after) - now).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return 3600 if daily_limit else 60



class GeoLocationService:
    def __init__(self, database, endpoint: str = DEFAULT_ENDPOINT, ttl_days: int = 7,
                 timeout_seconds: float = 3, failure_ttl_minutes: int = 60,
                 failure_threshold: int = 5, circuit_breaker_seconds: int = 60, fallbacks=()):
        self.db = database
        self.providers = {"ip_api": (endpoint, ("country", "regionName", "city"))}
        keys = {"db_ip": os.getenv("MONITOR_DB_IP_KEY") or "free",
                "ipinfo_lite": os.getenv("MONITOR_IPINFO_TOKEN")}
        for name in fallbacks:
            template, fields = PROVIDERS[name]
            if keys[name]:
                self.providers[name] = (template.replace("{key}", quote(keys[name], safe="")), fields)
        self.ttl_days = ttl_days
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self.failure_ttl_minutes = max(1, int(failure_ttl_minutes))
        self.failure_threshold = max(1, int(failure_threshold))
        self.circuit_breaker_seconds = max(1, int(circuit_breaker_seconds))
        self._failures = dict.fromkeys(self.providers, 0)
        self._open_until = dict.fromkeys(self.providers, 0.0)
        self._lock = threading.Lock()

    def _record_result(self, provider, success):
        with self._lock:
            failures = 0 if success else self._failures[provider] + 1
            self._failures[provider] = failures
            if failures >= self.failure_threshold:
                self._open_until[provider] = time.monotonic() + self.circuit_breaker_seconds

    def _online(self, ip, now):
        with self.db.connect() as conn:
            paused = {row[0] for row in conn.execute(
                "SELECT provider FROM ip_geo_provider_limits WHERE retry_at>?", (now.timestamp(),)
            )}
        attempted = False
        for provider, (endpoint, fields) in self.providers.items():
            with self._lock:
                if provider in paused or time.monotonic() < self._open_until[provider]:
                    continue
            attempted = True
            location = ()
            try:
                response = requests.get(
                    endpoint.format(ip=ip), timeout=self.timeout_seconds,
                    headers={"User-Agent": "Monitor3-SOC/3.0"}, allow_redirects=False,
                )
                # Quota failures can be HTTP errors or a JSON error body.
                try:
                    payload = response.json()
                except ValueError:
                    payload = {}
                data = payload if isinstance(payload, dict) else {}
                delay = quota_delay(response, response.headers, data, utc_now())
                if delay:
                    with self.db.transaction(immediate=True, retries=8) as conn:
                        conn.execute(
                            "INSERT INTO ip_geo_provider_limits(provider,retry_at) VALUES(?,?) "
                            "ON CONFLICT(provider) DO UPDATE SET retry_at=MAX(retry_at,excluded.retry_at)",
                            (provider, utc_now().timestamp() + delay),
                        )
                if 200 <= response.status_code < 300 and (
                        data.get("status") == "success" if provider == "ip_api"
                        else not data.get("errorCode")):
                    location = tuple(str(data.get(key) or "").strip() for key in fields)
                if any(location):
                    self._record_result(provider, True)
                    return provider, location, attempted
                if delay:
                    continue
            except (requests.RequestException, ValueError, TypeError):
                pass
            self._record_result(provider, False)
        return None, (), attempted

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
        provider, location, attempted = self._online(ip, now)
        status = "ok" if location else "error"
        if provider != "ip_api":
            local = xdb_region(self.db, address)
            # Keep local city names available for rules that match Chinese region names.
            if local and any(local) and (not location or local[2]):
                location = local
                status = "offline"
        if not location and not attempted:
            return fallback or "UNKNOWN"
        country, region, city = location or ("", "", "")
        expires = (now + timedelta(days=self.ttl_days)) if status == "ok" else (
            now + timedelta(minutes=self.failure_ttl_minutes))
        with self.db.transaction(immediate=True, retries=8) as conn:
            conn.execute(
                """INSERT INTO ip_geo_cache(ip,country,region,city,status,expires_at,updated_at)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET
                country=CASE WHEN excluded.status IN ('ok','offline') THEN excluded.country ELSE ip_geo_cache.country END,
                region=CASE WHEN excluded.status IN ('ok','offline') THEN excluded.region ELSE ip_geo_cache.region END,
                city=CASE WHEN excluded.status IN ('ok','offline') THEN excluded.city ELSE ip_geo_cache.city END,
                status=excluded.status,expires_at=excluded.expires_at,updated_at=excluded.updated_at
                WHERE excluded.updated_at>=ip_geo_cache.updated_at""",
                (ip, country, region, city, status, expires.isoformat(), now.isoformat()),
            )
        return "/".join(x for x in (country, region, city) if x) or fallback or "UNKNOWN"
