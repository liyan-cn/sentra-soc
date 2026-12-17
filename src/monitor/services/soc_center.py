"""Server egress location for the display wall. Never submit event or client IPs."""
import json
import re
import threading
import time
from datetime import datetime, timedelta

import requests

from monitor.domain.models import utc_now


def coordinates(lat, lon):
    if (type(lat) not in (float, int) or type(lon) not in (float, int)
            or not (-90 <= lat <= 90 and -180 <= lon <= 180)):
        raise ValueError("Invalid coordinates")
    return {"lat": round(lat, 6), "lon": round(lon, 6)}


def parse_ipip(html):
    match = re.search(
        r"""<li\s+class=["']w-geo["']\s*>\s*<span>\s*经纬度\s*</span>\s*"""
        r"""<div\s+class=["']val["']\s*>\s*(-?\d{1,3}(?:\.\d+)?)\s*[,，]\s*"""
        r"""(-?\d{1,3}(?:\.\d+)?)\s*</div>""", html)
    if not match:
        raise ValueError("No IPIP location")
    pos = coordinates(*map(float, match.groups()))
    if not any(pos.values()):
        raise ValueError("Unknown location")
    return pos


def locate():
    with requests.get("https://www.ipip.net/", timeout=(3, 5),
                      allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise ValueError("IPIP unavailable")
        data = bytearray()
        for chunk in response.iter_content(8192):
            data.extend(chunk)
            if len(data) >= 256 * 1024:
                break
        return parse_ipip(data.decode("utf-8", "replace"))


def read_center(conn):
    row = conn.execute("SELECT value_json FROM runtime_settings WHERE name='display_soc_center'").fetchone()
    return json.loads(row[0]) if row else None


def save_center(conn, mode, pos):
    now = utc_now().isoformat()
    center = {**pos, "mode": mode, "updated_at": now}
    conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at)
                    VALUES('display_soc_center',?,?) ON CONFLICT(name) DO UPDATE
                    SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                 (json.dumps(center), now))
    return center


_lock = threading.Lock()
_retry_after = 0.0


def refresh_if_due(db, center):
    """Only refresh opted-in installations, off the dashboard request path."""
    global _retry_after
    if not center or center["mode"] != "auto":
        return
    if utc_now() - datetime.fromisoformat(center["updated_at"]) < timedelta(days=1):
        return
    with _lock:
        if time.monotonic() < _retry_after:
            return
        _retry_after = time.monotonic() + 1800
    threading.Thread(target=_refresh, args=(db, center), daemon=True).start()


def _refresh(db, previous):
    try:
        pos = locate()
    except (ValueError, requests.RequestException):
        return
    with db.transaction(immediate=True) as conn:
        if read_center(conn) == previous:
            save_center(conn, "auto", pos)
