"""Offline wall projection using Natural Earth populated places (public domain)."""
from collections import defaultdict
from functools import lru_cache
from importlib import resources
import ipaddress
import json
import re


@lru_cache(maxsize=1)
def city_index():
    countries = {"中国": "CN", "中华人民共和国": "CN", "中華人民共和國": "CN", "美国": "US",
                 "日本": "JP", "韩国": "KR", "俄罗斯": "RU", "英国": "GB", "法国": "FR",
                 "新加坡": "SG", "德国": "DE", "加拿大": "CA", "印度": "IN", "澳大利亚": "AU"}
    cities = defaultdict(set)
    dataset = resources.files("monitor.resources").joinpath("map-cities.json")
    for iso, country, name, zh, lon, lat in json.loads(dataset.read_text(encoding="utf8")):
        countries[country.casefold()] = countries[iso.casefold()] = iso
        for alias in (name, zh):
            if alias:
                cities[iso, alias.casefold().removesuffix("市")].add((zh or name, lon, lat))
    countries.update({"usa": "US", "united states": "US", "uk": "GB"})
    return countries, cities


def locate(location):
    parts = [part.strip().casefold() for part in re.split("[/／|]", location or "") if part.strip()]
    if not parts:
        return None
    countries, cities = city_index()
    iso = countries.get(parts[0])
    if not iso and len(parts) == 1 and parts[0] in ("北京", "上海", "天津", "重庆"):
        iso = "CN"
    if not iso:
        return None
    options = cities.get((iso, parts[-1].removesuffix("市")), ())
    return next(iter(options)) if len(options) == 1 else None


def wall_geography(conn, cutoff):
    # Count sources before geolocation so private traffic cannot crowd out the top ten.
    grouped = defaultdict(lambda: [0, 0])
    unknown = 0
    rows = conn.execute("""WITH sources AS (
        SELECT src_ip, COUNT(*) AS hits, event_id, MAX(occurred_at) AS latest
        FROM soc_alerts WHERE occurred_at>=? GROUP BY src_ip)
        SELECT s.src_ip,s.hits,c.country,c.region,c.city,
            (SELECT d.location FROM policy_decisions d WHERE d.event_id=s.event_id
             AND d.decision<>'IGNORE' ORDER BY d.created_at DESC LIMIT 1) AS location
        FROM sources s LEFT JOIN ip_geo_cache c ON c.ip=s.src_ip""", (cutoff,))
    for row in rows:
        try:
            address = ipaddress.ip_address(row["src_ip"])
        except ValueError:
            continue
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        if not address.is_global or address.is_multicast or address.is_reserved:
            continue
        cached = "/".join(row[k] or "" for k in ("country", "region", "city"))
        point = (locate(cached) if row["city"] else None) or locate(row["location"])
        if not point:
            unknown += row["hits"]
            continue
        grouped[point][0] += row["hits"]
        grouped[point][1] += 1
    top = sorted(grouped.items(), key=lambda pair: -pair[1][0])[:10]
    return [{"location": name, "lon": lon, "lat": lat, "events": hits, "sources": ips}
            for (name, lon, lat), (hits, ips) in top], unknown
