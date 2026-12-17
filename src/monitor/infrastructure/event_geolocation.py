"""Resolve missing event locations from local data at presentation time."""

import ipaddress

from monitor.infrastructure.offline_geo import xdb_region


_UNKNOWN = {"", "-", "--", "0", "unknown", "n/a", "null", "未知", "归属地未知"}
_PUBLIC_PLACEHOLDERS = _UNKNOWN | {"internal", "内网", "内网地址"}


def _location(parts):
    return "/".join(dict.fromkeys(str(part).strip() for part in parts
                                  if str(part or "").strip().casefold() not in _UNKNOWN))


def enrich_source_locations(db, conn, rows):
    unresolved = []
    for row in rows:
        candidates = (row.get("source_location"), row.pop("legacy_source_location", None),
                      row.pop("decision_source_location", None))
        source = str(row.get("src_ip") or "").strip()
        if source.casefold() in _UNKNOWN:
            row["source_location"] = "NO_SOURCE_IP"
            continue
        try:
            address = ipaddress.ip_address(source)
        except ValueError:
            row["source_location"] = "INVALID_SOURCE_IP"
            continue
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.is_unspecified:
            row["source_location"] = "NO_SOURCE_IP"
        elif not address.is_global or address.is_multicast:
            row["source_location"] = "INTERNAL"
        else:
            location = next((candidate.strip() for candidate in candidates
                             if isinstance(candidate, str)
                             and candidate.strip().casefold() not in _PUBLIC_PLACEHOLDERS), None)
            if location:
                row["source_location"] = location
            else:
                unresolved.append((row, address))
    addresses = tuple(dict.fromkeys(str(address) for _, address in unresolved))
    if not addresses:
        return
    values = ",".join("?" for _ in addresses)
    cached = {
        row["ip"]: _location((row["country"], row["region"], row["city"]))
        for row in conn.execute(
            f"SELECT ip,country,region,city FROM ip_geo_cache WHERE ip IN ({values})", addresses,  # nosec B608
        )
    }
    for row, address in unresolved:
        key = str(address)
        if not cached.get(key):
            cached[key] = _location(xdb_region(db, address) or ()) or "UNKNOWN"
        row["source_location"] = cached[key]
