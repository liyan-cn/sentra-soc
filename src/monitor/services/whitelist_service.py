from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta

from monitor.common.firewall_sync import DEFAULT_SYNC_TARGET, ENFORCEMENT_SETTING, SYNC_SETTING


def find_whitelist_match(conn, ip: str, now_iso: str):
    address = ipaddress.ip_address(ip)
    rows = conn.execute(
        """SELECT id,network,reason,expires_at FROM whitelist_entries
        WHERE enabled=1 AND (expires_at IS NULL OR expires_at>?)""", (now_iso,)
    ).fetchall()
    best = None
    best_prefix = -1
    for row in rows:
        try:
            network = ipaddress.ip_network(row["network"], strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network and network.prefixlen > best_prefix:
            best, best_prefix = row, network.prefixlen
    if best:
        return best
    sync_cutoff = (datetime.fromisoformat(now_iso) - timedelta(minutes=5)).isoformat()
    default = json.dumps(DEFAULT_SYNC_TARGET)
    return conn.execute(
        """SELECT id,ip AS network,reason,expires_at FROM firewall_list_entries
           WHERE list_type='whitelist' AND direction='src' AND ip=? AND lower(protocol)='any'
             AND synced_at>=? AND permanent=1
             AND COALESCE((SELECT value_json FROM runtime_settings WHERE name=?),?) =
                 COALESCE((SELECT value_json FROM runtime_settings WHERE name=?),?) LIMIT 1""",
        (str(address), sync_cutoff, SYNC_SETTING, default, ENFORCEMENT_SETTING, default),
    ).fetchone()



def internal_whitelist_pair(conn, src, dst, now_iso):
    """One non-public endpoint and the opposite endpoint on the effective whitelist."""
    try:
        left, right = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    except ValueError:
        return None
    if not right.is_global or right.is_multicast:
        hit = find_whitelist_match(conn, str(left), now_iso)
        if hit:
            return hit
    if not left.is_global or left.is_multicast:
        return find_whitelist_match(conn, str(right), now_iso)
    return None
