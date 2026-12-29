from __future__ import annotations

import logging
import time

from monitor.common.logging import configure_logging
from monitor.common.firewall_sync import selected_sync_target_id, sync_password, sync_targets
from monitor.domain.models import utc_now
from monitor.infrastructure.firewall import HuaweiFirewallClient
from .runtime import build_runtime, heartbeat, install_shutdown_handlers


def store_verified_lists(conn, snapshots, now, tick):
    """Publish complete, verified snapshots for just the supplied lists in the caller's transaction."""
    # A slower scheduled pull must not overwrite a newer manual refresh, even for empty lists.
    saved = conn.execute("""SELECT updated_at,value_json FROM runtime_settings
                            WHERE name='firewall_snapshot'""").fetchone()
    if saved and (saved[0] > now or (saved[0] == now and saved[1].isdigit() and int(saved[1]) >= tick)):
        return False
    conn.execute("""INSERT INTO runtime_settings(name,value_json,updated_at)
                    VALUES('firewall_snapshot',?,?) ON CONFLICT(name)
                    DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""", (str(tick), now))
    for list_type, items in snapshots.items():
        seen = []
        for item in items:
            entry_id = f"fw:{list_type}:{item['direction']}:{item['ip']}:{item['protocol']}"
            seen.append(entry_id)
            conn.execute(
                """INSERT INTO firewall_list_entries(
                   id,list_type,direction,ip,protocol,reason,inserted_at,age_time,expires_at,
                   permanent,hit_count,description,synced_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET reason=excluded.reason,
                   inserted_at=excluded.inserted_at,age_time=excluded.age_time,
                   expires_at=excluded.expires_at,permanent=excluded.permanent,
                   hit_count=excluded.hit_count,description=excluded.description,synced_at=excluded.synced_at""",
                (entry_id, list_type, item["direction"], item["ip"], item["protocol"],
                 item["reason"], item["inserted_at"], item["age_time"], item["expires_at"],
                 int(item["permanent"]), item["hit_count"], item["description"], now),
            )
        if seen:
            placeholders = ",".join("?" for _ in seen)
            conn.execute(
                f"DELETE FROM firewall_list_entries WHERE list_type=? AND id NOT IN ({placeholders})",  # SQL structure uses fixed internal identifiers/clauses; values are bound separately.  # nosec B608
                (list_type, *seen),
            )
        else:
            conn.execute("DELETE FROM firewall_list_entries WHERE list_type=?", (list_type,))
    return True


def sync_once(db, firewall: HuaweiFirewallClient, target_id: str | None = None, *,
              settings=None, after_sync=None) -> dict | None:
    now = utc_now().isoformat()
    # The API and worker share a host. Its wall clock can repeat within one tick.
    tick = time.monotonic_ns()
    snapshots = {
        list_type: firewall.list_items(list_type)
        for list_type in ("blacklist", "whitelist")
    }
    with db.transaction(immediate=True) as conn:
        if target_id is not None and selected_sync_target_id(conn) != target_id:
            return None
        if settings is not None and sync_targets(settings, conn).get(target_id) != firewall.config:
            return None
        if not store_verified_lists(conn, snapshots, now, tick):
            return None
        if after_sync:
            after_sync(conn, now)
    return {key: len(value) for key, value in snapshots.items()}


def run():
    settings, db, _ = build_runtime()
    stopping = install_shutdown_handlers()
    cfg = settings.section("firewall")
    logger = logging.getLogger("firewall-sync-worker")
    while not stopping.is_set():
        interval = max(5, int(cfg.get("sync_interval_seconds", 15)))
        target_id = None
        try:
            with db.connect() as conn:
                target_id = selected_sync_target_id(conn)
                target = sync_targets(settings, conn).get(target_id)
            if target is None:
                heartbeat(db, "firewall-sync", status="waiting", details={"target_id": target_id})
            else:
                interval = max(5, int(target.get("sync_interval_seconds", interval)))
                firewall = HuaweiFirewallClient(target, sync_password(settings, target))
                counts = sync_once(db, firewall, target_id, settings=settings)
                if counts is not None:
                    heartbeat(db, "firewall-sync", details={**counts, "target_id": target_id})
        except Exception as exc:
            logger.exception("firewall list pull failed")
            heartbeat(db, "firewall-sync", status="degraded",
                      details={"error": str(exc)[:500], "target_id": target_id})
        stopping.wait(interval)


def main():
    configure_logging()
    run()


if __name__ == "__main__":
    main()
