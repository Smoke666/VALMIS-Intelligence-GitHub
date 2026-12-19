#!/usr/bin/env python3

import json
import os
import sqlite3
import tempfile
import time
from datetime import datetime, timezone

DB = "/var/lib/valmis-network-intelligence/network.sqlite"
OUT = "/var/lib/valmis-threatmap-private"
TARGET = OUT + "/private.json"

PERIODS = {
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
    "all": None,
}

SCOPE = """
    source_global = 1
    AND direction IN ('WAN_INPUT','WAN_FORWARD')
    AND action IN ('ACCEPT','DROP')
    AND source_ip IS NOT NULL
"""

def iso(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(
        ts, timezone.utc
    ).isoformat()

def generate(db, period, seconds, now, first, last):
    cutoff = max(0, now - seconds) if seconds else 0
    condition = SCOPE + " AND event_time >= ? AND event_time <= ?"
    params = (cutoff, now)

    rows = db.execute(f"""
        SELECT
            n.source_ip AS ip,
            g.country AS country,
            g.asn AS asn,
            g.latitude AS lat,
            g.longitude AS lon,
            n."accept",
            n."drop",
            n."accept" + n."drop" AS total
        FROM (
            SELECT
                source_ip,
                SUM(CASE WHEN action='ACCEPT' THEN 1 ELSE 0 END) AS "accept",
                SUM(CASE WHEN action='DROP' THEN 1 ELSE 0 END) AS "drop"
            FROM network_events
            WHERE {condition}
            GROUP BY source_ip
        ) n
        LEFT JOIN network_geoip_cache g
            ON g.ip = n.source_ip
        ORDER BY total DESC, ip
    """, params)

    sources = [dict(row) for row in rows]

    rows = db.execute(f"""
        SELECT
            destination_port AS port,
            SUM(CASE WHEN action='ACCEPT' THEN 1 ELSE 0 END) AS "accept",
            SUM(CASE WHEN action='DROP' THEN 1 ELSE 0 END) AS "drop",
            COUNT(*) AS total
        FROM network_events
        WHERE {condition}
          AND destination_port BETWEEN 1 AND 65535
        GROUP BY destination_port
        ORDER BY total DESC
    """, params)

    ports = [dict(row) for row in rows]

    rows = db.execute(f"""
        SELECT
            COALESCE(protocol, 'UNKNOWN') AS protocol,
            SUM(CASE WHEN action='ACCEPT' THEN 1 ELSE 0 END) AS "accept",
            SUM(CASE WHEN action='DROP' THEN 1 ELSE 0 END) AS "drop"
        FROM network_events
        WHERE {condition}
        GROUP BY protocol
    """, params)

    protocols = [dict(row) for row in rows]

    accept = sum(r["accept"] for r in sources)
    drop = sum(r["drop"] for r in sources)

    return {
        "period": period,
        "updated_at": iso(now),
        "history_available_from": iso(first),
        "history_available_until": iso(last),
        "history_partial": (
            seconds is not None
            and (first is None or first > cutoff)
        ),
        "totals": {
            "accept": accept,
            "drop": drop,
        },
        "sources": sources,
        "ports": ports,
        "protocols": protocols,
    }

def main():
    now = int(time.time())

    db = sqlite3.connect(
        f"file:{DB}?mode=ro",
        uri=True,
        timeout=10,
    )

    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")

    try:
        db.execute("BEGIN")

        first, last = db.execute("""
            SELECT MIN(event_time), MAX(event_time)
            FROM network_events
        """).fetchone()

        snapshot = {
            "source": "VALMIS Network Intelligence",
            "generated_at": iso(now),
            "generated_epoch": now,
            "last_event_epoch": last,
            "scope": "Global-source inbound WAN events",
            "periods": {},
        }

        for period, seconds in PERIODS.items():
            entry = generate(
                db, period, seconds,
                now, first, last
            )

            snapshot["periods"][period] = entry

            print(
                period,
                "| ACCEPT =", entry["totals"]["accept"],
                "| DROP =", entry["totals"]["drop"],
                "| IP uniques =", len(entry["sources"]),
                "| Ports =", len(entry["ports"]),
                flush=True,
            )

        db.rollback()

    finally:
        db.close()

    fd, path = tempfile.mkstemp(
        prefix=".private-",
        dir=OUT,
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(
                snapshot,
                handle,
                separators=(",", ":"),
                allow_nan=False,
            )
            handle.flush()
            os.fsync(handle.fileno())

        os.chmod(path, 0o640)
        os.replace(path, TARGET)

    finally:
        if os.path.exists(path):
            os.unlink(path)

    print("OK : export prive atomique")

if __name__ == "__main__":
    main()
