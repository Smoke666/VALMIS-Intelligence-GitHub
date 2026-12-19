#!/bin/python3

import argparse
import fcntl
import ipaddress
import json
import os
import sqlite3
import statistics
import time

from pathlib import Path

PRIVATE = Path(
    "/volume1/hive-web-private/intelligence"
)

ROOT = PRIVATE / "exfiltration"
NETWORK = PRIVATE / "network/network.sqlite"
BEHAVIOR = PRIVATE / "behavior/behavior.sqlite"
DB = ROOT / "exfiltration.sqlite"
CONFIG = ROOT / "configuration.json"

SCHEMA = """
CREATE TABLE IF NOT EXISTS transfer_minutes (
    ts INTEGER PRIMARY KEY,
    ingress_tx_bytes INTEGER NOT NULL,
    egress_tx_bytes INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL,
    stable_tx_bytes INTEGER NOT NULL,
    probable_tx_bytes INTEGER NOT NULL,
    ambiguous_tx_bytes INTEGER NOT NULL,
    unknown_tx_bytes INTEGER NOT NULL,
    intervals INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS destination_minutes (
    ts INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    direction TEXT NOT NULL,
    tx_bytes INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL,
    PRIMARY KEY(ts,remote_ip,direction)
);

CREATE TABLE IF NOT EXISTS process_minutes (
    ts INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    confidence TEXT NOT NULL,
    direction TEXT NOT NULL,
    tx_bytes INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL,
    PRIMARY KEY(ts,process_name,confidence,direction)
);

CREATE TABLE IF NOT EXISTS exfiltration_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS exfil_destination_ts
ON destination_minutes(remote_ip,ts);

CREATE INDEX IF NOT EXISTS exfil_process_ts
ON process_minutes(process_name,ts);
"""


def readonly(path):

    db = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )

    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("BEGIN")

    return db


def public_ip(value):

    try:

        ip = ipaddress.ip_address(value)

        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                ip = ip.ipv4_mapped

        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
        ):
            return None

        return str(ip)

    except ValueError:
        return None


def safe_name(value):

    if not value:
        return "[unknown]"

    return "".join(
        c for c in str(value)
        if c.isprintable()
    )[:128] or "[unknown]"


def percentile(values, fraction):

    values = sorted(values)

    if not values:
        return None

    position = (len(values) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)

    return (
        values[lower]
        + (values[upper] - values[lower])
        * (position - lower)
    )


def describe(values):

    values = list(values)

    if not values:
        return {"samples": 0}

    median = statistics.median(values)

    return {
        "samples": len(values),
        "median": median,
        "mad": statistics.median(
            abs(value - median)
            for value in values
        ),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "maximum": max(values)
    }


def publish(payload):

    path = ROOT / "status.json"
    tmp = ROOT / ".status.tmp"

    with tmp.open("w") as stream:

        json.dump(
            payload,
            stream,
            indent=2,
            allow_nan=False
        )

        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())

    tmp.chmod(0o600)
    os.replace(tmp, path)


def aggregate(db, network, start, end):

    from collections import defaultdict

    minutes = defaultdict(lambda: [0] * 8)
    destinations = defaultdict(lambda: [0, 0])
    processes = defaultdict(lambda: [0, 0])

    confidence_index = {
        "stable": 3,
        "probable": 4,
        "ambiguous": 5,
        "unknown": 6
    }

    rejected = 0

    rows = network.execute("""
        SELECT ts,remote_ip,direction,
               confidence,process_name,
               rx_bytes,tx_bytes
        FROM transfer_production_samples
        WHERE ts >= ? AND ts < ?
        ORDER BY ts
    """, (start, end))

    for ts, address, direction, confidence, name, rx, tx in rows:

        ip = public_ip(address)

        if ip is None:
            rejected += 1
            continue

        if direction not in ("ingress", "egress"):
            raise RuntimeError("Invalid direction")

        if rx < 0 or tx < 0:
            raise RuntimeError("Invalid byte counters")

        if confidence not in confidence_index:
            confidence = "unknown"

        minute = ts // 60 * 60
        item = minutes[minute]

        item[0 if direction == "ingress" else 1] += tx
        item[2] += rx
        item[confidence_index[confidence]] += tx

        dest = destinations[(minute, ip, direction)]
        dest[0] += tx
        dest[1] += rx

        process = processes[(
            minute,
            safe_name(name),
            confidence,
            direction
        )]

        process[0] += tx
        process[1] += rx

    for ts, count in network.execute("""
        SELECT (ts / 60) * 60,COUNT(*)
        FROM transfer_production_intervals
        WHERE ts >= ? AND ts < ?
        GROUP BY ts / 60
    """, (start, end)):

        minutes[ts][7] = count

    for table in (
        "transfer_minutes",
        "destination_minutes",
        "process_minutes"
    ):

        db.execute(
            "DELETE FROM " + table +
            " WHERE ts >= ? AND ts < ?",
            (start, end)
        )

    db.executemany("""
        INSERT INTO transfer_minutes
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (
        (ts,) + tuple(values)
        for ts, values in minutes.items()
    ))

    db.executemany("""
        INSERT INTO destination_minutes
        VALUES (?,?,?,?,?)
    """, (
        key + tuple(values)
        for key, values in destinations.items()
    ))

    db.executemany("""
        INSERT INTO process_minutes
        VALUES (?,?,?,?,?,?)
    """, (
        key + tuple(values)
        for key, values in processes.items()
    ))

    return {
        "minutes": len(minutes),
        "destination_groups": len(destinations),
        "process_groups": len(processes),
        "excluded_nonpublic_rows": rejected
    }


# VALMIS_TRANSFER_BEHAVIOR_INTEGRATION
import transfer_behavior

def self_test():
    transfer_behavior.self_test()

    assert public_ip("10.77.0.101") is None
    assert public_ip("127.0.0.1") is None
    assert public_ip("::1") is None
    assert public_ip("8.8.8.8") == "8.8.8.8"
    assert public_ip("::ffff:8.8.8.8") == "8.8.8.8"

    assert percentile([1, 2, 3], 0.5) == 2
    assert describe([5] * 200)["mad"] == 0

    source = sqlite3.connect(":memory:")

    source.executescript("""
        CREATE TABLE transfer_production_samples (
            ts INTEGER,
            remote_ip TEXT,
            direction TEXT,
            confidence TEXT,
            process_name TEXT,
            rx_bytes INTEGER,
            tx_bytes INTEGER
        );

        CREATE TABLE transfer_production_intervals (
            ts INTEGER PRIMARY KEY
        );
    """)

    source.executemany("""
        INSERT INTO transfer_production_samples
        VALUES (?,?,?,?,?,?,?)
    """, [
        (61, "8.8.8.8", "egress", "stable",
         "test", 100, 1000),

        (62, "1.1.1.1", "ingress", "unknown",
         None, 50, 500),

        (63, "10.77.0.90", "egress", "stable",
         "test", 0, 99999)
    ])

    source.execute("""
        INSERT INTO transfer_production_intervals
        VALUES (61)
    """)

    target = sqlite3.connect(":memory:")
    target.executescript(SCHEMA)

    result = aggregate(target, source, 60, 120)

    assert result["excluded_nonpublic_rows"] == 1

    row = target.execute("""
        SELECT ingress_tx_bytes,
               egress_tx_bytes,
               stable_tx_bytes,
               unknown_tx_bytes
        FROM transfer_minutes
    """).fetchone()

    assert row == (500, 1000, 1000, 500)

    aggregate(target, source, 60, 120)

    assert target.execute("""
        SELECT COUNT(*) FROM transfer_minutes
    """).fetchone()[0] == 1

    assert target.execute("""
        SELECT SUM(tx_bytes)
        FROM destination_minutes
    """).fetchone()[0] == 1500

    source.close()
    target.close()

    print("Exfiltration synthetic tests : OK")


def run():

    started = time.monotonic()
    now = int(time.time())

    config = json.loads(CONFIG.read_text())

    if (
        config["mode"] != "observation"
        or config["automatic_blocking"] is not False
        or config["public_remote_ip_only"] is not True
    ):
        raise RuntimeError("Unsafe configuration")

    days = int(config["retention_days"])

    if not 1 <= days <= 30:
        raise RuntimeError("Invalid retention")

    network = readonly(NETWORK)
    behavior = readonly(BEHAVIOR)

    db = sqlite3.connect(DB, timeout=10)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA trusted_schema=OFF")
    db.executescript(SCHEMA)

    end = now // 60 * 60
    since = end - days * 86400

    last = db.execute("""
        SELECT value
        FROM exfiltration_metadata
        WHERE key='last_end'
    """).fetchone()

    # Rebuild a short overlap to include late samples.
    start = since if last is None else max(
        since,
        int(last[0]) - 600
    )

    if start > end:
        raise RuntimeError("Clock regression")

    with db:

        result = aggregate(
            db, network, start, end
        )

        for table in (
            "transfer_minutes",
            "destination_minutes",
            "process_minutes"
        ):

            db.execute(
                "DELETE FROM " + table + " WHERE ts < ?",
                (since,)
            )

        db.execute("""
            INSERT OR REPLACE
            INTO exfiltration_metadata
            VALUES ('last_end',?)
        """, (str(end),))

    latest = network.execute("""
        SELECT MAX(ts)
        FROM transfer_production_intervals
    """).fetchone()[0]

    qualified = list(behavior.execute("""
        SELECT ts,egress_tx_bytes
        FROM network_minutes
        WHERE ts >= ? AND ts < ?
          AND coverage >= ?
        ORDER BY ts
    """, (
        end - 7 * 86400,
        end - 120,
        config["minimum_coverage"]
    )))

    history_hours = (
        (qualified[-1][0] - qualified[0][0]) / 3600
        if len(qualified) > 1 else 0
    )

    mature = (
        len(qualified) >= config["minimum_baseline_samples"]
        and history_hours >= config["warmup_hours"]
    )

    totals = db.execute("""
        SELECT
            COALESCE(SUM(ingress_tx_bytes),0),
            COALESCE(SUM(egress_tx_bytes),0),
            COALESCE(SUM(rx_bytes),0),
            COALESCE(SUM(stable_tx_bytes),0),
            COALESCE(SUM(probable_tx_bytes),0),
            COALESCE(SUM(ambiguous_tx_bytes),0),
            COALESCE(SUM(unknown_tx_bytes),0)
        FROM transfer_minutes
        WHERE ts >= ?
    """, (end - 3600,)).fetchone()

    tx_total = totals[0] + totals[1]

    assert tx_total == sum(totals[3:7])

    payload = {
        "state": "healthy",
        "mode": "observation",
        "automatic_blocking": False,
        "updated_at": now,
        "scope": "public_remote_ip_only",
        "coverage": "sampled_partial",
        "live_detection": False,
        "learning_state": (
            "provisional_baseline"
            if mature else "learning"
        ),
        "qualified_minutes": len(qualified),
        "history_hours": round(history_hours, 3),
        "minimum_samples": config[
            "minimum_baseline_samples"
        ],
        "latest_source_age": (
            now - latest if latest else None
        ),
        "aggregation": result,
        "baseline": describe(
            row[1] for row in qualified
        ),
        "last_hour": {
            "ingress_response_tx_bytes": totals[0],
            "egress_tx_bytes": totals[1],
            "rx_bytes": totals[2],
            "stable_tx_bytes": totals[3],
            "probable_tx_bytes": totals[4],
            "ambiguous_tx_bytes": totals[5],
            "unknown_tx_bytes": totals[6]
        },
        "stored_minutes": db.execute("""
            SELECT COUNT(*) FROM transfer_minutes
        """).fetchone()[0],
        "confirmed_exfiltration": False,
        "duration_seconds": round(
            time.monotonic() - started, 3
        )
    }

    if latest is None or now - latest > 60:
        payload["state"] = "deferred_stale_source"

    payload["transfer_behavior"] = transfer_behavior.update(
        db, behavior, now, config
    )

    payload["learning_state"] = payload[
        "transfer_behavior"
    ]["learning_state"]

    payload["live_detection"] = payload[
        "transfer_behavior"
    ]["live_detection"]

    db.close()
    network.close()
    behavior.close()

    DB.chmod(0o600)
    publish(payload)

    print(json.dumps(payload, indent=2))


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--self-test",
        action="store_true"
    )

    parser.add_argument(
        "--once",
        action="store_true"
    )

    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if not args.once:
        parser.error("--once required")

    with (ROOT / "engine.lock").open("a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        run()


if __name__ == "__main__":
    main()
