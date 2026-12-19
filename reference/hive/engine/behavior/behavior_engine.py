#!/bin/python3

import argparse
import fcntl
import ipaddress
import json
import math
import os
import sqlite3
import statistics
import tempfile
import time

from pathlib import Path

os.umask(0o077)

PRIVATE = Path(
    "/volume1/hive-web-private/intelligence"
)

RUNTIME = Path(
    "/volume1/hive-web-runtime/valmis/intelligence"
)

STATE = PRIVATE / "behavior"

CONFIG = STATE / "configuration.json"
DATABASE = STATE / "behavior.sqlite"
STATUS = STATE / "status.json"

SCHEMA = """
CREATE TABLE IF NOT EXISTS baseline_metrics (
    source TEXT NOT NULL,
    metric TEXT NOT NULL,
    samples INTEGER NOT NULL,
    median REAL NOT NULL,
    mad REAL NOT NULL,
    p95 REAL NOT NULL,
    p99 REAL NOT NULL,
    maximum REAL NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(source,metric)
);

CREATE TABLE IF NOT EXISTS network_minutes (
    ts INTEGER PRIMARY KEY,
    coverage REAL NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    egress_tx_bytes INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS observed_entities (
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    observations INTEGER NOT NULL,
    PRIMARY KEY(entity_type,entity_value)
);

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    source TEXT NOT NULL,
    rule TEXT NOT NULL,
    entity TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    measured REAL,
    threshold REAL,
    detail TEXT NOT NULL,
    UNIQUE(ts,source,rule,entity)
);

CREATE INDEX IF NOT EXISTS observations_ts
ON observations(ts);

CREATE INDEX IF NOT EXISTS entities_last_seen
ON observed_entities(last_seen);
"""


def readonly(path):
    db = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )

    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("BEGIN")

    return db


def public_ip(value):
    try:
        ip = ipaddress.ip_address(value)

        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped

        if (
            ip.is_global
            and not ip.is_multicast
            and not ip.is_reserved
            and not ip.is_loopback
            and not ip.is_link_local
        ):
            return str(ip)

    except ValueError:
        pass

    return None


def safe_name(value):
    if not value:
        return None

    value = "".join(
        c for c in str(value)
        if c.isprintable()
    )[:80]

    return value or None


def atomic_json(path, payload):
    fd, filename = tempfile.mkstemp(
        prefix=".behavior-",
        dir=str(path.parent)
    )

    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(
                payload,
                handle,
                indent=2,
                allow_nan=False
            )
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        os.chmod(filename, 0o600)
        os.replace(filename, path)

    finally:
        if os.path.exists(filename):
            os.unlink(filename)


def percentile(values, p):
    position = (len(values) - 1) * p
    low = int(position)
    high = min(low + 1, len(values) - 1)

    return values[low] + (
        values[high] - values[low]
    ) * (position - low)


def describe(values):
    values = sorted(float(v) for v in values)

    if not values:
        return None

    median = statistics.median(values)

    mad = statistics.median(
        abs(value - median)
        for value in values
    )

    return {
        "samples": len(values),
        "median": median,
        "mad": mad,
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "maximum": values[-1]
    }


def threshold(stats, floor, multiplier):
    return max(
        floor,
        stats["p99"],
        stats["median"] +
        multiplier * 1.4826 * stats["mad"]
    )


def resources():
    def cpu():
        with open("/proc/stat") as handle:
            values = list(map(
                int,
                handle.readline().split()[1:9]
            ))

        return sum(values), values[3] + values[4]

    total1, idle1 = cpu()
    time.sleep(1)
    total2, idle2 = cpu()

    delta = max(1, total2 - total1)

    cpu_percent = 100 * (
        1 - (idle2 - idle1) / delta
    )

    mem = {}

    with open("/proc/meminfo") as handle:
        for line in handle:
            key, value = line.split(":", 1)
            mem[key] = int(value.split()[0])

    memory_percent = 100 * (
        1 - mem["MemAvailable"] / mem["MemTotal"]
    )

    return {
        "cpu_percent": round(cpu_percent, 2),
        "memory_percent": round(memory_percent, 2)
    }


def save_metric(db, source, metric, values, now):
    stats = describe(values)

    if stats is None:
        return None

    db.execute("""
        INSERT OR REPLACE INTO baseline_metrics
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (
        source,
        metric,
        stats["samples"],
        stats["median"],
        stats["mad"],
        stats["p95"],
        stats["p99"],
        stats["maximum"],
        now
    ))

    return stats


def entity(db, kind, value, first, last, count):
    if not value:
        return

    db.execute("""
        INSERT INTO observed_entities
        VALUES (?,?,?,?,?)
        ON CONFLICT(entity_type,entity_value)
        DO UPDATE SET
            first_seen=MIN(
                first_seen,excluded.first_seen
            ),
            last_seen=MAX(
                last_seen,excluded.last_seen
            ),
            observations=excluded.observations
    """, (kind, value, first, last, count))


def observe(db, ts, source, rule, value,
            severity, confidence,
            measured, limit, detail):

    db.execute("""
        INSERT OR IGNORE INTO observations
        (
            ts,source,rule,entity,
            severity,confidence,
            measured,threshold,detail
        )
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (
        ts, source, rule, value,
        severity, confidence,
        measured, limit, detail
    ))


def network_minutes(network, since, end):
    rows = list(network.execute("""
        SELECT ts,interval_seconds,
               rx_bytes,tx_bytes,counter_resets
        FROM collection_intervals
        WHERE ts >= ? AND ts < ?
        ORDER BY ts
    """, (since - 60, end)))

    buckets = {}
    valid_intervals = set()

    previous = None

    for row in rows:
        ts = row["ts"]

        if previous is None:
            previous = ts
            continue

        gap = ts - previous
        expected = row["interval_seconds"]

        start = previous
        previous = ts

        # Do not interpret gaps as zero traffic.
        if (
            gap <= 0
            or expected <= 0
            or gap > expected * 1.5 + 2
            or row["counter_resets"] > 0
        ):
            continue

        valid_intervals.add(ts)

        # Split estimated coverage across minute boundaries.
        cursor = start

        while cursor < ts:
            minute = cursor // 60 * 60
            stop = min(ts, minute + 60)

            if since <= minute < end:
                item = buckets.setdefault(
                    minute,
                    {"coverage": 0, "rx": 0, "tx": 0}
                )

                item["coverage"] += stop - cursor

            cursor = stop

        # Byte totals remain assigned to the observation minute.
        minute = ts // 60 * 60

        if since <= minute < end:
            item = buckets.setdefault(
                minute,
                {"coverage": 0, "rx": 0, "tx": 0}
            )

            item["rx"] += row["rx_bytes"]
            item["tx"] += row["tx_bytes"]


    egress = {}

    for row in network.execute("""
        SELECT ts,SUM(tx_bytes)
        FROM internet_samples
        WHERE direction='egress'
          AND ts >= ? AND ts < ?
        GROUP BY ts
    """, (since, end)):

        if row[0] not in valid_intervals:
            continue

        minute = row[0] // 60 * 60

        egress[minute] = (
            egress.get(minute, 0) + row[1]
        )


    return [
        (
            minute,
            min(1.0, item["coverage"] / 60),
            item["rx"],
            item["tx"],
            egress.get(minute, 0)
        )
        for minute, item in sorted(buckets.items())
    ]


def collect_entities(db, network, process, geo, since):
    destinations = {}

    for row in network.execute("""
        SELECT remote_ip,MIN(ts),MAX(ts),COUNT(*)
        FROM internet_samples
        WHERE ts >= ?
        GROUP BY remote_ip
    """, (since,)):

        ip = public_ip(row[0])

        if not ip:
            continue

        first, last, count = row[1:]

        entity(
            db, "destination", ip,
            first, last, count
        )

        location = geo.execute("""
            SELECT country_code,asn
            FROM ip_geolocation
            WHERE ip=?
        """, (ip,)).fetchone()

        if location:
            for kind, value in (
                ("country", location[0]),
                ("asn", location[1])
            ):
                if value is None or value == "":
                    continue

                key = (kind, str(value))

                old = destinations.get(key)

                if old:
                    first_seen = min(old[0], first)
                    last_seen = max(old[1], last)
                    observations = old[2] + count
                else:
                    first_seen = first
                    last_seen = last
                    observations = count

                destinations[key] = (
                    first_seen,
                    last_seen,
                    observations
                )

    for (kind, value), times in destinations.items():
        entity(db, kind, value, *times)

    for row in process.execute("""
        SELECT process_name,remote_ip,
               MIN(ts),MAX(ts),COUNT(*)
        FROM process_samples
        WHERE ts >= ?
          AND process_name IS NOT NULL
        GROUP BY process_name,remote_ip
    """, (since,)):

        name = safe_name(row[0])
        ip = public_ip(row[1])

        if name and ip:
            entity(
                db,
                "process_destination",
                name + " | " + ip,
                row[2], row[3], row[4]
            )

    for row in process.execute("""
        SELECT process_name,MIN(ts),MAX(ts),COUNT(*)
        FROM process_samples
        WHERE ts >= ?
          AND process_name IS NOT NULL
        GROUP BY process_name
    """, (since,)):

        entity(
            db, "process", safe_name(row[0]),
            row[1], row[2], row[3]
        )



# VALMIS_ENTITY_INTELLIGENCE

ENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS behavior_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entity_events (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    event_type TEXT NOT NULL,
    confidence TEXT NOT NULL,
    learning_state TEXT NOT NULL,
    previous_seen INTEGER,
    detail TEXT NOT NULL,
    UNIQUE(entity_type,entity_value,event_type,ts)
);

CREATE INDEX IF NOT EXISTS entity_events_ts
ON entity_events(ts);

CREATE INDEX IF NOT EXISTS entity_events_entity
ON entity_events(entity_type,entity_value,ts);
"""


def meta_get(db, key, default=None):
    row = db.execute("""
        SELECT value FROM behavior_metadata
        WHERE key=?
    """, (key,)).fetchone()

    return row[0] if row else default


def meta_set(db, key, value):
    db.execute("""
        INSERT OR REPLACE INTO behavior_metadata
        VALUES (?,?)
    """, (key, str(value)))


def entity_snapshot(db):
    return {
        (row[0], row[1]): {
            "first_seen": row[2],
            "last_seen": row[3],
            "observations": row[4]
        }
        for row in db.execute("""
            SELECT entity_type,entity_value,
                   first_seen,last_seen,observations
            FROM observed_entities
        """)
    }


def classify_entity(kind, previous, current,
                    checkpoint, now):

    # GeoIP is contextual enrichment.
    # A newly resolved country or ASN is not
    # automatically a newly observed network event.

    if kind in ("country", "asn"):
        return None

    if current["last_seen"] > now:
        return None

    if previous is None:

        if current["first_seen"] > checkpoint:
            return "new"

        return None

    if (
        current["last_seen"] >
        previous["last_seen"]
        and current["last_seen"] > checkpoint
        and current["last_seen"] -
            previous["last_seen"] >= 7 * 86400
    ):
        return "reappearance_candidate"

    return None


def entity_event(db, kind, value, event_type,
                 ts, previous, mature):

    confidence = (
        "limited" if mature else "learning"
    )

    learning_state = (
        "provisional_baseline"
        if mature else "learning"
    )

    detail = (
        "Newly observed entity; not evidence of compromise"
        if event_type == "new"
        else "Possible reappearance after observation gap"
    )

    db.execute("""
        INSERT OR IGNORE INTO entity_events
        (
            ts,entity_type,entity_value,event_type,
            confidence,learning_state,
            previous_seen,detail
        )
        VALUES (?,?,?,?,?,?,?,?)
    """, (
        ts, kind, value, event_type,
        confidence, learning_state,
        previous["last_seen"] if previous else None,
        detail
    ))


def detect_entities(db, previous, now, mature):

    checkpoint = meta_get(
        db, "entity_checkpoint"
    )

    current = entity_snapshot(db)

    # First execution initializes memory.
    # Existing historical entities do not generate alerts.

    if checkpoint is None:

        meta_set(db, "entity_checkpoint", now)

        return {
            "state": "initialized",
            "new": 0,
            "reappearance_candidates": 0
        }

    checkpoint = int(checkpoint)

    if now < checkpoint:
        raise RuntimeError(
            "System clock moved backwards"
        )

    counts = {
        "state": "observing",
        "new": 0,
        "reappearance_candidates": 0
    }

    for (kind, value), item in current.items():

        old = previous.get((kind, value))

        event_type = classify_entity(
            kind, old, item, checkpoint, now
        )

        if event_type is None:
            continue

        entity_event(
            db, kind, value,
            event_type,
            item["first_seen"]
                if event_type == "new"
                else item["last_seen"],
            old, mature
        )

        if event_type == "new":
            counts["new"] += 1
        else:
            counts["reappearance_candidates"] += 1

    meta_set(db, "entity_checkpoint", now)

    return counts


def update_network_minutes(db, network, since, end):

    # Rebuild once after the aggregation correction.
    # Subsequent executions revisit the last ten minutes.

    initialized = meta_get(
        db, "network_aggregation_initialized"
    )

    latest = db.execute("""
        SELECT MAX(ts) FROM network_minutes
    """).fetchone()[0]

    if initialized != "1" or latest is None:
        refresh_since = since
    else:
        refresh_since = max(
            since, latest - 600
        )

    fresh = network_minutes(
        network, refresh_since, end
    )

    db.execute("""
        DELETE FROM network_minutes
        WHERE ts >= ?
    """, (refresh_since,))

    db.executemany("""
        INSERT OR REPLACE INTO network_minutes
        VALUES (?,?,?,?,?)
    """, fresh)

    meta_set(
        db,
        "network_aggregation_initialized",
        "1"
    )

    return list(db.execute("""
        SELECT ts,coverage,rx_bytes,
               tx_bytes,egress_tx_bytes
        FROM network_minutes
        WHERE ts >= ? AND ts < ?
        ORDER BY ts
    """, (since, end)))


def entity_self_test():

    now = 1000000
    checkpoint = now - 60

    recent = {
        "first_seen": now - 10,
        "last_seen": now - 5,
        "observations": 1
    }

    historical = {
        "first_seen": now - 1000,
        "last_seen": now - 5,
        "observations": 10
    }

    assert classify_entity(
        "destination", None,
        recent, checkpoint, now
    ) == "new"

    assert classify_entity(
        "process", None,
        recent, checkpoint, now
    ) == "new"

    assert classify_entity(
        "destination", None,
        historical, checkpoint, now
    ) is None

    assert classify_entity(
        "country", None,
        recent, checkpoint, now
    ) is None

    assert classify_entity(
        "asn", None,
        recent, checkpoint, now
    ) is None

    assert classify_entity(
        "destination", recent,
        recent, checkpoint, now
    ) is None

    old = {
        "first_seen": now - 800000,
        "last_seen": now - 700000,
        "observations": 4
    }

    assert classify_entity(
        "destination", old,
        historical, checkpoint, now
    ) == "reappearance_candidate"

    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA + ENTITY_SCHEMA)

    for _ in range(2):
        entity_event(
            db, "process", "synthetic",
            "new", now, None, False
        )

    assert db.execute("""
        SELECT COUNT(*) FROM entity_events
    """).fetchone()[0] == 1

    db.close()

    print("Entity Intelligence tests : OK")


# VALMIS_TEMPORAL_MODULE_INTEGRATION
import temporal_intelligence as temporal_module
# VALMIS_HTTP_ANOMALY_INTEGRATION
import http_anomaly as http_anomaly_module
# VALMIS_HTTP_CONTEXT_INTEGRATION
import http_context as http_context_module


def self_test():
    assert public_ip("10.77.0.101") is None
    assert public_ip("127.0.0.1") is None
    assert public_ip("::1") is None
    assert public_ip("224.0.0.1") is None
    assert public_ip("8.8.8.8") == "8.8.8.8"

    stats = describe([100] * 100)

    assert stats["median"] == 100
    assert stats["mad"] == 0
    assert threshold(stats, 65536, 8) == 65536

    assert 500 < threshold(stats, 65536, 8)
    assert 1000000 > threshold(stats, 65536, 8)

    assert describe([]) is None
    assert percentile([0, 100], 0.5) == 50

    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA)

    for _ in range(2):
        observe(
            db, 1000, "test", "synthetic",
            "test", "medium", "low",
            1000000, 65536, "Synthetic test"
        )

    assert db.execute(
        "SELECT COUNT(*) FROM observations"
    ).fetchone()[0] == 1

    db.close()

    entity_self_test()
    temporal_module.self_test()
    http_anomaly_module.self_test()
    print("Tests synthetiques : OK")


def run():
    started = time.monotonic()
    now = int(time.time())

    config = json.loads(CONFIG.read_text())

    if (
        config["mode"] != "observation"
        or config["automatic_blocking"] is not False
    ):
        raise RuntimeError("Observation mode required")

    if not 0 < config["minimum_coverage"] <= 1:
        raise RuntimeError("Invalid coverage")

    if not 1 <= config["baseline_days"] <= 30:
        raise RuntimeError("Invalid baseline duration")

    if not 1 <= config["retention_days"] <= 30:
        raise RuntimeError("Invalid retention")

    resource = resources()

    if (
        resource["cpu_percent"] >
        config["cpu_threshold"]
        or resource["memory_percent"] >
        config["memory_threshold"]
    ):
        payload = {
            "state": "deferred_overload",
            "updated_at": now,
            "resources": resource
        }

        atomic_json(STATUS, payload)
        print(json.dumps(payload, indent=2))
        return

    db = sqlite3.connect(DATABASE, timeout=10)

    os.chmod(DATABASE, 0o600)

    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=10000")
    db.executescript(
        SCHEMA + ENTITY_SCHEMA + temporal_module.SCHEMA + http_context_module.SCHEMA
    )

    network = readonly(
        PRIVATE / "network/network.sqlite"
    )

    process = readonly(
        PRIVATE / "process/process.sqlite"
    )

    http = readonly(
        RUNTIME / "state/intelligence.sqlite"
    )

    geo = readonly(
        RUNTIME / "cache/geoip/geoip.sqlite"
    )

    try:
        end = now // 60 * 60

        since = end - (
            config["retention_days"] * 86400
        )

        minutes = update_network_minutes(
            db, network, since, end
        )

        # The newest complete minute may still lack
        # its closing observation. Exclude it.
        target = end - 120

        # Network minutes already updated incrementally.

        baseline_since = target - (
            config["baseline_days"] * 86400
        )

        historical = [
            row for row in minutes
            if baseline_since <= row[0] < target
            and row[1] >= config["minimum_coverage"]
        ]

        span = (
            historical[-1][0] - historical[0][0]
            if len(historical) > 1 else 0
        )

        mature = (
            len(historical) >=
            config["minimum_baseline_samples"]
            and span >=
            config["warmup_hours"] * 3600 - 60
        )

        network_stats = {}

        for index, metric in (
            (2, "rx_bytes"),
            (3, "tx_bytes"),
            (4, "egress_tx_bytes")
        ):
            stats = save_metric(
                db,
                "network",
                metric,
                [row[index] for row in historical],
                now
            )

            if stats:
                network_stats[metric] = stats

        current = next(
            (
                row for row in minutes
                if row[0] == target
            ),
            None
        )

        if (
            mature
            and current
            and current[1] >=
            config["minimum_coverage"]
        ):
            for index, metric in (
                (2, "rx_bytes"),
                (3, "tx_bytes"),
                (4, "egress_tx_bytes")
            ):
                stats = network_stats.get(metric)

                if not stats:
                    continue

                limit = threshold(
                    stats,
                    config["minimum_network_volume"],
                    config["mad_multiplier"]
                )

                if current[index] > limit:
                    observe(
                        db, target, "network",
                        "volume_anomaly", metric,
                        "medium", "limited",
                        current[index], limit,
                        "Sampled volume exceeds historical reference"
                    )

        # HTTP reference includes active minutes only.
        # Missing minutes are not interpreted as zeros.
        http_rows = list(http.execute("""
            SELECT ts / 60,
                   COUNT(*),
                   SUM(CASE WHEN status BETWEEN
                       400 AND 499 THEN 1 ELSE 0 END),
                   SUM(CASE WHEN status >= 500
                       THEN 1 ELSE 0 END),
                   SUM(CASE WHEN category='login_post'
                       THEN 1 ELSE 0 END)
            FROM http_events
            WHERE ts >= ? AND ts < ?
            GROUP BY ts / 60
        """, (since, end - 600)))

        http_stats = {}

        for index, metric in (
            (1, "requests"),
            (2, "errors4"),
            (3, "errors5"),
            (4, "login_post")
        ):
            stats = save_metric(
                db, "http_active_minutes", metric,
                [row[index] for row in http_rows],
                now
            )

            if stats:
                http_stats[metric] = stats

        temporal = temporal_module.update(
            db, minutes, http_rows, now, config
        )

        http_anomaly = http_anomaly_module.update(
            db, http, now
        )

        http_context = http_context_module.update(
            db, http, now, config['retention_days']
        )

        previous_entities = entity_snapshot(db)

        collect_entities(
            db, network, process, geo, since
        )

        entity_detection = detect_entities(
            db, previous_entities, now, mature
        )

        db.execute(
            "DELETE FROM entity_events WHERE ts < ?",
            (since,)
        )

        last_network = network.execute("""
            SELECT MAX(ts) FROM collection_intervals
        """).fetchone()[0]

        if (
            last_network is None
            or now - last_network > 60
        ):
            observe(
                db, end, "collection",
                "network_collection_gap",
                "internet", "medium", "observed",
                now - last_network
                    if last_network else None,
                60,
                "Network measurements unavailable or delayed"
            )

        db.execute(
            "DELETE FROM network_minutes WHERE ts < ?",
            (since,)
        )

        db.execute(
            "DELETE FROM observations WHERE ts < ?",
            (since,)
        )

        db.execute("""
            DELETE FROM observed_entities
            WHERE last_seen < ?
        """, (since,))

        db.commit()

        entities = {
            row[0]: row[1]
            for row in db.execute("""
                SELECT entity_type,COUNT(*)
                FROM observed_entities
                GROUP BY entity_type
            """)
        }

        payload = {
            "state": "healthy",
            "mode": "observation",
            "automatic_blocking": False,
            "updated_at": now,
            "resources": resource,
            "network": {
                "state": (
                    "provisional_baseline"
                    if mature else "learning"
                ),
                "qualified_minutes": len(historical),
                "history_hours": round(span / 3600, 3),
                "minimum_samples":
                    config["minimum_baseline_samples"],
                "latest_sample_age":
                    now - last_network
                    if last_network else None,
                "baseline": network_stats
            },
            "http": {
                "state": "historical_reference",
                "active_minutes": len(http_rows),
                "baseline": http_stats,
                "live_detection": http_anomaly.get("live_detection", False)
            },
            "entities": entities,
            "entity_detection": entity_detection,
            "temporal": temporal,
            "http_anomaly": http_anomaly,
            "http_context": http_context,
            "entity_events_total": db.execute(
                "SELECT COUNT(*) FROM entity_events"
            ).fetchone()[0],
            "network_aggregation": "incremental",
            "geoip_novelty": "context_only",
            "observations": db.execute(
                "SELECT COUNT(*) FROM observations"
            ).fetchone()[0],
            "duration_seconds": round(
                time.monotonic() - started, 3
            )
        }

        atomic_json(STATUS, payload)

        print(json.dumps(payload, indent=2))

    finally:
        network.close()
        process.close()
        http.close()
        geo.close()
        db.close()


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--self-test", action="store_true"
    )

    parser.add_argument(
        "--once", action="store_true"
    )

    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if not args.once:
        parser.error("--once required")

    with (STATE / "engine.lock").open("a") as lock:
        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        run()


if __name__ == "__main__":
    main()
