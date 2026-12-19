#!/bin/python3

import os
import sys
import time
import json
import fcntl
import sqlite3
import tempfile

from pathlib import Path
from collections import defaultdict, Counter

os.umask(0o077)
sys.dont_write_bytecode = True

BASE = Path(
    "/volume1/hive-web-maintenance/intelligence"
)

ROOT = Path(
    "/volume1/hive-web-private/intelligence/transfer"
)

sys.path.insert(0, str(BASE / "network"))
sys.path.insert(0, str(BASE / "process"))

import internet_collector as network
import process_collector as process

DB = ROOT / "transfer.sqlite"
STATUS = ROOT / "status.json"
LOCK = ROOT / "collector.lock"

CONFIG = BASE / "network/performance.json"

CATEGORIES = (
    "stable",
    "probable",
    "ambiguous",
    "unknown"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS transfer_intervals (
    id INTEGER PRIMARY KEY,
    started_at REAL NOT NULL,
    ended_at REAL NOT NULL,
    duration REAL NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    active_flows INTEGER NOT NULL,
    new_flows INTEGER NOT NULL,
    disappeared_flows INTEGER NOT NULL,
    counter_resets INTEGER NOT NULL,
    collection_seconds REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS transfer_samples (
    id INTEGER PRIMARY KEY,
    interval_id INTEGER NOT NULL
        REFERENCES transfer_intervals(id)
        ON DELETE CASCADE,
    remote_ip TEXT NOT NULL,
    direction TEXT NOT NULL
        CHECK(direction IN ('ingress','egress')),
    protocol TEXT NOT NULL,
    service_port INTEGER NOT NULL,
    confidence TEXT NOT NULL
        CHECK(confidence IN (
            'stable','probable','ambiguous','unknown'
        )),
    pid INTEGER,
    process_start_ticks INTEGER,
    process_name TEXT,
    boot_id TEXT NOT NULL,
    rx_bytes INTEGER NOT NULL CHECK(rx_bytes >= 0),
    tx_bytes INTEGER NOT NULL CHECK(tx_bytes >= 0),
    observed_flows INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS transfer_interval_idx
ON transfer_samples(interval_id);

CREATE INDEX IF NOT EXISTS transfer_ip_idx
ON transfer_samples(remote_ip, interval_id);

CREATE INDEX IF NOT EXISTS transfer_process_idx
ON transfer_samples(process_name, interval_id);

CREATE INDEX IF NOT EXISTS transfer_time_idx
ON transfer_intervals(ended_at);
"""


def settings():
    data = json.loads(CONFIG.read_text())

    interval = int(data.get("internet_interval", 10))
    retention = int(data.get("retention_days", 30))

    if not 5 <= interval <= 60:
        raise ValueError("Invalid internet interval")

    if not 1 <= retention <= 90:
        raise ValueError("Invalid retention")

    return interval, retention


def socket_snapshot():
    result = set()

    for name in ("tcp", "tcp6", "udp", "udp6"):
        path = Path("/proc/net") / name

        if not path.exists():
            continue

        with path.open() as stream:
            next(stream, None)

            for line in stream:
                fields = line.split()

                if len(fields) < 10:
                    continue

                try:
                    local, lp = process.endpoint(
                        fields[1], name.endswith("6")
                    )

                    remote, rp = process.endpoint(
                        fields[2], name.endswith("6")
                    )

                    if not network.public(str(remote)):
                        continue

                    key = (
                        name[:3],
                        str(local),
                        str(remote),
                        lp,
                        rp
                    )

                    result.add((key, fields[9]))

                except (ValueError, IndexError):
                    continue

    return result


def observe():
    started = time.monotonic()

    first = socket_snapshot()

    wanted = {
        inode for _, inode in first
        if inode != "0"
    }

    owners, stats = process.owners(wanted)

    second = socket_snapshot()

    attributed = defaultdict(set)

    for key, inode in first & second:
        for identity in owners.get(inode, set()):
            attributed[key].add(
                (inode,) + identity
            )

    flows, total = network.snapshot()

    return {
        "timestamp": time.time(),
        "flows": flows,
        "owners": attributed,
        "conntrack_entries": total,
        "duration": round(
            time.monotonic() - started, 4
        ),
        "process_stats": stats
    }


def local_tuple(key, direction):
    protocol, src, dst, sport, dport = key

    if direction == "egress":
        return protocol, src, dst, sport, dport

    return protocol, dst, src, dport, sport


def classify(before, after):

    if before == after and len(after) == 1:
        return "stable", next(iter(after))

    if (
        len(before) > 1
        or len(after) > 1
        or (before and after and before != after)
    ):
        return "ambiguous", None

    union = before | after

    if len(union) == 1:
        return "probable", next(iter(union))

    return "unknown", None


def correlate(previous, current):

    rows = defaultdict(lambda: [0, 0, 0])
    totals = Counter()

    old_flows = previous["flows"]
    new_flows = current["flows"]

    for key, (group, rx, tx) in new_flows.items():

        old = old_flows.get(key)

        if old is None:
            totals["new"] += 1
            continue

        old_group, old_rx, old_tx = old

        if old_group != group:
            totals["reset"] += 1
            continue

        if rx < old_rx or tx < old_tx:
            totals["reset"] += 1
            continue

        drx = rx - old_rx
        dtx = tx - old_tx

        if not drx and not dtx:
            continue

        remote, direction, protocol, port = group

        lookup = local_tuple(key, direction)

        before = previous["owners"].get(
            lookup, set()
        )

        after = current["owners"].get(
            lookup, set()
        )

        confidence, identity = classify(
            before, after
        )

        pid = start = name = None

        if identity:
            _, pid, start, name = identity

        row_key = (
            remote,
            direction,
            protocol,
            port,
            confidence,
            pid,
            start,
            name
        )

        row = rows[row_key]

        row[0] += drx
        row[1] += dtx
        row[2] += 1

        totals["rx"] += drx
        totals["tx"] += dtx
        totals["flows"] += 1

        totals[confidence + "_rx"] += drx
        totals[confidence + "_tx"] += dtx
        totals[confidence + "_flows"] += 1

    totals["disappeared"] = len(
        set(old_flows) - set(new_flows)
    )

    for metric in ("rx", "tx", "flows"):
        classified = sum(
            totals[c + "_" + metric]
            for c in CATEGORIES
        )

        if classified != totals[metric]:
            raise RuntimeError(
                "Inconsistent totals: " + metric
            )

    return rows, totals


def connect():
    db = sqlite3.connect(str(DB), timeout=10)

    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=10000")

    db.executescript(SCHEMA)

    os.chmod(DB, 0o600)

    return db


def store(db, previous, current, rows, totals,
          retention):

    boot_id = Path(
        "/proc/sys/kernel/random/boot_id"
    ).read_text().strip()

    with db:

        cursor = db.execute("""
            INSERT INTO transfer_intervals (
                started_at, ended_at, duration,
                rx_bytes, tx_bytes, active_flows,
                new_flows, disappeared_flows,
                counter_resets, collection_seconds
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            previous["timestamp"],
            current["timestamp"],
            current["timestamp"] - previous["timestamp"],
            totals["rx"],
            totals["tx"],
            totals["flows"],
            totals["new"],
            totals["disappeared"],
            totals["reset"],
            current["duration"]
        ))

        interval_id = cursor.lastrowid

        records = []

        for key, values in rows.items():
            records.append(
                (interval_id,) + key
                + (boot_id,) + tuple(values)
            )

        db.executemany("""
            INSERT INTO transfer_samples (
                interval_id,
                remote_ip, direction,
                protocol, service_port,
                confidence, pid,
                process_start_ticks, process_name,
                boot_id,
                rx_bytes, tx_bytes, observed_flows
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, records)

        stored = db.execute("""
            SELECT
                COALESCE(SUM(rx_bytes),0),
                COALESCE(SUM(tx_bytes),0),
                COALESCE(SUM(observed_flows),0)
            FROM transfer_samples
            WHERE interval_id=?
        """, (interval_id,)).fetchone()

        expected = (
            totals["rx"],
            totals["tx"],
            totals["flows"]
        )

        if stored != expected:
            raise RuntimeError(
                "Transfer database reconciliation failed"
            )

        db.execute("""
            DELETE FROM transfer_intervals
            WHERE ended_at < ?
        """, (
            time.time() - retention * 86400,
        ))

    return interval_id


def publish(payload):

    fd, temporary = tempfile.mkstemp(
        prefix=".status-", dir=str(ROOT)
    )

    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(payload, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())

        os.chmod(temporary, 0o600)
        os.replace(temporary, STATUS)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def self_test():

    a = ("123", 100, 1000, "nginx")
    b = ("456", 200, 2000, "other")

    assert classify({a}, {a}) == ("stable", a)
    assert classify({a}, set()) == ("probable", a)
    assert classify(set(), {a}) == ("probable", a)
    assert classify({a}, {b}) == ("ambiguous", None)
    assert classify({a, b}, {a}) == ("ambiguous", None)
    assert classify(set(), set()) == ("unknown", None)

    key = (
        "tcp", "10.77.0.101",
        "8.8.8.8", 50000, 443
    )

    group = ("8.8.8.8", "egress", "tcp", 443)

    previous = {
        "flows": {key: (group, 100, 200)},
        "owners": {key: {a}}
    }

    current = {
        "flows": {key: (group, 150, 300)},
        "owners": {key: {a}}
    }

    rows, totals = correlate(previous, current)

    assert totals["stable_rx"] == 50
    assert totals["stable_tx"] == 100
    assert totals["flows"] == 1
    assert len(rows) == 1

    current["flows"][key] = (group, 10, 20)

    rows, totals = correlate(previous, current)

    assert totals["reset"] == 1
    assert totals["rx"] == 0
    assert totals["tx"] == 0

    print("SELF-TEST : OK")


def main():

    if "--self-test" in sys.argv:
        self_test()
        return

    interval, retention = settings()

    with LOCK.open("a") as lock:

        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        db = connect()

        try:
            previous = observe()
            aggregate = Counter()

            for index in range(1, 7):

                time.sleep(interval)

                current = observe()

                rows, totals = correlate(
                    previous, current
                )

                interval_id = store(
                    db, previous, current,
                    rows, totals, retention
                )

                aggregate.update(totals)

                print(
                    "Intervalle {}/6 : RX={} TX={} "
                    "stable={} probable={} "
                    "ambiguous={} unknown={}".format(
                        index,
                        totals["rx"],
                        totals["tx"],
                        totals["stable_flows"],
                        totals["probable_flows"],
                        totals["ambiguous_flows"],
                        totals["unknown_flows"]
                    ),
                    flush=True
                )

                publish({
                    "updated_at": int(time.time()),
                    "state": "healthy",
                    "mode": "candidate",
                    "scope": "public_remote_ip_only",
                    "coverage": "sampled_partial",
                    "interval_seconds": interval,
                    "retention_days": retention,
                    "interval_id": interval_id,
                    "samples_completed": index,
                    "totals": dict(aggregate),
                    "collection_seconds":
                        current["duration"],
                    "payload_capture": False,
                    "command_line_capture": False,
                    "environment_capture": False
                })

                previous = current

        finally:
            db.close()


if __name__ == "__main__":
    main()
