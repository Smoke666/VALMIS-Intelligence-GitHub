#!/bin/python3

import argparse
import fcntl
import json
import os
import sqlite3
import time

from pathlib import Path

ROOT = Path(
    "/volume1/hive-web-private/intelligence/network"
)

DB = ROOT / "network.sqlite"
LOCK = ROOT / "collector.lock"
STATUS = ROOT / "status.json"

INTERFACE = "eth1"
INTERVAL = 30
RETENTION = 30 * 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS interface_samples (
    ts INTEGER PRIMARY KEY,
    interface TEXT NOT NULL,
    duration REAL NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    rx_packets INTEGER NOT NULL,
    tx_packets INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

def counters():
    path = (
        Path("/sys/class/net")
        / INTERFACE
        / "statistics"
    )

    return {
        name: int((path / name).read_text())
        for name in (
            "rx_bytes",
            "tx_bytes",
            "rx_packets",
            "tx_packets"
        )
    }

def conntrack_status():
    root = Path("/proc/sys/net/netfilter")

    result = {}

    for name in (
        "nf_conntrack_acct",
        "nf_conntrack_count",
        "nf_conntrack_max"
    ):
        try:
            result[name] = int(
                (root / name).read_text()
            )
        except (OSError, ValueError):
            result[name] = None

    return result

def connect():
    db = sqlite3.connect(str(DB), timeout=5)

    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=5000")
    db.executescript(SCHEMA)

    os.chmod(DB, 0o600)

    return db

def publish_status(payload):
    temp = ROOT / "status.json.tmp"

    temp.write_text(
        json.dumps(payload, indent=2)
    )

    os.chmod(temp, 0o600)
    os.replace(temp, STATUS)

def sample(db, interval):
    before = counters()
    start = time.monotonic()

    time.sleep(interval)

    after = counters()
    elapsed = time.monotonic() - start
    ts = int(time.time())

    delta = {
        key: after[key] - before[key]
        for key in before
    }

    if any(value < 0 for value in delta.values()):
        print(
            "Compteur reinitialise : mesure ignoree",
            flush=True
        )
        return

    db.execute("""
        INSERT OR REPLACE INTO interface_samples
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        ts,
        INTERFACE,
        elapsed,
        delta["rx_bytes"],
        delta["tx_bytes"],
        delta["rx_packets"],
        delta["tx_packets"]
    ))

    db.execute("""
        INSERT OR REPLACE INTO metadata
        VALUES ('updated_at', ?)
    """, (str(ts),))

    db.commit()

    result = {
        "updated_at": ts,
        "interface": INTERFACE,
        "duration": round(elapsed, 3),
        "rx_bytes": delta["rx_bytes"],
        "tx_bytes": delta["tx_bytes"],
        "rx_mbps": round(
            delta["rx_bytes"] * 8 / elapsed / 1e6,
            4
        ),
        "tx_mbps": round(
            delta["tx_bytes"] * 8 / elapsed / 1e6,
            4
        ),
        "conntrack": conntrack_status(),
        "capture_payload": False,
        "mode": "passive"
    }

    publish_status(result)

    print(json.dumps(result), flush=True)

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--once",
        action="store_true"
    )

    args = parser.parse_args()

    with LOCK.open("a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            print("Collecteur deja actif")
            return

        db = connect()

        try:
            last_cleanup = 0

            while True:
                sample(db, INTERVAL)

                now = time.time()

                if now - last_cleanup >= 3600:
                    db.execute("""
                        DELETE FROM interface_samples
                        WHERE ts < ?
                    """, (
                        int(now - RETENTION),
                    ))

                    db.commit()
                    last_cleanup = now

                if args.once:
                    break

        finally:
            db.close()

if __name__ == "__main__":
    main()
