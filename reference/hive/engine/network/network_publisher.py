#!/bin/python3

import os
import time
import json
import fcntl
import sqlite3
import tempfile
import grp
import ipaddress

from pathlib import Path

os.umask(0o077)

ROOT = Path(
    "/volume1/hive-web-private/intelligence"
)

RUNTIME = Path(
    "/volume1/hive-web-runtime/valmis/"
    "intelligence/network"
)

CONFIG = Path(
    "/volume1/hive-web-maintenance/intelligence/"
    "network/performance.json"
)

PERIODS = {
    "5m": (300, 10),
    "15m": (900, 30),
    "1h": (3600, 60),
    "24h": (86400, 900),
    "7d": (604800, 3600),
    "30d": (2592000, 14400)
}


def connect(path):
    db = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )

    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA busy_timeout=10000")

    return db


def query(db, sql, args=()):
    return [
        dict(row)
        for row in db.execute(sql, args)
    ]


def one(db, sql, args=()):
    return dict(db.execute(sql, args).fetchone())


def status(path, allowed):
    try:
        data = json.loads(path.read_text())
        return {
            key: data[key]
            for key in allowed
            if key in data
        }
    except (OSError, ValueError):
        return {"state": "unavailable"}


def public_ip(value):
    try:
        ip = ipaddress.ip_address(value)

        return (
            ip.is_global
            and not ip.is_multicast
            and not ip.is_reserved
            and not ip.is_loopback
            and not ip.is_link_local
        )

    except ValueError:
        return False


def safe_name(value):
    if not value:
        return "[unknown]"

    return "".join(
        c for c in str(value)
        if c.isprintable()
    )[:80]



# VALMIS_DESTINATION_ENRICHMENT

def enrich_destinations(network, process, data, since, now):
    cache = Path(
        "/volume1/hive-web-runtime/valmis/intelligence/"
        "cache/geoip/geoip.sqlite"
    )

    geo = connect(cache)

    try:
        geo.execute("BEGIN")

        addresses = {
            row["remote_ip"]
            for row in data["destinations"]
        }

        details = {}

        for ip in sorted(addresses):
            location = geo.execute("""
                SELECT country_code, country_name,
                       region, city, asn, organization,
                       resolution_status
                FROM ip_geolocation
                WHERE ip=?
            """, (ip,)).fetchone()

            sockets = query(process, """
                SELECT
                    COALESCE(process_name,'[unknown]')
                        AS process,
                    COUNT(*) AS observations,
                    MAX(ts) AS last_seen
                FROM process_samples
                WHERE remote_ip=?
                  AND ts BETWEEN ? AND ?
                GROUP BY process_name
                ORDER BY observations DESC
                LIMIT 20
            """, (ip, since, now))

            transfers = query(network, """
                SELECT
                    COALESCE(process_name,'[unknown]')
                        AS process,
                    confidence,
                    direction,
                    SUM(rx_bytes) AS rx,
                    SUM(tx_bytes) AS tx,
                    SUM(observed_flows) AS observations
                FROM transfer_production_samples
                WHERE remote_ip=?
                  AND ts BETWEEN ? AND ?
                GROUP BY process_name,confidence,direction
                ORDER BY rx + tx DESC
                LIMIT 50
            """, (ip, since, now))

            for row in sockets + transfers:
                row["process"] = safe_name(row["process"])

            details[ip] = {
                "geo": dict(location) if location else {
                    "resolution_status": "pending"
                },
                "processes": sockets,
                "transfers": transfers
            }

        for row in data["destinations"]:
            row["geo"] = details[row["remote_ip"]]["geo"]

        data["ip_details"] = details

        data["geoip_coverage"] = {
            "published_ips": len(addresses),
            "country_resolved": sum(
                bool(item["geo"].get("country_code"))
                for item in details.values()
            ),
            "asn_resolved": sum(
                item["geo"].get("asn") is not None
                for item in details.values()
            ),
            "attribution": "IP Geolocation by DB-IP",
            "license": "CC BY 4.0"
        }

    finally:
        geo.close()


def build_period(network, process, now,
                 seconds, bucket):

    since = now - seconds

    total = one(network, """
        SELECT
            COALESCE(SUM(rx_bytes),0) AS rx,
            COALESCE(SUM(tx_bytes),0) AS tx,
            COUNT(DISTINCT remote_ip) AS ips,
            COUNT(*) AS samples
        FROM internet_samples
        WHERE ts BETWEEN ? AND ?
    """, (since, now))

    coverage = one(network, """
        SELECT
            COUNT(*) AS intervals,
            MIN(ts) AS first_sample,
            MAX(ts) AS last_sample,
            COALESCE(SUM(new_flows),0) AS new_flows,
            COALESCE(SUM(counter_resets),0) AS resets
        FROM collection_intervals
        WHERE ts BETWEEN ? AND ?
    """, (since, now))

    traffic = query(network, """
        SELECT
            CAST(ts / ? AS INTEGER) * ? AS ts,
            SUM(rx_bytes) AS rx,
            SUM(tx_bytes) AS tx,
            COUNT(*) AS intervals
        FROM collection_intervals
        WHERE ts BETWEEN ? AND ?
        GROUP BY 1
        ORDER BY 1
    """, (bucket, bucket, since, now))

    directions = query(network, """
        SELECT
            direction,
            SUM(rx_bytes) AS rx,
            SUM(tx_bytes) AS tx,
            COUNT(DISTINCT remote_ip) AS ips
        FROM internet_samples
        WHERE ts BETWEEN ? AND ?
        GROUP BY direction
    """, (since, now))

    destinations = query(network, """
        SELECT
            remote_ip,
            direction,
            protocol,
            service_port,
            SUM(rx_bytes) AS rx,
            SUM(tx_bytes) AS tx,
            SUM(observed_flows) AS observations,
            MAX(ts) AS last_seen
        FROM internet_samples
        WHERE ts BETWEEN ? AND ?
        GROUP BY
            remote_ip,
            direction,
            protocol,
            service_port
        ORDER BY rx + tx DESC
        LIMIT 250
    """, (since, now))

    destinations = [
        row for row in destinations
        if public_ip(row["remote_ip"])
    ]

    transfers = query(network, """
        SELECT
            COALESCE(process_name,'[unknown]')
                AS process,
            confidence,
            SUM(rx_bytes) AS rx,
            SUM(tx_bytes) AS tx,
            SUM(observed_flows) AS observations
        FROM transfer_production_samples
        WHERE ts BETWEEN ? AND ?
        GROUP BY process_name,confidence
        ORDER BY rx + tx DESC
        LIMIT 100
    """, (since, now))

    for row in transfers:
        row["process"] = safe_name(row["process"])

    confidence = query(network, """
        SELECT
            confidence,
            SUM(rx_bytes) AS rx,
            SUM(tx_bytes) AS tx,
            SUM(observed_flows) AS observations
        FROM transfer_production_samples
        WHERE ts BETWEEN ? AND ?
        GROUP BY confidence
    """, (since, now))

    transfer_coverage = one(network, """
        SELECT
            COUNT(*) AS intervals,
            MIN(ts) AS first_sample,
            MAX(ts) AS last_sample,
            COALESCE(SUM(rx_bytes),0) AS rx,
            COALESCE(SUM(tx_bytes),0) AS tx
        FROM transfer_production_intervals
        WHERE ts BETWEEN ? AND ?
    """, (since, now))

    processes = query(process, """
        SELECT
            COALESCE(process_name,'[unknown]')
                AS process,
            COUNT(*) AS observations,
            COUNT(DISTINCT remote_ip) AS ips,
            MAX(ts) AS last_seen
        FROM process_samples
        WHERE ts BETWEEN ? AND ?
        GROUP BY process_name
        ORDER BY observations DESC
        LIMIT 100
    """, (since, now))

    for row in processes:
        row["process"] = safe_name(row["process"])

    physical = one(network, """
        SELECT
            COALESCE(SUM(rx_bytes),0) AS rx,
            COALESCE(SUM(tx_bytes),0) AS tx,
            COUNT(*) AS intervals
        FROM interface_samples
        WHERE ts BETWEEN ? AND ?
    """, (since, now))

    return {
        "total": total,
        "coverage": coverage,
        "traffic": traffic,
        "directions": directions,
        "destinations": destinations,
        "transfers": transfers,
        "confidence": confidence,
        "transfer_coverage": transfer_coverage,
        "processes": processes,
        "physical": physical
    }


def publish(payload):
    fd, temporary = tempfile.mkstemp(
        prefix=".network-",
        dir=str(RUNTIME)
    )

    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(
                payload,
                stream,
                ensure_ascii=True,
                separators=(",", ":"),
                allow_nan=False
            )

            stream.flush()
            os.fsync(stream.fileno())

        if os.path.getsize(temporary) > 8 * 1024 * 1024:
            raise RuntimeError("Snapshot too large")

        os.chown(
            temporary,
            0,
            grp.getgrnam("http").gr_gid
        )

        os.chmod(temporary, 0o640)

        os.replace(
            temporary,
            RUNTIME / "snapshot.json"
        )

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    lock_path = ROOT / "network/publisher.lock"

    with lock_path.open("a") as lock:

        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        started = time.monotonic()
        now = int(time.time())

        network = connect(
            ROOT / "network/network.sqlite"
        )

        process = connect(
            ROOT / "process/process.sqlite"
        )

        try:
            network.execute("BEGIN")
            process.execute("BEGIN")

            config = json.loads(CONFIG.read_text())

            payload = {
                "schema": 1,
                "generated_at": now,
                "scope": "public_remote_ip_only",
                "coverage": "sampled_partial",
                "periods": {},
                "performance": {
                    key: config.get(key)
                    for key in (
                        "profile",
                        "internet_interval",
                        "physical_interval",
                        "process_interval",
                        "cpu_threshold",
                        "memory_threshold",
                        "retention_days"
                    )
                },
                "internet": status(
                    ROOT / "network/internet-status.json",
                    (
                        "updated_at",
                        "eligible_accounted_flows",
                        "interval_seconds",
                        "rx_bytes",
                        "tx_bytes",
                        "transfer"
                    )
                ),
                "process": status(
                    ROOT / "process/status.json",
                    (
                        "updated_at",
                        "state",
                        "sockets",
                        "attributed",
                        "established",
                        "established_attributed",
                        "duration_seconds"
                    )
                )
            }

            for name, (seconds, bucket) in PERIODS.items():
                data = build_period(
                    network,
                    process,
                    now,
                    seconds,
                    bucket
                )

                enrich_destinations(
                    network,
                    process,
                    data,
                    now - seconds,
                    now
                )

                payload["periods"][name] = data

            payload["publication_seconds"] = round(
                time.monotonic() - started, 3
            )

            publish(payload)

            print(json.dumps({
                "state": "healthy",
                "generated_at": now,
                "publication_seconds":
                    payload["publication_seconds"],
                "periods": list(PERIODS)
            }, indent=2))

        finally:
            network.close()
            process.close()


if __name__ == "__main__":
    main()
