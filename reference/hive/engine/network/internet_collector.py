#!/bin/python3

import argparse
import collections
import fcntl
import ipaddress
import json
import os
import re
import sqlite3
import time
import sys

from pathlib import Path

ROOT = Path(
    "/volume1/hive-web-private/intelligence/network"
)

DB = ROOT / "network.sqlite"
TABLE = Path("/proc/net/nf_conntrack")
STATUS = ROOT / "internet-status.json"

INTERVAL = 10
RETENTION = 30 * 86400

HIVE_ADDRESSES = {
    "10.77.0.101",
    "10.77.1.50"
}

# Adresse publique connue de Hive.
# Exclusion conservatrice des flux NAT loopback.
# A actualiser si l'adresse publique change.
SELF_PUBLIC = {
    "198.51.100.23"
}

SCHEMA = """

CREATE TABLE IF NOT EXISTS collection_intervals (
    ts INTEGER PRIMARY KEY,
    interval_seconds INTEGER NOT NULL,
    eligible_flows INTEGER NOT NULL,
    conntrack_entries INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    new_flows INTEGER NOT NULL,
    counter_resets INTEGER NOT NULL
);


CREATE TABLE IF NOT EXISTS internet_samples (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    direction TEXT NOT NULL
        CHECK(direction IN ('ingress','egress')),
    protocol TEXT NOT NULL,
    service_port INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    observed_flows INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS internet_samples_ts
ON internet_samples(ts);

CREATE INDEX IF NOT EXISTS internet_samples_ip_ts
ON internet_samples(remote_ip, ts);

CREATE INDEX IF NOT EXISTS internet_samples_direction_ts
ON internet_samples(direction, ts);
"""

def canonical(value):
    addr = ipaddress.ip_address(value)

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            addr = addr.ipv4_mapped

    return str(addr)

def public(value):
    try:
        addr = ipaddress.ip_address(canonical(value))

        return (
            addr.is_global
            and not addr.is_multicast
            and not addr.is_reserved
            and not addr.is_loopback
            and not addr.is_link_local
            and str(addr) not in SELF_PUBLIC
        )

    except ValueError:
        return False

def parse(line):

    protocol = re.search(
        r"\b(tcp|udp)\b", line
    )

    if not protocol:
        return None

    fields = {}

    for name in (
        "src", "dst", "sport", "dport", "bytes"
    ):
        fields[name] = re.findall(
            r"\b" + name + r"=([^\s]+)",
            line
        )

        if len(fields[name]) != 2:
            return None

    try:
        src, reply_src = map(
            canonical, fields["src"]
        )

        dst, reply_dst = map(
            canonical, fields["dst"]
        )

        sport, reply_sport = map(
            int, fields["sport"]
        )

        dport, reply_dport = map(
            int, fields["dport"]
        )

        original, reply = map(
            int, fields["bytes"]
        )

    except ValueError:
        return None

    # Les tuples NAT ambigus ne sont pas retenus.
    if (
        src != reply_dst
        or dst != reply_src
        or sport != reply_dport
        or dport != reply_sport
    ):
        return None

    if src in HIVE_ADDRESSES and public(dst):

        remote = dst
        direction = "egress"
        port = dport

        tx = original
        rx = reply

    elif dst in HIVE_ADDRESSES and public(src):

        remote = src
        direction = "ingress"
        port = dport

        rx = original
        tx = reply

    else:
        return None

    key = (
        protocol.group(1),
        src,
        dst,
        sport,
        dport
    )

    group = (
        remote,
        direction,
        protocol.group(1),
        port
    )

    return key, group, rx, tx

def snapshot():

    result = {}
    total = 0

    with TABLE.open() as stream:
        for line in stream:

            total += 1
            row = parse(line)

            if row is None:
                continue

            key, group, rx, tx = row

            result[key] = (
                group, rx, tx
            )

    return result, total

def self_test():

    assert public("8.8.8.8")
    assert public("1.1.1.1")

    for addr in (
        "10.77.0.90",
        "10.77.0.58",
        "10.77.0.101",
        "10.0.0.1",
        "172.16.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:10.77.0.58",
        "198.51.100.23"
    ):
        assert not public(addr), addr

    sample = (
        "ipv4 2 tcp 6 120 ESTABLISHED "
        "src=10.77.0.101 dst=8.8.8.8 "
        "sport=40000 dport=443 "
        "packets=3 bytes=1000 "
        "src=8.8.8.8 dst=10.77.0.101 "
        "sport=443 dport=40000 "
        "packets=4 bytes=2000"
    )

    row = parse(sample)

    assert row is not None
    assert row[1] == (
        "8.8.8.8", "egress", "tcp", 443
    )
    assert row[2:] == (2000, 1000)

    local = sample.replace(
        "8.8.8.8", "10.77.0.90"
    )

    assert parse(local) is None

    print("Tests de perimetre : OK")

def publish(data):

    temp = ROOT / "internet-status.json.tmp"

    temp.write_text(
        json.dumps(data, indent=2)
    )

    os.chmod(temp, 0o600)
    os.replace(temp, STATUS)


# VALMIS_TRANSFER_PRODUCTION

TRANSFER_SCHEMA = """
CREATE TABLE IF NOT EXISTS transfer_production_intervals (
    ts INTEGER PRIMARY KEY,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    observed_flows INTEGER NOT NULL,
    attribution_state TEXT NOT NULL,
    collection_seconds REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS transfer_production_samples (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    direction TEXT NOT NULL,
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
    observed_flows INTEGER NOT NULL,
    FOREIGN KEY(ts)
        REFERENCES transfer_production_intervals(ts)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS transfer_prod_ts
ON transfer_production_samples(ts);

CREATE INDEX IF NOT EXISTS transfer_prod_ip
ON transfer_production_samples(remote_ip,ts);

CREATE INDEX IF NOT EXISTS transfer_prod_process
ON transfer_production_samples(process_name,ts);
"""

TRANSFER = None
PREVIOUS_OWNERS = {}
CURRENT_OWNERS = {}
ATTRIBUTION_STATE = "pending"
ATTRIBUTION_DURATION = 0.0

PERFORMANCE = Path(__file__).parent / "performance.json"

LAST_CPU = None

def performance_settings():
    data = json.loads(PERFORMANCE.read_text())

    interval = data["internet_interval"]
    retention = data["retention_days"]

    if (
        isinstance(interval, bool)
        or not isinstance(interval, int)
        or not 5 <= interval <= 60
    ):
        raise ValueError("Invalid internet_interval")

    if (
        isinstance(retention, bool)
        or not isinstance(retention, int)
        or not 1 <= retention <= 90
    ):
        raise ValueError("Invalid retention_days")

    return data


def resource_usage():
    global LAST_CPU

    with open("/proc/stat") as stream:
        values = list(map(
            int, stream.readline().split()[1:9]
        ))

    total = sum(values)
    idle = values[3] + values[4]

    cpu = None

    if LAST_CPU is not None:
        dt = total - LAST_CPU[0]
        di = idle - LAST_CPU[1]

        if dt > 0:
            cpu = max(0, min(100, 100 * (1-di/dt)))

    LAST_CPU = (total, idle)

    memory = {}

    with open("/proc/meminfo") as stream:
        for line in stream:
            key, value = line.split(":", 1)
            memory[key] = int(value.split()[0])

    available = memory.get(
        "MemAvailable", memory["MemFree"]
    )

    used = 100 * (
        1 - available / memory["MemTotal"]
    )

    return cpu, used


def load_transfer():
    global TRANSFER

    # Reutiliser ce module deja charge, sans
    # importer une seconde instance du collecteur.
    sys.modules["internet_collector"] = sys.modules[__name__]

    transfer_path = (
        Path(__file__).parent.parent / "transfer"
    )

    sys.path.insert(0, str(transfer_path))

    import transfer_collector

    TRANSFER = transfer_collector


def capture_owners():
    global ATTRIBUTION_STATE
    global ATTRIBUTION_DURATION

    started = time.monotonic()

    try:
        config = performance_settings()
        cpu, memory = resource_usage()

        if config.get("adaptive_performance", True):
            if cpu is None:
                ATTRIBUTION_STATE = "baseline"
                return {}

            if (
                cpu >= config["cpu_threshold"]
                or memory >= config["memory_threshold"]
            ):
                ATTRIBUTION_STATE = "deferred_overload"
                return {}

        first = TRANSFER.socket_snapshot()

        wanted = {
            inode for _, inode in first
            if inode != "0"
        }

        owners, stats = TRANSFER.process.owners(wanted)

        second = TRANSFER.socket_snapshot()

        result = collections.defaultdict(set)

        for key, inode in first & second:
            normalized = (
                key[0],
                canonical(key[1]),
                canonical(key[2]),
                key[3],
                key[4]
            )

            for identity in owners.get(inode, set()):
                result[normalized].add(
                    (inode,) + identity
                )

        ATTRIBUTION_STATE = "healthy"

        return result

    except Exception as exc:
        ATTRIBUTION_STATE = "degraded"

        print(
            "Transfer attribution unavailable:",
            type(exc).__name__,
            flush=True
        )

        return {}

    finally:
        ATTRIBUTION_DURATION = round(
            time.monotonic() - started, 4
        )


def store_transfer(db, ts, previous, current, groups):

    if ATTRIBUTION_STATE == "healthy":
        before = PREVIOUS_OWNERS
        after = CURRENT_OWNERS
    else:
        before = {}
        after = {}

    rows, totals = TRANSFER.correlate(
        {"flows": previous, "owners": before},
        {"flows": current, "owners": after}
    )

    expected = tuple(
        sum(values[index] for values in groups.values())
        for index in range(3)
    )

    actual = (
        totals["rx"],
        totals["tx"],
        totals["flows"]
    )

    if actual != expected:
        raise RuntimeError(
            "Transfer reconciliation failed"
        )

    # Verification supplementaire par groupe reseau.
    classified = collections.defaultdict(
        lambda: [0, 0, 0]
    )

    for key, values in rows.items():
        group = key[:4]

        for index in range(3):
            classified[group][index] += values[index]

    if dict(classified) != dict(groups):
        raise RuntimeError(
            "Transfer group reconciliation failed"
        )

    boot_id = Path(
        "/proc/sys/kernel/random/boot_id"
    ).read_text().strip()

    db.execute("""
        INSERT INTO transfer_production_intervals (
            ts,rx_bytes,tx_bytes,observed_flows,
            attribution_state,collection_seconds
        ) VALUES (?,?,?,?,?,?)
    """, (
        ts, *actual,
        ATTRIBUTION_STATE,
        ATTRIBUTION_DURATION
    ))

    records = [
        (ts,) + key + (boot_id,) + tuple(values)
        for key, values in rows.items()
    ]

    db.executemany("""
        INSERT INTO transfer_production_samples (
            ts,remote_ip,direction,protocol,
            service_port,confidence,pid,
            process_start_ticks,process_name,
            boot_id,rx_bytes,tx_bytes,observed_flows
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, records)

    return {
        "state": ATTRIBUTION_STATE,
        "collection_seconds": ATTRIBUTION_DURATION,
        "stable_bytes":
            totals["stable_rx"] + totals["stable_tx"],
        "probable_bytes":
            totals["probable_rx"] + totals["probable_tx"],
        "ambiguous_bytes":
            totals["ambiguous_rx"] + totals["ambiguous_tx"],
        "unknown_bytes":
            totals["unknown_rx"] + totals["unknown_tx"]
    }


def collect(db, previous):

    global PREVIOUS_OWNERS, CURRENT_OWNERS

    CURRENT_OWNERS = capture_owners()
    current, total = snapshot()

    groups = collections.defaultdict(
        lambda: [0, 0, 0]
    )

    resets = 0
    new_flows = 0

    for key, (group, rx, tx) in current.items():

        old = previous.get(key)

        if old is None:
            # Premier relevé : référence uniquement.
            new_flows += 1
            continue

        _, old_rx, old_tx = old

        if rx < old_rx or tx < old_tx:
            resets += 1
            continue

        delta_rx = rx - old_rx
        delta_tx = tx - old_tx

        if delta_rx == 0 and delta_tx == 0:
            continue

        values = groups[group]

        values[0] += delta_rx
        values[1] += delta_tx
        values[2] += 1

    ts = int(time.time())

    rows = [
        (
            ts, *group,
            values[0],
            values[1],
            values[2]
        )
        for group, values in groups.items()
    ]

    db.executemany("""
        INSERT INTO internet_samples (
            ts, remote_ip, direction,
            protocol, service_port,
            rx_bytes, tx_bytes,
            observed_flows
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, rows)

    status = {
        "updated_at": ts,
        "scope": "public_remote_ip_only",
        "mode": "conntrack_sampled",
        "interval_seconds": INTERVAL,
        "conntrack_entries": total,
        "eligible_accounted_flows": len(current),
        "new_flow_baselines": new_flows,
        "counter_resets": resets,
        "rx_bytes": sum(v[0] for v in groups.values()),
        "tx_bytes": sum(v[1] for v in groups.values()),
        "egress_tx_bytes": sum(
            v[1] for k, v in groups.items()
            if k[1] == "egress"
        ),
        "ingress_tx_bytes": sum(
            v[1] for k, v in groups.items()
            if k[1] == "ingress"
        ),
        "destinations": len({
            key[0] for key in groups
        }),
        "payload_capture": False,
        "coverage": "partial"
    }


    status["transfer"] = store_transfer(
        db, ts, previous, current, groups
    )

    # VALMIS_NETWORK_HEARTBEAT
    db.execute("""
        INSERT OR REPLACE INTO collection_intervals
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        ts,
        INTERVAL,
        len(current),
        total,
        status["rx_bytes"],
        status["tx_bytes"],
        new_flows,
        resets
    ))

    db.commit()

    publish(status)

    print(
        json.dumps(status),
        flush=True
    )

    PREVIOUS_OWNERS = CURRENT_OWNERS

    return current

def main():
    global INTERVAL, RETENTION, PREVIOUS_OWNERS

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--self-test", action="store_true"
    )

    parser.add_argument(
        "--samples", type=int, default=0
    )

    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if Path(
        "/proc/sys/net/netfilter/nf_conntrack_acct"
    ).read_text().strip() != "1":
        raise RuntimeError(
            "Conntrack Accounting desactive"
        )

    with (ROOT / "internet.lock").open("a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        db = sqlite3.connect(
            str(DB), timeout=10
        )

        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(SCHEMA)
        db.executescript(TRANSFER_SCHEMA)

        load_transfer()
        PREVIOUS_OWNERS = capture_owners()

        previous, total = snapshot()

        print(
            "Reference initiale :",
            len(previous),
            "flux Internet",
            flush=True
        )

        count = 0
        last_cleanup = 0

        try:
            while True:

                config = performance_settings()

                INTERVAL = config["internet_interval"]
                RETENTION = config["retention_days"] * 86400

                time.sleep(INTERVAL)

                previous = collect(
                    db, previous
                )

                count += 1

                now = time.time()

                if now - last_cleanup >= 3600:

                    db.execute("""
                        DELETE FROM internet_samples
                        WHERE ts < ?
                    """, (
                        int(now - RETENTION),
                    ))

                    db.commit()

                    db.execute("""
                        DELETE FROM collection_intervals
                        WHERE ts < ?
                    """, (
                        int(now - RETENTION),
                    ))

                    db.commit()

                    db.execute(
                        "DELETE FROM transfer_production_intervals "
                        "WHERE ts < ?",
                        (int(now - RETENTION),)
                    )

                    db.commit()

                    last_cleanup = now

                if args.samples and count >= args.samples:
                    break

        finally:
            db.close()

if __name__ == "__main__":
    main()
