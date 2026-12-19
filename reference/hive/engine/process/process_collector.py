#!/bin/python3

import os
import sys
import json
import time
import fcntl
import socket
import sqlite3
import ipaddress
import tempfile

from pathlib import Path
from collections import defaultdict, Counter

os.umask(0o077)

ROOT = Path(
    "/volume1/hive-web-private/intelligence/process"
)

CONFIG = Path(
    "/volume1/hive-web-maintenance/"
    "intelligence/network/performance.json"
)

DB = ROOT / "process.sqlite"
STATUS = ROOT / "status.json"
LOCK = ROOT / "collector.lock"

SCHEMA = """
CREATE TABLE IF NOT EXISTS process_samples (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    local_port INTEGER NOT NULL,
    socket_state TEXT NOT NULL,
    pid INTEGER,
    process_start_ticks INTEGER,
    process_name TEXT,
    boot_id TEXT NOT NULL,
    attribution TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS process_samples_ts
ON process_samples(ts);

CREATE INDEX IF NOT EXISTS process_samples_ip_ts
ON process_samples(remote_ip, ts);

CREATE INDEX IF NOT EXISTS process_samples_name_ts
ON process_samples(process_name, ts);

CREATE TABLE IF NOT EXISTS process_intervals (
    ts INTEGER PRIMARY KEY,
    sockets INTEGER NOT NULL,
    attributed INTEGER NOT NULL,
    established INTEGER NOT NULL,
    established_attributed INTEGER NOT NULL,
    processes_examined INTEGER NOT NULL,
    descriptors_examined INTEGER NOT NULL,
    access_errors INTEGER NOT NULL,
    duration REAL NOT NULL
);
"""

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV"
}


def canonical(ip):
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped else ip


def public(ip):
    ip = canonical(ip)

    return (
        ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_loopback
        and not ip.is_link_local
    )


def endpoint(value, ipv6):
    address, port = value.split(":")
    raw = bytes.fromhex(address)

    if ipv6:
        raw = b"".join(
            int.from_bytes(
                raw[i:i+4], sys.byteorder
            ).to_bytes(4, "big")
            for i in range(0, 16, 4)
        )
        ip = ipaddress.IPv6Address(raw)
    else:
        raw = int.from_bytes(
            raw, sys.byteorder
        ).to_bytes(4, "big")

        ip = ipaddress.IPv4Address(raw)

    return canonical(ip), int(port, 16)


def configuration():
    data = json.loads(CONFIG.read_text())

    interval = int(data.get("process_interval", 60))
    retention = int(data.get("retention_days", 30))

    if not 30 <= interval <= 3600:
        raise ValueError("Invalid process interval")

    if not 1 <= retention <= 90:
        raise ValueError("Invalid retention")

    return {
        "interval": interval,
        "retention": retention,
        "cpu_threshold": float(
            data.get("cpu_threshold", 40)
        ),
        "memory_threshold": float(
            data.get("memory_threshold", 55)
        ),
        "adaptive": bool(
            data.get("adaptive_performance", True)
        )
    }


def cpu_counters():
    with open("/proc/stat") as f:
        values = list(map(int, f.readline().split()[1:9]))

    return sum(values), values[3] + values[4]


def resources():
    total1, idle1 = cpu_counters()

    time.sleep(1)

    total2, idle2 = cpu_counters()

    delta = total2 - total1

    cpu = (
        100 * (1 - (idle2-idle1)/delta)
        if delta > 0 else 0
    )

    memory = {}

    with open("/proc/meminfo") as f:
        for line in f:
            fields = line.split()
            memory[fields[0].rstrip(":")] = int(fields[1])

    used = 100 * (
        1 - memory["MemAvailable"] / memory["MemTotal"]
    )

    return {
        "cpu_percent": round(cpu, 2),
        "memory_percent": round(used, 2)
    }


def sockets():
    result = []

    for name in ("tcp", "tcp6", "udp", "udp6"):
        path = Path("/proc/net") / name

        if not path.exists():
            continue

        with path.open() as f:
            next(f, None)

            for line in f:
                fields = line.split()

                if len(fields) < 10:
                    continue

                try:
                    remote, remote_port = endpoint(
                        fields[2], name.endswith("6")
                    )

                    _, local_port = endpoint(
                        fields[1], name.endswith("6")
                    )

                    if not public(remote):
                        continue

                    state = (
                        TCP_STATES.get(fields[3], fields[3])
                        if name.startswith("tcp")
                        else "UDP_CONNECTED"
                    )

                    result.append({
                        "protocol": name,
                        "remote_ip": str(remote),
                        "remote_port": remote_port,
                        "local_port": local_port,
                        "state": state,
                        "inode": fields[9]
                    })

                except (ValueError, IndexError):
                    continue

    return result


def process_identity(proc):
    stat = (proc / "stat").read_text()

    end = stat.rfind(")")
    fields = stat[end+2:].split()

    start_ticks = int(fields[19])

    name = (proc / "comm").read_text().strip()[:80]

    name = "".join(
        c if c.isprintable() else "?"
        for c in name
    )

    return int(proc.name), start_ticks, name


def owners(wanted):
    result = defaultdict(set)

    stats = {
        "processes_examined": 0,
        "descriptors_examined": 0,
        "access_errors": 0
    }

    if not wanted:
        return result, stats

    for proc in Path("/proc").iterdir():

        if not proc.name.isdigit():
            continue

        stats["processes_examined"] += 1

        try:
            identity = process_identity(proc)
            matched = set()

            with os.scandir(str(proc / "fd")) as entries:

                for fd in entries:
                    stats["descriptors_examined"] += 1

                    try:
                        target = os.readlink(fd.path)
                    except OSError:
                        continue

                    if target.startswith("socket:["):
                        inode = target[8:-1]

                        if inode in wanted:
                            matched.add(inode)

            if matched and process_identity(proc) == identity:
                for inode in matched:
                    result[inode].add(identity)

        except (OSError, ValueError, IndexError):
            stats["access_errors"] += 1

    return result, stats


def publish(data):
    fd, name = tempfile.mkstemp(
        prefix=".status-", dir=str(ROOT)
    )

    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())

        os.chmod(name, 0o600)
        os.replace(name, STATUS)

    finally:
        if os.path.exists(name):
            os.unlink(name)


def connect():
    db = sqlite3.connect(str(DB), timeout=10)

    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=10000")
    db.executescript(SCHEMA)

    os.chmod(DB, 0o600)

    return db


def collect(config):
    started = time.monotonic()
    now = int(time.time())

    usage = resources()

    if config["adaptive"] and (
        usage["cpu_percent"] >= config["cpu_threshold"]
        or usage["memory_percent"] >= config["memory_threshold"]
    ):
        result = {
            "updated_at": now,
            "state": "deferred",
            "reason": "resource_threshold",
            "resources": usage
        }

        publish(result)
        return result

    first = sockets()

    wanted = {
        item["inode"]
        for item in first
        if item["inode"] != "0"
    }

    matches, stats = owners(wanted)

    # Relecture pour limiter les associations devenues
    # obsoletes pendant le parcours de /proc.
    current = sockets()

    def key(item):
        return (
            item["protocol"],
            item["remote_ip"],
            item["remote_port"],
            item["local_port"],
            item["inode"]
        )

    initial_keys = {key(item) for item in first}

    boot_id = Path(
        "/proc/sys/kernel/random/boot_id"
    ).read_text().strip()

    rows = []
    attributed = 0
    established = 0
    established_attributed = 0

    processes = Counter()
    ambiguous = 0

    for item in current:

        identities = (
            sorted(matches.get(item["inode"], set()))
            if key(item) in initial_keys
            else []
        )

        is_established = (
            item["state"] == "ESTABLISHED"
        )

        if is_established:
            established += 1

        if identities:
            attributed += 1

            if is_established:
                established_attributed += 1

        if len(identities) > 1:
            ambiguous += 1

        attribution = (
            "shared_socket" if len(identities) > 1
            else "attributed" if identities
            else "unattributed"
        )

        for pid, start, name in identities or [
            (None, None, None)
        ]:

            if name:
                processes[name] += 1

            rows.append((
                now,
                item["protocol"],
                item["remote_ip"],
                item["remote_port"],
                item["local_port"],
                item["state"],
                pid,
                start,
                name,
                boot_id,
                attribution
            ))

    duration = round(time.monotonic()-started, 3)

    db = connect()

    try:
        with db:
            db.execute(
                "DELETE FROM process_samples WHERE ts=?",
                (now,)
            )

            db.executemany("""
                INSERT INTO process_samples (
                    ts, protocol, remote_ip,
                    remote_port, local_port,
                    socket_state, pid,
                    process_start_ticks, process_name,
                    boot_id, attribution
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, rows)

            db.execute("""
                INSERT OR REPLACE INTO process_intervals
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                now,
                len(current),
                attributed,
                established,
                established_attributed,
                stats["processes_examined"],
                stats["descriptors_examined"],
                stats["access_errors"],
                duration
            ))

            cutoff = now - config["retention"] * 86400

            db.execute(
                "DELETE FROM process_samples WHERE ts < ?",
                (cutoff,)
            )

            db.execute(
                "DELETE FROM process_intervals WHERE ts < ?",
                (cutoff,)
            )

    finally:
        db.close()

    result = {
        "updated_at": now,
        "state": "healthy",
        "scope": "public_remote_ip_only",
        "coverage": "sampled_host_sockets",
        "interval_seconds": config["interval"],
        "retention_days": config["retention"],
        "sockets": len(current),
        "attributed": attributed,
        "unattributed": len(current)-attributed,
        "shared_sockets": ambiguous,
        "established": established,
        "established_attributed": established_attributed,
        "attribution_percent": round(
            100 * attributed / len(current), 2
        ) if current else None,
        "established_attribution_percent": round(
            100 * established_attributed / established, 2
        ) if established else None,
        "processes": dict(processes),
        "resources": usage,
        "duration_seconds": duration,
        "payload_capture": False,
        "command_line_capture": False,
        "environment_capture": False
    }

    result.update(stats)

    publish(result)

    return result


def self_test():
    assert public(ipaddress.ip_address("8.8.8.8"))

    for value in (
        "127.0.0.1",
        "10.77.0.101",
        "10.0.0.1",
        "224.0.0.1",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "ff02::1",
        "::ffff:10.77.0.101"
    ):
        assert not public(ipaddress.ip_address(value))

    raw = socket.inet_aton("8.8.4.4")
    encoded = int.from_bytes(
        raw, "big"
    ).to_bytes(4, sys.byteorder).hex()

    ip, port = endpoint(encoded + ":01BB", False)

    assert str(ip) == "8.8.4.4"
    assert port == 443

    print("SELF-TEST : OK")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return

    with LOCK.open("a") as lock:

        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        result = collect(configuration())

        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
