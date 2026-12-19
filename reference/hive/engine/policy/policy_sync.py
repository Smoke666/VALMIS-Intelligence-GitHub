#!/bin/python3

import argparse
import datetime
import fcntl
import hashlib
import math
import ipaddress
import json
import os
import pathlib
import sqlite3
import tempfile
import time

BASE = pathlib.Path(
    "/volume1/hive-web-maintenance/intelligence/policy"
)

STATE = pathlib.Path(
    "/volume1/hive-web-private/intelligence/policy"
)

DB = STATE / "policies.sqlite"
CONFIG = BASE / "configuration.json"
CANDIDATE = STATE / "nginx-policy.candidate"
STATUS = STATE / "synchronization-status.json"

MAP = pathlib.Path(
    "/usr/local/etc/nginx/conf.d/http.valmis-ip-policy.conf"
)

RULE = pathlib.Path(
    "/usr/local/etc/nginx/conf.d/"
    "SITE-ID/"
    "user.conf.valmis-ip-policy"
)

PROTECTED = [
    "127.0.0.0/8",
    "::1/128",
    "10.77.0.0/24",
    "203.0.113.158/32",
    "2001:db8:1::158/128"
]


def utc():
    return datetime.datetime.now(
        datetime.timezone.utc
    ).isoformat()


def canonical(value):
    value = str(value).strip()

    if "/" in value or "%" in value:
        raise ValueError("Adresse IP individuelle requise")

    address = ipaddress.ip_address(value)

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            address = address.ipv4_mapped

    return address


def protected(address, networks):
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_loopback
        or address.is_link_local
    ):
        return True

    return any(
        address.version == network.version
        and address in network
        for network in networks
    )


def expiration(value):
    if value is None:
        return None

    try:
        return float(value)
    except (TypeError, ValueError):
        parsed = datetime.datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            raise ValueError("Expiration sans fuseau horaire")

        return parsed.timestamp()


def atomic_write(path, content):
    fd, temporary = tempfile.mkstemp(
        prefix=".policy-",
        dir=str(path.parent)
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

        os.chmod(temporary, 0o600)
        os.replace(temporary, str(path))

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def render(addresses):
    lines = [
        "# VALMIS IP POLICY",
        "# Generated candidate - not deployed",
        "geo $realip_remote_addr $valmis_ip_denied {",
        "    default 0;"
    ]

    for address in sorted(
        addresses,
        key=lambda item: (item.version, int(item))
    ):
        lines.append("    {} 1;".format(address))

    lines.append("}")

    return "\n".join(lines) + "\n"


def synchronize():
    config = json.loads(CONFIG.read_text())

    if config.get("automatic_banning") is not False:
        raise RuntimeError("Bannissement automatique non autorise")

    if config.get("protect_non_global_addresses") is not True:
        raise RuntimeError("Protection des IP privees requise")

    networks = [
        ipaddress.ip_network(value, strict=True)
        for value in PROTECTED + config.get(
            "protected_networks", []
        )
    ]

    db = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True,
        timeout=5
    )

    db.row_factory = sqlite3.Row

    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")

        rows = db.execute(
            """
            SELECT ip, action, expires_at
            FROM policies
            """
        ).fetchall()

    finally:
        db.close()

    now = time.time()

    bans = set()
    allowed = set()
    watched = set()
    expired = 0
    rejected = []

    for row in rows:
        try:
            address = canonical(row["ip"])
            deadline = expiration(row["expires_at"])

            if deadline is not None and not math.isfinite(deadline):
                raise ValueError("Invalid expiration")

            if deadline is not None and deadline <= now:
                expired += 1
                continue

            action = row["action"]

            if action == "allow":
                allowed.add(address)

            elif action == "watch":
                watched.add(address)

            elif action == "ban":
                if protected(address, networks):
                    rejected.append({
                        "ip": str(address),
                        "reason": "protected_address"
                    })
                else:
                    bans.add(address)

            else:
                raise ValueError("Action inconnue")

        except (ValueError, TypeError, OverflowError):
            rejected.append({
                "reason": "invalid_policy"
            })

    conflicts = bans.intersection(allowed | watched)

    bans.difference_update(allowed | watched)

    if rejected or conflicts:
        raise RuntimeError(
            "Politiques invalides ou contradictoires : "
            "generation interrompue"
        )

    candidate = render(bans)

    atomic_write(CANDIDATE, candidate)

    result = {
        "state": "healthy",
        "mode": "simulation",
        "generated_at": utc(),
        "policies": len(rows),
        "candidate_bans": len(bans),
        "allowed": len(allowed),
        "watched": len(watched),
        "expired": expired,
        "rejected": len(rejected),
        "conflicts": len(conflicts),
        "candidate_sha256": hashlib.sha256(
            candidate.encode()
        ).hexdigest(),
        "nginx_foundation_present": (
            MAP.is_file() and RULE.is_file()
        ),
        "client_identity_verified": config.get(
            "client_identity_verified", False
        ),
        "enforcement": False,
        "automatic_banning": False,
        "nginx_modified": False,
        "nginx_reloaded": False
    }

    atomic_write(
        STATUS,
        json.dumps(result, indent=2) + "\n"
    )

    return result


def self_test():
    networks = [
        ipaddress.ip_network(value)
        for value in PROTECTED
    ]

    for value in (
        "127.0.0.1",
        "::1",
        "10.77.0.58",
        "10.77.0.90",
        "10.77.0.101",
        "203.0.113.158",
        "2001:db8:1::158"
    ):
        assert protected(canonical(value), networks)

    assert canonical("::ffff:10.77.0.58") == (
        canonical("10.77.0.58")
    )

    for value in ("invalid", "10.77.0.0/24", "fe80::1%eth1"):
        try:
            canonical(value)
        except ValueError:
            pass
        else:
            raise AssertionError("Adresse invalide acceptee")

    assert expiration(None) is None
    assert expiration(1000) == 1000
    assert expiration("1000") == 1000

    assert render(set()).count("default 0;") == 1

    sample = render({
        canonical("192.0.2.10"),
        canonical("2001:db8::10")
    })

    assert "192.0.2.10 1;" in sample
    assert "2001:db8::10 1;" in sample

    print("SELF-TEST: OK")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--self-test",
        action="store_true"
    )

    parser.add_argument(
        "--status",
        action="store_true"
    )

    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("Execution root requise")

    if args.self_test:
        self_test()
        return

    if args.status:
        print(STATUS.read_text())
        return

    with open(STATE / "engine.lock", "a+") as lock:
        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        print(json.dumps(synchronize(), indent=2))


if __name__ == "__main__":
    main()
