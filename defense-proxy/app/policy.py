import ipaddress
import sqlite3
import time

from pathlib import Path
from contextlib import closing

BASE = Path("/volume1/valmis-defense-proxy")
DATABASE = BASE / "data" / "policies.sqlite"

PROTECTED_NETWORKS = (
    # VALMIS_LEGACY_PROTECTED_NETWORKS
    ipaddress.ip_network("203.0.113.158/32"),
    ipaddress.ip_network("2001:db8:1::158/128"),

    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

DURATIONS = {
    "15m": 900,
    "1h": 3600,
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
    "permanent": None,
}

def connect():
    db = sqlite3.connect(str(DATABASE), timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=5000")
    db.execute("PRAGMA trusted_schema=OFF")
    return db

def canonical(value):
    if not isinstance(value, str):
        raise ValueError("Adresse IP invalide")

    if "%" in value or "/" in value:
        raise ValueError("Adresse IP invalide")

    address = ipaddress.ip_address(value.strip())

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            address = address.ipv4_mapped

    return address

def protected(address):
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
        for network in PROTECTED_NETWORKS
    )

def evaluate(value):
    address = canonical(value)

    if protected(address):
        return "allow"

    now = int(time.time())

    with closing(connect()) as db:
        row = db.execute(
            """
            SELECT action FROM policies
            WHERE ip = ?
            AND (expires_at IS NULL OR expires_at > ?)
            """,
            (str(address), now)
        ).fetchone()

    return row["action"] if row else "allow"

def apply_policy(value, action, reason, duration=None):
    address = canonical(value)
    ip = str(address)

    if action not in {"ban", "allow", "watch", "remove"}:
        raise ValueError("Action invalide")

    if not isinstance(reason, str):
        raise ValueError("Motif invalide")

    reason = reason.strip()

    if not 3 <= len(reason) <= 500:
        raise ValueError("Motif invalide")

    if any(ord(c) < 32 or ord(c) == 127 for c in reason):
        raise ValueError("Motif invalide")

    if action == "ban" and protected(address):
        raise ValueError("Adresse IP protegee")

    now = int(time.time())
    expires = None

    if action == "ban":
        if duration not in DURATIONS:
            raise ValueError("Duree invalide")

        seconds = DURATIONS[duration]

        if seconds is not None:
            expires = now + seconds

    with closing(connect()) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")

            previous = db.execute(
                """
                SELECT action FROM policies
                WHERE ip = ?
                AND (expires_at IS NULL OR expires_at > ?)
                """,
                (ip, now)
            ).fetchone()

            if (
                action in {"ban", "watch"}
                and previous
                and previous["action"] == "allow"
            ):
                raise ValueError("Conflit whitelist")

            if action == "remove":
                db.execute(
                    "DELETE FROM policies WHERE ip = ?",
                    (ip,)
                )
            else:
                db.execute(
                    """
                    INSERT INTO policies
                    (ip, action, reason, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        action = excluded.action,
                        reason = excluded.reason,
                        created_at = excluded.created_at,
                        expires_at = excluded.expires_at
                    """,
                    (ip, action, reason, now, expires)
                )

            db.execute(
                """
                INSERT INTO audit
                (ip, action, reason, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (ip, action, reason, now)
            )

    return {
        "ip": ip,
        "action": action,
        "expires_at": expires
    }

def list_policies():
    with closing(connect()) as db:
        rows = db.execute(
            "SELECT * FROM policies ORDER BY created_at DESC"
        ).fetchall()

    return [dict(row) for row in rows]
