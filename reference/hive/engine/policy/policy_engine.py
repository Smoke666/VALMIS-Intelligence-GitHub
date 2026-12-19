#!/bin/python3

import argparse
import datetime
import fcntl
import ipaddress
import json
import os
import pwd
import sqlite3
import time

from pathlib import Path

BASE = Path(
    "/volume1/hive-web-maintenance/intelligence/policy"
)

ROOT = Path(
    "/volume1/hive-web-private/intelligence/policy"
)

DB = ROOT / "policies.sqlite"

DURATIONS = {
    "15m": 900,
    "1h": 3600,
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
    "permanent": None
}

TRUSTED_PROXIES = (
    "203.0.113.158/32",
    "2001:db8:1::158/128"
)


def config():

    data = json.loads(
        (BASE / "configuration.json").read_text()
    )

    if data["automatic_banning"] is not False:
        raise RuntimeError(
            "Automatic banning must remain disabled"
        )

    if data["protect_non_global_addresses"] is not True:
        raise RuntimeError(
            "Non-global address protection required"
        )

    return data


def canonical(value):

    if "%" in value or "/" in value:
        raise ValueError("Single IP address required")

    address = ipaddress.ip_address(value)

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            address = address.ipv4_mapped

    return address


def protected(address, cfg):

    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_loopback
        or address.is_link_local
    ):
        return True

    networks = (
        list(cfg["protected_networks"])
        + list(TRUSTED_PROXIES)
    )

    for value in networks:

        network = ipaddress.ip_network(
            value, strict=False
        )

        if (
            address.version == network.version
            and address in network
        ):
            return True

    return False


def actor():

    uid = os.getuid()
    sudo_uid = os.environ.get("SUDO_UID")

    if sudo_uid and sudo_uid.isdigit():
        uid = int(sudo_uid)

    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = str(uid)

    return {
        "username": name,
        "uid": uid,
        "effective_uid": os.geteuid(),
        "channel": "local_cli"
    }


def utc():

    return datetime.datetime.now(
        datetime.timezone.utc
    ).isoformat()


def reason_text(value):

    value = value.strip()

    if not 3 <= len(value) <= 500:
        raise ValueError(
            "Reason must contain 3 to 500 characters"
        )

    if any(not c.isprintable() for c in value):
        raise ValueError(
            "Invalid characters in reason"
        )

    return value


def audit(db, action, ip, detail):

    payload = {
        "actor": actor(),
        **detail
    }

    db.execute("""
        INSERT INTO audit_trail
        (ts,action,ip,detail)
        VALUES (?,?,?,?)
    """, (
        utc(),
        action,
        ip,
        json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":")
        )
    ))


def get_policy(db, ip):

    row = db.execute("""
        SELECT *
        FROM policies
        WHERE ip=?
    """, (ip,)).fetchone()

    return dict(row) if row else None


def apply_policy(
    db, cfg, action, value,
    reason, duration=None,
    confirmed=False,
    replace=False
):

    address = canonical(value)
    ip = str(address)
    reason = reason_text(reason)

    if action not in ("ban", "allow", "watch", "remove"):
        raise ValueError("Unknown action")

    if action == "ban" and protected(address, cfg):
        raise ValueError("Protected IP address")

    if action == "ban":

        if duration is None and not confirmed:
            raise ValueError(
                "Permanent ban requires confirmation"
            )

        if duration is not None:

            if duration not in cfg[
                "allowed_durations_seconds"
            ]:
                raise ValueError("Invalid duration")

    now = int(time.time())

    expiry = (
        now + duration
        if duration is not None else None
    )

    with db:

        previous = get_policy(db, ip)

        active = (
            previous is not None
            and (
                previous["expires_at"] is None
                or previous["expires_at"] > now
            )
        )

        # VALMIS_WHITELIST_PRIORITY
        if (
            action == "ban"
            and active
            and previous["action"] == "allow"
        ):
            raise ValueError(
                "Whitelist conflict: active allow policy"
            )

        if action == "remove":

            if previous is None:
                raise ValueError("Policy not found")

            db.execute("""
                DELETE FROM policies
                WHERE ip=?
            """, (ip,))

        else:

            if (
                active
                and previous["action"] != action
                and not replace
            ):
                raise ValueError(
                    "Existing active policy: "
                    "explicit replacement required"
                )

            db.execute("""
                INSERT INTO policies
                (
                    ip,action,reason,
                    created_at,expires_at,updated_at
                )
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(ip) DO UPDATE SET
                    action=excluded.action,
                    reason=excluded.reason,
                    created_at=excluded.created_at,
                    expires_at=excluded.expires_at,
                    updated_at=excluded.updated_at
            """, (
                ip, action, reason,
                now, expiry, now
            ))

        current = get_policy(db, ip)

        audit(db, "manual_" + action, ip, {
            "reason": reason,
            "previous": previous,
            "current": current,
            "enforced": False
        })

    return {
        "ip": ip,
        "action": action,
        "previous": previous,
        "current": current,
        "enforced": False,
        "state": "policy_recorded"
    }


def expire(db):

    now = int(time.time())

    with db:

        rows = list(db.execute("""
            SELECT *
            FROM policies
            WHERE expires_at IS NOT NULL
              AND expires_at <= ?
        """, (now,)))

        for row in rows:

            audit(
                db,
                "policy_expired",
                row["ip"],
                {
                    "previous": dict(row),
                    "enforced": False
                }
            )

            db.execute("""
                DELETE FROM policies
                WHERE id=?
            """, (row["id"],))

    return {
        "expired": len(rows),
        "nginx_modified": False
    }


def list_policies(db):

    now = int(time.time())

    result = []

    for row in db.execute("""
        SELECT *
        FROM policies
        ORDER BY updated_at DESC
    """):

        item = dict(row)
        expiry = item["expires_at"]

        item["active"] = (
            expiry is None or expiry > now
        )

        item["remaining_seconds"] = (
            max(0, expiry - now)
            if expiry is not None else None
        )

        item["enforced"] = False

        result.append(item)

    return result


def self_test(cfg):

    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row

    db.executescript("""
        CREATE TABLE policies (
            id INTEGER PRIMARY KEY,
            ip TEXT NOT NULL UNIQUE,
            action TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE audit_trail (
            id INTEGER PRIMARY KEY,
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            ip TEXT,
            detail TEXT NOT NULL
        );
    """)

    assert protected(
        canonical("10.77.0.101"), cfg
    )

    assert protected(
        canonical("127.0.0.1"), cfg
    )

    assert protected(
        canonical("::1"), cfg
    )

    assert protected(
        canonical("203.0.113.158"), cfg
    )

    assert protected(
        canonical("2001:db8:1::158"), cfg
    )

    assert protected(
        canonical("::ffff:10.77.0.90"), cfg
    )

    assert protected(
        canonical("224.0.0.1"), cfg
    )

    try:
        apply_policy(
            db, cfg, "ban",
            "10.77.0.101",
            "Synthetic test",
            900
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Protected IP accepted")

    # Synthetic policies exist only in memory.
    ip = "8.8.8.8"

    apply_policy(
        db, cfg, "ban", ip,
        "Synthetic temporary policy", 900
    )

    assert get_policy(db, ip)["action"] == "ban"

    try:
        apply_policy(
            db, cfg, "allow", ip,
            "Synthetic conflict"
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Conflict not rejected")

    apply_policy(
        db, cfg, "allow", ip,
        "Synthetic replacement",
        replace=True
    )

    assert get_policy(db, ip)["action"] == "allow"

    apply_policy(
        db, cfg, "remove", ip,
        "Synthetic removal"
    )

    assert get_policy(db, ip) is None

    try:
        apply_policy(
            db, cfg, "ban", ip,
            "Synthetic permanent policy"
        )
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Permanent confirmation missing"
        )

    apply_policy(
        db, cfg, "ban", ip,
        "Synthetic confirmed permanent policy",
        confirmed=True
    )

    assert get_policy(db, ip)["expires_at"] is None

    with db:
        db.execute("""
            UPDATE policies
            SET expires_at=?
            WHERE ip=?
        """, (int(time.time()) - 1, ip))

    assert expire(db)["expired"] == 1
    assert get_policy(db, ip) is None

    assert db.execute("""
        SELECT COUNT(*) FROM audit_trail
    """).fetchone()[0] == 5

    db.close()

    print("Manual Policy synthetic tests : OK")


def main():

    parser = argparse.ArgumentParser(
        description="VALMIS manual IP policy manager"
    )

    parser.add_argument(
        "--self-test",
        action="store_true"
    )

    sub = parser.add_subparsers(dest="command")

    for name in ("ban", "allow", "watch", "remove"):

        command = sub.add_parser(name)

        command.add_argument("ip")
        command.add_argument("--reason", required=True)

        if name != "remove":
            command.add_argument(
                "--replace",
                action="store_true"
            )

        if name == "ban":

            command.add_argument(
                "--duration",
                choices=DURATIONS,
                required=True
            )

            command.add_argument(
                "--confirm-permanent",
                action="store_true"
            )

    sub.add_parser("list")
    sub.add_parser("expire")
    sub.add_parser("status")

    audit_parser = sub.add_parser("audit")

    audit_parser.add_argument(
        "--limit",
        type=int,
        default=20
    )

    args = parser.parse_args()
    cfg = config()

    if args.self_test:
        self_test(cfg)
        return

    if os.geteuid() != 0:
        raise PermissionError("Root required")

    if not args.command:
        parser.print_help()
        return


    if cfg["enforcement"] != cfg["nginx_reload_enabled"]:
        raise RuntimeError("Inconsistent enforcement configuration")

    with (ROOT / "engine.lock").open("a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        db = sqlite3.connect(DB, timeout=10)
        db.row_factory = sqlite3.Row

        try:

            if args.command in (
                "ban", "allow", "watch", "remove"
            ):

                result = apply_policy(
                    db,
                    cfg,
                    args.command,
                    args.ip,
                    args.reason,
                    DURATIONS.get(
                        getattr(args, "duration", None)
                    ),
                    getattr(
                        args,
                        "confirm_permanent",
                        False
                    ),
                    getattr(args, "replace", False)
                )

            elif args.command == "list":

                result = list_policies(db)

            elif args.command == "expire":

                result = expire(db)

            elif args.command == "audit":

                limit = min(
                    1000, max(1, args.limit)
                )

                result = [
                    dict(row)
                    for row in db.execute("""
                        SELECT *
                        FROM audit_trail
                        ORDER BY id DESC
                        LIMIT ?
                    """, (limit,))
                ]

            elif args.command == "status":

                result = {
                    "state": "healthy",
                    "mode": cfg["mode"],
                    "enforcement": cfg["enforcement"],
                    "automatic_banning": False,
                    "client_identity_verified": cfg[
                        "client_identity_verified"
                    ],
                    "scope": cfg["scope"],
                    "policies": db.execute("""
                        SELECT COUNT(*) FROM policies
                    """).fetchone()[0],
                    "audit_entries": db.execute("""
                        SELECT COUNT(*) FROM audit_trail
                    """).fetchone()[0]
                }

            if args.command in (
                "ban", "allow", "watch", "remove", "expire"
            ) and cfg["enforcement"]:
                import policy_publisher

                try:
                    result["publication"] = policy_publisher.publish()
                except Exception:
                    result["publication"] = {
                        "state": "pending_reconciliation",
                        "enforcement_confirmed": False
                    }

            print(json.dumps(
                result,
                indent=2,
                ensure_ascii=False
            ))

        finally:
            db.close()


if __name__ == "__main__":
    main()
