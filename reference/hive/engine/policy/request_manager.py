#!/bin/python3

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import time

BASE = pathlib.Path(
    "/volume1/hive-web-maintenance/intelligence/policy"
)

STATE = pathlib.Path(
    "/volume1/hive-web-private/intelligence/policy"
)

QUEUE = (
    "/volume1/hive-web-runtime/valmis/"
    "intelligence/policy/requests/requests.sqlite"
)

def requests():
    result = subprocess.run(
        [
            "sudo", "-u", "http",
            "/bin/sqlite3", "-readonly", "-json",
            QUEUE,
            "SELECT id,ip,action,duration,reason,"
            "confirmed,created_at FROM requests "
            "ORDER BY created_at DESC LIMIT 200;"
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=True
    )

    if len(result.stdout) > 1048576:
        raise RuntimeError("Request data too large")

    rows = json.loads(result.stdout or "[]")

    if not isinstance(rows, list):
        raise RuntimeError("Invalid request data")

    return rows

def validate(row):
    identifier = row.get("id")

    if not isinstance(identifier, str) or not re.fullmatch(
        r"[0-9a-f]{32}", identifier
    ):
        raise ValueError("Invalid request identifier")

    value = row.get("ip")

    if not isinstance(value, str) or "/" in value or "%" in value:
        raise ValueError("Invalid IP")

    address = ipaddress.ip_address(value)

    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped or address

    if not address.is_global or address.is_multicast:
        raise ValueError("Non-public address")

    action = row.get("action")

    if action not in ("ban", "allow", "watch", "remove"):
        raise ValueError("Invalid action")

    reason = row.get("reason")

    if (
        not isinstance(reason, str)
        or not 3 <= len(reason.strip()) <= 500
        or not reason.isprintable()
    ):
        raise ValueError("Invalid reason")

    duration = row.get("duration")

    if action == "ban":
        if duration not in (
            "15m", "1h", "24h", "7d", "30d", "permanent"
        ):
            raise ValueError("Invalid duration")
    elif duration is not None:
        raise ValueError("Unexpected duration")

    if row.get("confirmed") != 1:
        raise ValueError("Unconfirmed request")

    created = row.get("created_at")

    if type(created) is not int:
        raise ValueError("Invalid timestamp")

    age = time.time() - created

    if age < -60 or age > 86400:
        raise ValueError("Request expired or invalid timestamp")

    return {
        "id": identifier,
        "ip": str(address),
        "action": action,
        "duration": duration,
        "reason": reason.strip(),
        "created_at": created
    }

def main():
    if os.geteuid() != 0:
        raise PermissionError("Root required")

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "command",
        choices=["list", "review"]
    )

    parser.add_argument("id", nargs="?")

    args = parser.parse_args()

    rows = requests()

    if args.command == "list":
        for row in rows:
            try:
                print(json.dumps(
                    validate(row),
                    ensure_ascii=True
                ))
            except (ValueError, TypeError):
                print("Invalid or expired request ignored")

        return

    if not args.id or not re.fullmatch(
        r"[0-9a-f]{32}", args.id
    ):
        raise ValueError("Request ID required")

    selected = [
        row for row in rows
        if row.get("id") == args.id
    ]

    if len(selected) != 1:
        raise RuntimeError("Request missing or ambiguous")

    request = validate(selected[0])

    print("\n=== REQUEST REVIEW ===")

    print(json.dumps(
        request,
        indent=2,
        ensure_ascii=True
    ))

    print("\n=== LOCAL VALIDATION ===")

    print(
        "This request is not yet applied."
    )

    print(
        "Use the existing local Policy Engine "
        "after reviewing the decision."
    )

    if (STATE / "emergency-stop").exists():
        print("WARNING: Emergency stop active")

if __name__ == "__main__":
    main()
