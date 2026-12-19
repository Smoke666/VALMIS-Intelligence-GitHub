#!/usr/bin/env python3

import argparse
import ipaddress
import json
import sqlite3
import time
from pathlib import Path

BASE = Path("/volume1/hive-web-maintenance/intelligence/policy")
DB = Path("/volume1/hive-web-private/intelligence/policy/policies.sqlite")

CONFIG = json.loads(
    (BASE / "configuration.json").read_text()
)

PROTECTED = [
    ipaddress.ip_network(network, strict=False)
    for network in CONFIG["protected_networks"]
]


def canonical(value):
    address = ipaddress.ip_address(value)

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return address.ipv4_mapped

    return address


def protected(address):
    if not address.is_global:
        return True

    return any(
        address.version == network.version
        and address in network
        for network in PROTECTED
    )


def timestamp(value):
    if value is None:
        return None

    try:
        return float(value)
    except (ValueError, TypeError):
        from datetime import datetime

        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            raise ValueError("Timezone missing")

        return parsed.timestamp()


def read_policies():
    connection = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")

    try:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM policies ORDER BY id"
            )
        ]
    finally:
        connection.close()


def evaluate(value, policies):
    address = canonical(value)

    result = {
        "ip": str(address),
        "protected": protected(address),
        "decision": "observe",
        "enforced": False,
        "mode": "simulation"
    }

    if result["protected"]:
        result["decision"] = "protected"
        return result

    matches = []

    for policy in policies:
        if canonical(policy["ip"]) != address:
            continue

        expiry = timestamp(policy["expires_at"])

        if expiry is not None and expiry <= time.time():
            continue

        matches.append(policy)

    if len(matches) > 1:
        result["decision"] = "conflict"
        return result

    if matches:
        action = matches[0]["action"]

        if action not in ("allow", "watch", "ban"):
            raise ValueError("Unknown policy action")

        result["decision"] = {
            "allow": "allow",
            "watch": "observe",
            "ban": "would_block"
        }[action]

    return result


def self_test():
    assert protected(canonical("127.0.0.1"))
    assert protected(canonical("::1"))
    assert protected(canonical("10.77.0.58"))
    assert protected(canonical("10.77.0.90"))
    assert protected(canonical("10.77.0.101"))
    assert protected(canonical("::ffff:10.77.0.58"))

    sample = {
        "ip": "8.8.8.8",
        "action": "ban",
        "expires_at": time.time() + 900
    }

    assert evaluate(
        "8.8.8.8", [sample]
    )["decision"] == "would_block"

    sample["expires_at"] = time.time() - 1

    assert evaluate(
        "8.8.8.8", [sample]
    )["decision"] == "observe"

    assert evaluate(
        "10.77.0.58", []
    )["decision"] == "protected"

    assert not evaluate(
        "8.8.8.8", []
    )["enforced"]

    print("Self-tests: OK")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--ip")
    parser.add_argument("--audit", action="store_true")
    parser.add_argument("--self-test", action="store_true")

    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    policies = read_policies()

    if args.audit:
        errors = []

        for policy in policies:
            try:
                address = canonical(policy["ip"])
                timestamp(policy["expires_at"])

                if policy["action"] == "ban" and protected(address):
                    errors.append({
                        "id": policy["id"],
                        "error": "protected_address"
                    })

            except (ValueError, TypeError):
                errors.append({
                    "id": policy["id"],
                    "error": "invalid_policy"
                })

        print(json.dumps({
            "mode": "simulation",
            "enforcement": False,
            "policies": len(policies),
            "errors": errors
        }, indent=2))

    elif args.ip:
        print(json.dumps(
            evaluate(args.ip, policies),
            indent=2
        ))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
