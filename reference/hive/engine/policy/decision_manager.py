#!/bin/python3

import argparse
import datetime
import fcntl
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import time

import decision_registry as registry
import request_manager
import policy_engine as engine
import policy_publisher as publisher
import policy_snapshot

STATE = registry.STATE
QUEUE = request_manager.QUEUE

DURATIONS = {
    "15m": 900,
    "1h": 3600,
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
    "permanent": None
}

def confirm(message):
    with open("/dev/tty", "r") as terminal, open("/dev/tty", "w") as tty_output:
        tty_output.write(message + " (oui/non) : ")
        tty_output.flush()
        return terminal.readline().strip().lower() == "oui"

def already_processed(identifier):
    with registry.connect() as db:
        return db.execute(
            "SELECT status FROM decisions WHERE request_id=?",
            (identifier,)
        ).fetchone()

def approve(identifier):

    if already_processed(identifier):
        raise RuntimeError("Request already processed")

    request = registry.get_request(identifier)

    print(json.dumps(
        request,
        indent=2,
        ensure_ascii=True
    ))

    if not confirm("Approuver cette decision"):
        print("Operation cancelled")
        return

    if request["duration"] == "permanent":
        if not confirm("Confirmer le bannissement permanent"):
            print("Operation cancelled")
            return

    if (STATE / "emergency-stop").exists():
        raise RuntimeError("Emergency stop active")

    # Delegate actual policy changes to the established engine.
    # Record a durable reservation before invoking it.
    with registry.connect() as db:
        with db:
            registry.record(
                db,
                request,
                "pending_reconciliation",
                "Local approval reserved; execution pending"
            )

    command = [
        "/bin/python3",
        "/volume1/hive-web-maintenance/intelligence/"
        "policy/policy_engine.py",
        request["action"],
        request["ip"],
        "--reason",
        request["reason"]
    ]

    if request["action"] == "ban":
        command.extend([
            "--duration",
            request["duration"]
        ])

        if request["duration"] == "permanent":
            command.append("--confirm-permanent")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode != 0:
            raise RuntimeError(
                "Policy engine returned an error"
            )

        output = json.loads(result.stdout)

        publication = output.get("publication") or {}

        if publication.get("state") != "healthy":
            raise RuntimeError(
                "Publication requires reconciliation"
            )

        with registry.connect() as db:
            with db:
                db.execute(
                    """
                    UPDATE decisions
                    SET status='approved',
                        decision_reason=?,
                        decided_at=?
                    WHERE request_id=?
                    """,
                    (
                        "Locally approved; publisher healthy",
                        int(time.time()),
                        identifier
                    )
                )

        print(json.dumps(output, indent=2))

    except Exception:
        print(
            "Decision reserved. Manual reconciliation required."
        )
        raise

def cleanup():

    with registry.connect() as db:
        processed = {
            row[0] for row in db.execute(
                """
                SELECT request_id FROM decisions
                WHERE status IN ('approved','rejected','expired')
                """
            )
        }

    # The PHP-owned queue is accessed only as http.
    # IDs are strictly validated before constructing SQL.
    identifiers = sorted(
        value for value in processed
        if re.fullmatch(r"[0-9a-f]{32}", value)
    )

    if identifiers:
        quoted = ",".join(
            "'" + value + "'" for value in identifiers
        )

        sql = (
            "PRAGMA trusted_schema=OFF;"
            "PRAGMA busy_timeout=3000;"
            "DELETE FROM requests WHERE id IN ("
            + quoted + ");"
        )

        subprocess.run(
            [
                "sudo", "-u", "http",
                "/bin/sqlite3", QUEUE, sql
            ],
            check=True,
            timeout=10,
            capture_output=True,
            text=True
        )

    print("Processed queue cleanup completed")

def refresh():
    with registry.connect() as db:
        registry.publish(db)

    policy_snapshot.main()

def main():

    if os.geteuid() != 0:
        raise PermissionError("Root required")

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "command",
        choices=[
            "list",
            "history",
            "approve",
            "reject",
            "maintenance"
        ]
    )

    parser.add_argument("id", nargs="?")
    parser.add_argument("--reason", default="")

    args = parser.parse_args()

    with open(STATE / "decision-manager.lock", "a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        if args.command == "approve":

            if not args.id:
                raise ValueError("Request ID required")

            approve(args.id)

        elif args.command == "reject":

            if not args.id:
                raise ValueError("Request ID required")

            if already_processed(args.id):
                raise RuntimeError("Request already processed")

            with registry.connect() as db:
                registry.reject(
                    db,
                    args.id,
                    args.reason
                )

        elif args.command == "list":

            with registry.connect() as db:
                print(json.dumps(
                    registry.pending(db),
                    indent=2,
                    ensure_ascii=True
                ))

            return

        elif args.command == "history":

            with registry.connect() as db:
                print(json.dumps(
                    [
                        dict(row) for row in db.execute(
                            "SELECT * FROM decisions "
                            "ORDER BY decided_at DESC LIMIT 200"
                        )
                    ],
                    indent=2,
                    ensure_ascii=True
                ))

            return

        cleanup()
        refresh()

if __name__ == "__main__":
    main()
