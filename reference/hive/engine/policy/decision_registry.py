#!/bin/python3

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import pwd
import re
import sqlite3
import tempfile
import time

import request_manager

STATE = pathlib.Path(
    "/volume1/hive-web-private/intelligence/policy"
)

RUNTIME = pathlib.Path(
    "/volume1/hive-web-runtime/valmis/intelligence/policy"
)

DB = STATE / "decisions.sqlite"
POLICIES = STATE / "policies.sqlite"

def actor():
    return pwd.getpwuid(
        int(os.environ.get("SUDO_UID", os.getuid()))
    ).pw_name

def digest(request):
    data = json.dumps(
        request,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":")
    ).encode()

    return hashlib.sha256(data).hexdigest()

def connect():
    db = sqlite3.connect(str(DB), timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema=OFF")
    return db

def get_request(identifier):
    if not re.fullmatch(r"[0-9a-f]{32}", identifier):
        raise ValueError("Invalid request ID")

    rows = [
        row for row in request_manager.requests()
        if row.get("id") == identifier
    ]

    if len(rows) != 1:
        raise RuntimeError("Request missing or ambiguous")

    return request_manager.validate(rows[0])

def record(db, request, status, reason, audit_id=None):
    db.execute(
        """
        INSERT INTO decisions (
            request_id, request_sha256,
            ip, action, duration, reason,
            status, decision_reason,
            decided_at, actor, policy_audit_id
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            request["id"],
            digest(request),
            request["ip"],
            request["action"],
            request["duration"],
            request["reason"],
            status,
            reason,
            int(time.time()),
            actor(),
            audit_id
        )
    )

def reconcile_test(db):
    identifier = "8c46131975fd336c84c2e209cb39ed3e"

    if db.execute(
        "SELECT 1 FROM decisions WHERE request_id=?",
        (identifier,)
    ).fetchone():
        print("Test already reconciled")
        return

    expected = {
        "id": identifier,
        "ip": "198.51.100.3",
        "action": "watch",
        "duration": None,
        "reason": "TEST",
        "created_at": 1796958519
    }

    # Historical reconciliation does not execute a policy.
    # It checks the known audit evidence instead.
    source = sqlite3.connect(
        "file:" + str(POLICIES) + "?mode=ro",
        uri=True
    )

    source.row_factory = sqlite3.Row

    try:
        row = source.execute(
            """
            SELECT id,action,ip,detail
            FROM audit_trail WHERE id=6
            """
        ).fetchone()

        if row is None:
            raise RuntimeError("Audit evidence missing")

        detail = json.loads(row["detail"])
        current = detail.get("current") or {}

        if (
            row["action"] != "manual_watch"
            or row["ip"] != expected["ip"]
            or current.get("action") != "watch"
            or current.get("created_at") != 1796958701
            or current.get("reason") !=
                "TEST - Demande Active Defense approuvee localement"
        ):
            raise RuntimeError("Audit evidence mismatch")

    finally:
        source.close()

    with db:
        record(
            db,
            expected,
            "approved",
            "Historical reconciliation with audit #6",
            6
        )

    print("Historical request reconciled without replay")

def pending(db):
    processed = {
        row[0] for row in db.execute(
            "SELECT request_id FROM decisions"
        )
    }

    result = []

    for row in request_manager.requests():
        try:
            request = request_manager.validate(row)

            if request["id"] not in processed:
                request["status"] = "pending"
                result.append(request)

        except (ValueError, TypeError):
            continue

    return result

def publish(db):
    history = [
        dict(row) for row in db.execute(
            """
            SELECT * FROM decisions
            ORDER BY decided_at DESC LIMIT 200
            """
        )
    ]

    requests = pending(db)

    payload = {
        "schema": 1,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
        "automatic_approval": False,
        "pending": requests,
        "history": history
    }

    fd, name = tempfile.mkstemp(
        prefix=".decisions-",
        dir=str(RUNTIME)
    )

    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(
                payload,
                stream,
                ensure_ascii=True,
                allow_nan=False
            )
            stream.flush()
            os.fsync(stream.fileno())

        import grp

        os.chown(name, 0, grp.getgrnam("http").gr_gid)
        os.chmod(name, 0o640)

        os.replace(
            name,
            str(RUNTIME / "decisions.json")
        )

    finally:
        if os.path.exists(name):
            os.unlink(name)

    print(json.dumps({
        "state": "healthy",
        "pending": len(requests),
        "history": len(history),
        "automatic_approval": False
    }))

def reject(db, identifier, reason):
    request = get_request(identifier)

    reason = reason.strip()

    if not 3 <= len(reason) <= 500 or not reason.isprintable():
        raise ValueError("Invalid rejection reason")

    print(json.dumps(request, indent=2, ensure_ascii=True))

    with open("/dev/tty", "r") as terminal, open("/dev/tty", "w") as tty_output:
        tty_output.write("Confirmer le rejet (oui/non) : ")
        tty_output.flush()

        if terminal.readline().strip().lower() != "oui":
            print("Cancelled")
            return

    with db:
        record(db, request, "rejected", reason)

    print("Request rejected")

def main():
    if os.geteuid() != 0:
        raise PermissionError("Root required")

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "command",
        choices=[
            "list",
            "history",
            "reject",
            "publish",
            "reconcile-test"
        ]
    )

    parser.add_argument("id", nargs="?")
    parser.add_argument("--reason", default="")

    args = parser.parse_args()
    db = connect()

    try:
        if args.command == "reconcile-test":
            reconcile_test(db)

        elif args.command == "reject":
            reject(db, args.id or "", args.reason)

        elif args.command == "list":
            print(json.dumps(
                pending(db),
                indent=2,
                ensure_ascii=True
            ))

        elif args.command == "history":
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

        if args.command in (
            "publish", "reject", "reconcile-test"
        ):
            publish(db)

    finally:
        db.close()

if __name__ == "__main__":
    main()
