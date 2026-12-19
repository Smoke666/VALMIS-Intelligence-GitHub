#!/bin/python3

import fcntl
import json
import os
import pathlib
import time

import decision_registry as registry
import decision_manager as manager
import request_manager

STATE = registry.STATE

def expire_requests(db):

    processed = {
        row[0] for row in db.execute(
            "SELECT request_id FROM decisions"
        )
    }

    expired = 0
    now = int(time.time())

    for row in request_manager.requests():

        if not isinstance(row, dict):
            continue

        identifier = row.get("id")
        created = row.get("created_at")

        if not isinstance(identifier, str):
            continue

        if identifier in processed:
            continue

        if type(created) is not int:
            continue

        if created < 0 or now - created <= 86400:
            continue

        # Validate all other fields using the existing validator.
        candidate = dict(row)
        candidate["created_at"] = now

        try:
            request = request_manager.validate(candidate)
        except (ValueError, TypeError):
            continue

        request["created_at"] = created

        with db:
            registry.record(
                db,
                request,
                "expired",
                "Request exceeded its 24-hour validity"
            )

        processed.add(identifier)
        expired += 1

    return expired

def run():

    if os.geteuid() != 0:
        raise PermissionError("Root required")

    with open(STATE / "decision-manager.lock", "a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            return {
                "state": "deferred",
                "reason": "decision_manager_busy"
            }

        db = registry.connect()

        try:
            expired = expire_requests(db)
            manager.cleanup()
            registry.publish(db)

        finally:
            db.close()

        return {
            "state": "healthy",
            "expired": expired,
            "automatic_approval": False,
            "updated_at": int(time.time())
        }

if __name__ == "__main__":
    print(json.dumps(run()))
