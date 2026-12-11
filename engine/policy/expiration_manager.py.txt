#!/bin/python3

import fcntl
import json
import os
import signal
import sqlite3
import time

import policy_engine as engine
import policy_sync as sync
import policy_publisher as publisher

ROOT = engine.ROOT
STATUS = ROOT / "expiration-status.json"

INTERVAL = 30
running = True


def stop(signum, frame):
    global running
    running = False


def cycle():
    cfg = engine.config()


    if cfg["enforcement"] != cfg["nginx_reload_enabled"]:
        raise RuntimeError("Inconsistent enforcement configuration")

    with (ROOT / "engine.lock").open("a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        db = sqlite3.connect(
            engine.DB,
            timeout=5
        )

        db.row_factory = sqlite3.Row

        try:
            result = engine.expire(db)

            active = db.execute("""
                SELECT COUNT(*)
                FROM policies
                WHERE expires_at IS NULL
                   OR expires_at > ?
            """, (int(time.time()),)).fetchone()[0]

        finally:
            db.close()

        publication = None

        if cfg["enforcement"] and not publisher.RECOVERY.exists():
            publication = publisher.publish()

        return {
            "publication": publication,
            "state": "healthy",
            "mode": cfg["mode"],
            "updated_at": sync.utc(),
            "pid": os.getpid(),
            "interval_seconds": INTERVAL,
            "expired": result["expired"],
            "active_policies": active,
            "emergency_stop": (
                ROOT / "emergency-stop"
            ).exists(),
            "automatic_banning": False,
            "nginx_modified": bool(
                publication and publication.get("configuration_changed")
            )
        }


def publish(data):
    sync.atomic_write(
        STATUS,
        json.dumps(data, indent=2) + "\n"
    )


# VALMIS_SNAPSHOT_WRAPPER

_publish_expiration_status = publish

def publish(data):
    _publish_expiration_status(data)

    try:
        import policy_snapshot
        policy_snapshot.main()
    except Exception as exc:
        print(
            "Snapshot refresh failed:",
            type(exc).__name__,
            flush=True
        )


# VALMIS_DECISION_MAINTENANCE
_publish_with_policy_snapshot = publish

def publish(data):
    _publish_with_policy_snapshot(data)
    try:
        import decision_maintenance
        decision_maintenance.run()
    except Exception as exc:
        print(
            "Decision maintenance failed:",
            type(exc).__name__,
            flush=True
        )




def main():

    os.umask(0o077)

    if os.geteuid() != 0:
        raise SystemExit("Root required")

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    with (ROOT / "expiration.lock").open("a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        while running:

            started = time.monotonic()

            try:
                publish(cycle())

            except BlockingIOError:
                publish({
                    "state": "deferred",
                    "updated_at": sync.utc(),
                    "reason": "policy_engine_busy",
                    "nginx_modified": False
                })

            except Exception as exc:
                publish({
                    "state": "error",
                    "updated_at": sync.utc(),
                    "error": str(exc),
                    "nginx_modified": False
                })

            while (
                running
                and time.monotonic() - started < INTERVAL
            ):
                time.sleep(1)


if __name__ == "__main__":
    main()
