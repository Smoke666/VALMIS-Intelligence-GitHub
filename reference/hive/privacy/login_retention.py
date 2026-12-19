#!/usr/bin/env python3

import argparse
import sqlite3
import time
import json
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

DATABASE = Path(
    "/volume1/hive-web-runtime/valmis/"
    "state/login-guard/attempts.sqlite"
)

RETENTION_DAYS = 30

CONDITION = """
    typeof(updated_at) = 'integer'
    AND updated_at > 0
    AND updated_at < ?
    AND typeof(blocked_until) = 'integer'
    AND blocked_until >= 0
    AND blocked_until <= ?
"""

def purge(db, apply=False, now=None):
    now = int(time.time()) if now is None else now
    cutoff = now - RETENTION_DAYS * 86400
    params = (cutoff, now)

    db.execute("PRAGMA busy_timeout=5000")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA secure_delete=ON")

    db.execute("BEGIN IMMEDIATE")

    try:
        if db.execute(
            "PRAGMA integrity_check"
        ).fetchall() != [("ok",)]:
            raise RuntimeError("Integrite SQLite invalide")

        total = db.execute(
            "SELECT COUNT(*) FROM login_attempts"
        ).fetchone()[0]

        active = db.execute(
            "SELECT COUNT(*) FROM login_attempts "
            "WHERE blocked_until > ?",
            (now,)
        ).fetchone()[0]

        candidates = db.execute(
            "SELECT COUNT(*) FROM login_attempts "
            "WHERE " + CONDITION,
            params
        ).fetchone()[0]

        deleted = 0

        if apply:
            cursor = db.execute(
                "DELETE FROM login_attempts WHERE "
                + CONDITION,
                params
            )

            deleted = cursor.rowcount

            remaining_active = db.execute(
                "SELECT COUNT(*) FROM login_attempts "
                "WHERE blocked_until > ?",
                (now,)
            ).fetchone()[0]

            if remaining_active != active:
                raise RuntimeError(
                    "Modification des blocages actifs"
                )

            if deleted != candidates:
                raise RuntimeError(
                    "Nombre de suppressions inattendu"
                )

            if db.execute(
                "PRAGMA foreign_key_check"
            ).fetchall():
                raise RuntimeError(
                    "Relations SQLite invalides"
                )

            db.commit()
        else:
            db.rollback()

        return {
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "component": "login_guard",
            "mode": "apply" if apply else "simulation",
            "retention_days": RETENTION_DAYS,
            "total_before": total,
            "active_blocks_preserved": active,
            "candidates": candidates,
            "rows_deleted": deleted,
            "total_after": total - deleted,
            "status": "ok"
        }

    except Exception:
        db.rollback()
        raise

def self_test():
    now = int(time.time())
    day = 86400

    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("""
            CREATE TABLE login_attempts (
                id INTEGER PRIMARY KEY,
                updated_at INTEGER,
                blocked_until INTEGER
            )
        """)

        db.executemany(
            "INSERT INTO login_attempts VALUES (?,?,?)",
            [
                (1, now - 40*day, 0),
                (2, now - 40*day, now + day),
                (3, now - day, 0),
                (4, -1, 0),
                (5, now + day, 0),
                (6, now - 40*day, None)
            ]
        )

        db.commit()

        result = purge(db, False, now)
        assert result["candidates"] == 1
        assert result["rows_deleted"] == 0

        result = purge(db, True, now)
        assert result["rows_deleted"] == 1
        assert result["active_blocks_preserved"] == 1

        remaining = db.execute(
            "SELECT id FROM login_attempts ORDER BY id"
        ).fetchall()

        assert remaining == [
            (2,), (3,), (4,), (5,), (6,)
        ]

        print("Simulation : OK")
        print("Suppression transactionnelle : OK")
        print("Protection des blocages actifs : OK")
        print("Protection des dates invalides : OK")
        print("Protection des donnees recentes : OK")
        print("Tests : OK")

def main():
    parser = argparse.ArgumentParser()

    modes = parser.add_mutually_exclusive_group(
        required=True
    )

    modes.add_argument(
        "--self-test", action="store_true"
    )
    modes.add_argument(
        "--simulate", action="store_true"
    )
    modes.add_argument(
        "--apply", action="store_true"
    )

    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if not DATABASE.is_file():
        raise FileNotFoundError(DATABASE)

    with closing(sqlite3.connect(
        DATABASE.as_uri() + "?mode=rw",
        uri=True,
        timeout=5
    )) as db:
        result = purge(db, args.apply)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
