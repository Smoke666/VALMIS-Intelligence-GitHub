#!/usr/bin/env python3

import argparse
import sqlite3
import time
import json

from contextlib import closing
from datetime import datetime, timezone

DATABASE = (
    "/volume1/valmis-defense-proxy/"
    "data/http-details.sqlite"
)

RETENTION_DAYS = 7

CONDITION = """
    c.classification = 'ordinary'
    AND typeof(c.legal_hold) = 'integer'
    AND c.legal_hold = 0
    AND typeof(c.protected_until) = 'integer'
    AND c.protected_until >= 0
    AND c.protected_until <= ?
    AND typeof(h.ts) = 'integer'
    AND h.ts > 0
    AND h.ts < ?
"""


def purge(db, apply=False, now=None):

    now = int(time.time()) if now is None else now
    cutoff = now - RETENTION_DAYS * 86400

    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=5000")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")

    db.execute("BEGIN IMMEDIATE")

    try:

        if db.execute(
            "PRAGMA integrity_check"
        ).fetchall() != [("ok",)]:
            raise RuntimeError("Integrite invalide")

        if db.execute(
            "PRAGMA foreign_key_check"
        ).fetchall():
            raise RuntimeError("Relations invalides")

        total = db.execute(
            "SELECT COUNT(*) FROM http_details"
        ).fetchone()[0]

        candidates = db.execute(
            """
            SELECT h.request_id
            FROM http_details h
            JOIN http_detail_classification c
                ON c.request_id = h.request_id
            WHERE
            """ + CONDITION,
            (now, cutoff)
        ).fetchall()

        deleted = 0

        if apply:

            for (request_id,) in candidates:

                result = db.execute("""
                    DELETE FROM http_detail_classification
                    WHERE request_id=?
                """, (request_id,))

                if result.rowcount != 1:
                    raise RuntimeError(
                        "Classification inattendue"
                    )

                result = db.execute("""
                    DELETE FROM http_details
                    WHERE request_id=?
                """, (request_id,))

                if result.rowcount != 1:
                    raise RuntimeError(
                        "Suppression inattendue"
                    )

                deleted += 1

            remaining = db.execute(
                "SELECT COUNT(*) FROM http_details"
            ).fetchone()[0]

            if remaining != total - deleted:
                raise RuntimeError(
                    "Comptage final incoherent"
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
            "component": "http_telemetry",
            "mode": "apply" if apply else "simulation",
            "retention_days": RETENTION_DAYS,
            "total_before": total,
            "candidates": len(candidates),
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

        db.execute("PRAGMA foreign_keys=ON")

        db.executescript("""
            CREATE TABLE http_details (
                request_id TEXT PRIMARY KEY,
                ts INTEGER NOT NULL
            );

            CREATE TABLE http_detail_classification (
                request_id TEXT PRIMARY KEY,
                classification TEXT NOT NULL,
                legal_hold INTEGER NOT NULL,
                protected_until INTEGER NOT NULL,
                FOREIGN KEY(request_id)
                    REFERENCES http_details(request_id)
                    ON DELETE RESTRICT
            );
        """)

        db.executemany(
            "INSERT INTO http_details VALUES (?,?)",
            [
                ("ordinary_expired", now-10*day),
                ("ordinary_recent", now-day),
                ("security", now-200*day),
                ("incident", now-400*day),
                ("unknown", now-100*day),
                ("legal_hold", now-20*day),
                ("protected", now-20*day),
                ("invalid", -1),
                ("future", now+day),
                ("unclassified", now-30*day)
            ]
        )

        db.executemany("""
            INSERT INTO http_detail_classification
            VALUES (?,?,?,?)
        """, [
            ("ordinary_expired", "ordinary", 0, 0),
            ("ordinary_recent", "ordinary", 0, 0),
            ("security", "security", 0, 0),
            ("incident", "incident", 0, 0),
            ("unknown", "unknown", 0, 0),
            ("legal_hold", "ordinary", 1, 0),
            ("protected", "ordinary", 0, now+day),
            ("invalid", "ordinary", 0, 0),
            ("future", "ordinary", 0, 0)
        ])

        db.commit()

        result = purge(db, False, now)

        assert result["candidates"] == 1
        assert result["rows_deleted"] == 0

        result = purge(db, True, now)

        assert result["rows_deleted"] == 1

        remaining = {
            row[0] for row in db.execute(
                "SELECT request_id FROM http_details"
            )
        }

        assert remaining == {
            "ordinary_recent",
            "security",
            "incident",
            "unknown",
            "legal_hold",
            "protected",
            "invalid",
            "future",
            "unclassified"
        }

        result = purge(db, True, now)

        assert result["rows_deleted"] == 0

        print("Simulation : OK")
        print("Purge transactionnelle : OK")
        print("Protection des incidents : OK")
        print("Protection des evenements de securite : OK")
        print("Protection des inconnus : OK")
        print("Protection legal hold : OK")
        print("Protection temporelle : OK")
        print("Protection des dates invalides : OK")
        print("Protection des donnees recentes : OK")
        print("Idempotence : OK")


if __name__ == "__main__":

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

    else:

        with closing(sqlite3.connect(
            "file:" + DATABASE + "?mode=rw",
            uri=True,
            timeout=10
        )) as db:

            result = purge(db, args.apply)

        print(json.dumps(result, indent=2))

