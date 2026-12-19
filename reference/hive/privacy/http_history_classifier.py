#!/usr/bin/env python3

import argparse
import sqlite3
import time
import json
import fcntl
import re

from pathlib import Path
from collections import Counter
from contextlib import closing

ROOT = Path(
    "/volume1/hive-web-private/intelligence/http"
)

STATE = Path(
    "/volume1/hive-web-runtime/valmis/intelligence/state"
)

DATABASE = ROOT / "candidate.sqlite"

WEB = Path(
    "/volume1/web/valmis-v2/public"
).resolve()

ASSETS = (WEB / "assets").resolve()

ACTOR = "automatic-history-classifier"

HOSTS = {
    "valmis.example",
    "www.valmis.example"
}

PUBLIC_PATHS = {
    "/",
    "/index.php",
    "/robots.txt",
    "/sitemap.xml",
    "/parcours",
    "/competences",
    "/formation",
    "/contact",
    "/cyber-lab",
    "/projets",
    "/veille",
    "/veille/"
}

EXTENSIONS = {
    ".css", ".js", ".png", ".jpg",
    ".jpeg", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".gif"
}


def verified_static(path):

    if not re.fullmatch(
        r"/assets/[a-zA-Z0-9_./-]+", path
    ):
        return False

    if any(
        part.startswith(".")
        for part in path.split("/")
        if part
    ):
        return False

    try:

        target = (
            WEB / path.lstrip("/")
        ).resolve(strict=True)

        target.relative_to(ASSETS)

        return (
            target.is_file()
            and target.suffix.lower() in EXTENSIONS
        )

    except (OSError, ValueError, RuntimeError):

        return False


def classify(row, now):

    if row["host"] not in HOSTS:
        return None

    if (
        not isinstance(row["ts"], int)
        or row["ts"] <= 0
        or row["ts"] > now
    ):
        return None

    if row["method"] not in ("GET", "HEAD"):
        return None

    if row["status"] not in (200, 304):
        return None

    if row["risk_score"] != 0:
        return None

    if row["redacted"] not in (0, 1):
        return None

    if row["query_present"] != 0:
        return None

    if row["query_count"] != 0:
        return None

    if row["encoded_request"] != 0:
        return None

    try:
        indicators = json.loads(row["indicators"])
    except (ValueError, TypeError):
        return None

    if indicators != []:
        return None

    path = row["path"]
    preview = row["path_preview"]
    category = row["category"]

    # Page publique connue et non masquee.
    if (
        category in ("public", "veille")
        and path in PUBLIC_PATHS
        and preview == path
        and row["redacted"] == 0
    ):
        return "Consultation publique standard"

    # Ressource statique dont le chemin
    # a ete masque par l'ancien inspecteur.
    if (
        category == "static"
        and preview == "/[unknown-resource]"
        and row["redacted"] == 1
        and verified_static(path)
    ):
        return "Ressource statique locale verifiee"

    return None


def process(db, apply=False, now=None):

    now = int(time.time()) if now is None else now

    counts = Counter()
    reasons = Counter()

    db.row_factory = sqlite3.Row

    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=5000")
    db.execute("PRAGMA trusted_schema=OFF")

    db.execute(
        "BEGIN IMMEDIATE" if apply else "BEGIN"
    )

    try:

        integrity = db.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        if integrity != "ok":
            raise RuntimeError("Integrite invalide")

        rows = db.execute("""
            SELECT
                h.id,
                h.ts,
                h.host,
                h.method,
                h.path,
                h.status,
                h.category,
                i.path_preview,
                i.query_present,
                i.query_count,
                i.encoded_request,
                i.indicators,
                i.risk_score,
                i.redacted
            FROM http_events h
            JOIN http_inspection i
                ON i.event_id=h.id
            LEFT JOIN http_event_classification c
                ON c.event_id=h.id
            WHERE c.event_id IS NULL
        """)

        pending = []

        for row in rows:

            counts["examined"] += 1

            reason = classify(row, now)

            if reason is None:
                counts["unknown"] += 1
                continue

            counts["ordinary"] += 1
            reasons[reason] += 1

            pending.append((
                row["id"],
                "ordinary",
                reason,
                now,
                ACTOR
            ))

        if apply:

            db.executemany("""
                INSERT INTO http_event_classification
                (
                    event_id,
                    classification,
                    reason,
                    classified_at,
                    classified_by,
                    protected_until,
                    legal_hold
                )
                VALUES (?,?,?,?,?,0,0)
            """, pending)

            counts["written"] = len(pending)

        if db.execute(
            "PRAGMA foreign_key_check"
        ).fetchall():
            raise RuntimeError("Relations invalides")

        if apply:
            db.commit()
        else:
            db.rollback()

        return {
            "mode": "apply" if apply else "simulation",
            "examined": counts["examined"],
            "ordinary": counts["ordinary"],
            "unknown": counts["unknown"],
            "classifications_written": counts["written"],
            "rows_deleted": 0,
            "reasons": dict(reasons),
            "status": "ok"
        }

    except Exception:

        db.rollback()
        raise


def self_test():

    now = int(time.time())

    row = {
        "ts": now - 60,
        "host": "valmis.example",
        "method": "GET",
        "status": 200,
        "path": "/",
        "path_preview": "/",
        "category": "public",
        "risk_score": 0,
        "redacted": 0,
        "query_present": 0,
        "query_count": 0,
        "encoded_request": 0,
        "indicators": "[]"
    }

    assert classify(row, now) is not None

    assert classify(dict(
        row,
        path="/formation",
        path_preview="/formation"
    ), now) is not None

    assert classify(dict(
        row,
        path="/cyber-lab",
        path_preview="/cyber-lab"
    ), now) is not None

    assert classify(dict(
        row,
        category="veille",
        path="/veille",
        path_preview="/veille"
    ), now) is not None

    cases = [
        {"method": "POST"},
        {"status": 403},
        {"status": 404},
        {"status": 503},
        {"risk_score": 2},
        {"query_present": 1},
        {"query_count": 1},
        {"encoded_request": 1},
        {"redacted": 1},
        {"redacted": 2},
        {"indicators": '["unexpected"]'},
        {"indicators": "invalid"},
        {"category": "administration"},
        {"category": "login_post"},
        {"category": "api"},
        {"host": "example.org"},
        {"ts": -1},
        {"ts": now + 86400},
        {"path": "/unknown"},
        {"path_preview": "/[unknown-resource]"}
    ]

    for change in cases:
        assert classify(
            dict(row, **change), now
        ) is None, change

    # Test de la logique statique independamment
    # de la presence des fichiers en production.
    from unittest.mock import patch

    static_row = dict(
        row,
        category="static",
        path="/assets/test.css",
        path_preview="/[unknown-resource]",
        redacted=1
    )

    with patch.dict(
        classify.__globals__,
        {"verified_static": lambda path: True}
    ):
        assert classify(static_row, now) is not None

        assert classify(dict(
            static_row, query_present=1
        ), now) is None

        assert classify(dict(
            static_row, redacted=0
        ), now) is None

    with patch.dict(
        classify.__globals__,
        {"verified_static": lambda path: False}
    ):
        assert classify(static_row, now) is None

    print("Classification publique : OK")
    print("Classification veille publique : OK")
    print("Semantique redacted : OK")
    print("Classification statique masquee : OK")
    print("Protection des requetes ambigues : OK")
    print("Protection des dates invalides : OK")
    print("Protection du perimetre : OK")
    print("Tests de regles : OK")


def run(apply):

    # Meme ordre de verrouillage que le scheduler.
    with (STATE / ".collector.lock").open("a") as legacy:

        fcntl.flock(
            legacy,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        with (ROOT / "candidate.lock").open("a") as lock:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

            mode = "rw" if apply else "ro"

            with closing(sqlite3.connect(
                DATABASE.as_uri() + "?mode=" + mode,
                uri=True,
                timeout=10
            )) as db:

                result = process(db, apply)

    print(json.dumps(result, indent=2))


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    modes = parser.add_mutually_exclusive_group(
        required=True
    )

    modes.add_argument(
        "--simulate", action="store_true"
    )

    modes.add_argument(
        "--apply", action="store_true"
    )

    modes.add_argument(
        "--self-test", action="store_true"
    )

    args = parser.parse_args()

    if args.self_test:
        self_test()
    else:
        run(args.apply)

