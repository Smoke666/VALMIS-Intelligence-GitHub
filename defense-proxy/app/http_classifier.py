#!/usr/bin/env python3

import argparse
import sqlite3
import time
import json

from collections import Counter
from contextlib import closing

DATABASE = (
    "/volume1/valmis-defense-proxy/"
    "data/http-details.sqlite"
)

ACTOR = "automatic-classifier"

PUBLIC_PATHS = {
    "/",
    "/fr",
    "/en",
    "/parcours",
    "/cyberlab",
    "/competences",
    "/contact",
    "/privacy",
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico"
}


# VALMIS_STATIC_CLASSIFICATION

from pathlib import Path
import re

WEB_ROOT = Path(
    "/volume1/web/valmis-v2/public"
).resolve()

STATIC_ROOT = (WEB_ROOT / "assets").resolve()

STATIC_EXTENSIONS = {
    ".css", ".js", ".png", ".jpg",
    ".jpeg", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".gif"
}

def verified_static(path):

    if not path.startswith("/assets/"):
        return False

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
            WEB_ROOT / path.lstrip("/")
        ).resolve(strict=True)

        target.relative_to(STATIC_ROOT)

        return (
            target.is_file()
            and target.suffix.lower()
                in STATIC_EXTENSIONS
        )

    except (OSError, ValueError, RuntimeError):
        return False

def classify(row):

    decision = str(row["decision"] or "")
    method = str(row["method"] or "").upper()
    path = str(row["path_preview"] or "")
    status = row["status"]

    # Signal de securite issu du reverse proxy.
    if decision == "ban":
        return (
            "security",
            "Requete bloquee par le reverse proxy"
        )

    if decision == "watch":
        return (
            "security",
            "Adresse IP sous surveillance"
        )

    # Les situations ambigues restent inconnues.
    if decision != "allow":
        return None

    if method not in ("GET", "HEAD"):
        return None

    if status not in (200, 304):
        return None

    if row["query_count"] != 0:
        return None

    if row["content_length"] not in (None, 0):
        return None

    if row["redacted"] != 1:
        return None

    if verified_static(path):
        return (
            "ordinary",
            "Ressource statique locale verifiee"
        )

    if path in PUBLIC_PATHS:
        return (
            "ordinary",
            "Consultation standard d'une page publique"
        )

    return None


def run(apply=False):

    now = int(time.time())
    counts = Counter()
    reasons = Counter()

    with closing(sqlite3.connect(
        "file:" + DATABASE + "?mode=rw",
        uri=True,
        timeout=10
    )) as db:

        db.row_factory = sqlite3.Row

        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA trusted_schema=OFF")

        db.execute("BEGIN IMMEDIATE")

        try:

            rows = db.execute("""
                SELECT
                    h.request_id,
                    h.ts,
                    h.method,
                    h.path_preview,
                    h.status,
                    h.decision,
                    h.query_count,
                    h.content_length,
                    h.redacted
                FROM http_details h
                LEFT JOIN http_detail_classification c
                    ON c.request_id = h.request_id
                WHERE c.request_id IS NULL
            """).fetchall()

            counts["examined"] = len(rows)

            for row in rows:

                if (
                    not isinstance(row["ts"], int)
                    or row["ts"] <= 0
                    or row["ts"] > now
                ):
                    counts["unknown"] += 1
                    continue

                result = classify(row)

                if result is None:
                    counts["unknown"] += 1
                    continue

                classification, reason = result

                counts[classification] += 1
                reasons[reason] += 1

                if not apply:
                    continue

                db.execute("""
                    INSERT INTO http_detail_classification
                    (
                        request_id,
                        classification,
                        reason,
                        classified_at,
                        classified_by,
                        protected_until,
                        legal_hold
                    )
                    VALUES (?,?,?,?,?,0,0)
                """, (
                    row["request_id"],
                    classification,
                    reason,
                    now,
                    ACTOR
                ))

                db.execute("""
                    INSERT INTO http_classification_audit
                    (
                        request_id,
                        action,
                        previous_classification,
                        new_classification,
                        reason,
                        actor,
                        created_at
                    )
                    VALUES (?,?,?,?,?,?,?)
                """, (
                    row["request_id"],
                    "automatic_classification",
                    "unknown",
                    classification,
                    reason,
                    ACTOR,
                    now
                ))

                counts["written"] += 1

            if db.execute(
                "PRAGMA foreign_key_check"
            ).fetchall():
                raise RuntimeError(
                    "Integrite relationnelle invalide"
                )

            if apply:
                db.commit()
            else:
                db.rollback()

        except Exception:
            db.rollback()
            raise

    print(json.dumps({
        "mode": "apply" if apply else "simulation",
        "examined": counts["examined"],
        "ordinary": counts["ordinary"],
        "security": counts["security"],
        "unknown": counts["unknown"],
        "incidents_created": 0,
        "classifications_written": counts["written"],
        "rows_deleted": 0,
        "reasons": dict(reasons),
        "status": "ok"
    }, indent=2))


def self_test():

    row = {
        "decision": "allow",
        "method": "GET",
        "path_preview": "/",
        "status": 200,
        "query_count": 0,
        "content_length": None,
        "redacted": 1
    }

    assert classify(row)[0] == "ordinary"

    assert classify(dict(
        row, decision="ban"
    ))[0] == "security"

    assert classify(dict(
        row, decision="watch"
    ))[0] == "security"

    assert classify(dict(
        row, status=404
    )) is None

    assert classify(dict(
        row, method="POST"
    )) is None

    assert classify(dict(
        row, query_count=1
    )) is None

    assert classify(dict(
        row, path_preview="/unknown"
    )) is None

    assert classify(dict(
        row, decision="error"
    )) is None

    assert classify(dict(
        row, redacted=0
    )) is None

    print("Tests de classification : OK")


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

