#!/usr/bin/env python3

import argparse
import fcntl
import grp
import json
import os
import sqlite3
import tempfile
import time

from collections import Counter
from pathlib import Path
from datetime import datetime, timezone

import http_incremental as engine

STATE = Path(
    "/volume1/hive-web-runtime/valmis/intelligence/state"
)

LIVE = STATE / "intelligence.sqlite"

FIELDS = (
    "ts,host,ip,method,path,status,"
    "bytes,referer_domain,category"
)


def readonly(path):
    db = sqlite3.connect(
        "file:" + str(path) + "?mode=ro",
        uri=True,
        timeout=10
    )

    db.execute("PRAGMA query_only=ON")
    return db


def backup_database(source, destination):
    src = readonly(source)
    dst = sqlite3.connect(str(destination))

    try:
        src.backup(dst)

        if dst.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] != "ok":
            raise RuntimeError(
                "Sauvegarde SQLite invalide"
            )
    finally:
        dst.close()
        src.close()

    os.chmod(destination, 0o600)


def history(db, cutoff, excluded):
    result = Counter()
    ignored = 0

    for row in db.execute(
        "SELECT " + FIELDS +
        " FROM http_events WHERE ts >= ?",
        (cutoff,)
    ):
        if engine.eligible(row[2], excluded):
            result[tuple(row)] += 1
        else:
            ignored += 1

    return result, ignored


def verify_history(days, excluded):
    cutoff = int(time.time()) - days * 86400

    old = readonly(LIVE)
    new = readonly(engine.DB)

    try:
        previous, ignored = history(
            old, cutoff, excluded
        )

        candidate, _ = history(
            new, cutoff, excluded
        )

        missing = previous - candidate
        added = candidate - previous

        print(
            "Evenements publics historiques :",
            sum(previous.values())
        )

        print(
            "Evenements hors perimetre exclus :",
            ignored
        )

        print(
            "Evenements historiques manquants :",
            sum(missing.values())
        )

        print(
            "Nouveaux evenements disponibles :",
            sum(added.values())
        )

        if missing:
            raise RuntimeError(
                "Historique incomplet : publication annulee"
            )

    finally:
        old.close()
        new.close()


def validate(path, excluded):
    # VALMIS_RETENTION_REGISTRY_VALIDATION

    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "valmis_retention_validator",
        "/volume1/valmis-private/maintenance/"
        "privacy-retention/http_retention_validator.py"
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    db = readonly(path)

    try:
        result = module.validate_retention(db)

        if not result["events"]:
            raise RuntimeError(
                "Base vide : publication refusee"
            )

        for ip, in db.execute(
            "SELECT DISTINCT ip FROM http_events"
        ):
            if not engine.eligible(ip, excluded):
                raise RuntimeError(
                    "Adresse hors perimetre"
                )

        print("Integrite : OK")
        print("Evenements :", result["events"])
        print("Inspections :", result["inspections"])
        print("Absences justifiees :",
              result["allowed_missing_inspections"])
        print("IP hors perimetre : 0")

    finally:
        db.close()


def publish(excluded):
    fd, filename = tempfile.mkstemp(
        prefix=".http-publish-",
        suffix=".sqlite",
        dir=str(STATE)
    )

    os.close(fd)

    temp = Path(filename)

    try:
        backup_database(engine.DB, temp)

        db = sqlite3.connect(str(temp))

        try:
            db.execute("PRAGMA journal_mode=DELETE")

            engine.metadata(
                db,
                "collector_mode",
                "incremental_production"
            )

            engine.metadata(
                db,
                "published_at",
                datetime.now(timezone.utc).isoformat()
            )

            db.commit()
        finally:
            db.close()

        validate(temp, excluded)

        # La base publique ne doit pas contenir
        # de journaux SQLite actifs au moment
        # du remplacement.
        for suffix in ("-wal", "-shm", "-journal"):
            if Path(str(LIVE) + suffix).exists():
                raise RuntimeError(
                    "Journal SQLite actif : publication refusee"
                )

        os.chown(
            temp,
            0,
            grp.getgrnam("http").gr_gid
        )

        os.chmod(temp, 0o640)

        with temp.open("rb") as stream:
            os.fsync(stream.fileno())

        os.replace(temp, LIVE)

        directory = os.open(
            str(STATE),
            os.O_RDONLY | os.O_DIRECTORY
        )

        try:
            os.fsync(directory)
        finally:
            os.close(directory)

        print("Publication atomique : OK")

    finally:
        if temp.exists():
            temp.unlink()


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--backup-dir",
        required=True
    )

    args = parser.parse_args()

    backup = Path(args.backup_dir)

    if not backup.is_dir():
        raise RuntimeError(
            "Repertoire de sauvegarde absent"
        )

    days, excluded = engine.configuration()

    scope = json.dumps({
        "public_only": True,
        "excluded_public_ips": sorted(excluded),
        "retention_days": days
    }, sort_keys=True)

    engine.legacy.CUTOFF = (
        int(time.time()) - days * 86400
    )

    started = time.monotonic()

    # Verrou du collecteur historique et
    # verrou du collecteur incremental.
    with (STATE / ".collector.lock").open("a") as legacy_lock:
        fcntl.flock(
            legacy_lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        with (engine.ROOT / "candidate.lock").open("a") as lock:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

            print("\n=== SAUVEGARDE PRODUCTION ===")

            backup_database(
                LIVE,
                backup / "intelligence.sqlite"
            )

            backup_database(
                engine.DB,
                backup / "candidate.sqlite"
            )

            print("Sauvegardes SQLite : OK")

            print("\n=== ACTUALISATION INCREMENTALE ===")

            engine.incremental(
                days,
                excluded,
                scope
            )

            print("\n=== COMPARAISON HISTORIQUE ===")

            verify_history(days, excluded)

            print("\n=== VALIDATION CANDIDATE ===")

            validate(engine.DB, excluded)

            print("\n=== PUBLICATION PRODUCTION ===")

            publish(excluded)

    print(
        "Duree totale :",
        round(time.monotonic() - started, 3),
        "secondes"
    )


if __name__ == "__main__":
    main()
