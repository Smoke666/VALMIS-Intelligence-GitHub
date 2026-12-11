#!/usr/bin/env python3

import hashlib
import json
import lzma
import os
import sqlite3
import tempfile
import time

from pathlib import Path
from datetime import datetime

import http_incremental as engine
import http_rotation as rotation


def count(db):
    return db.execute(
        "SELECT COUNT(*) FROM http_events"
    ).fetchone()[0]


def check(db):
    assert db.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert not db.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    assert count(db) == db.execute(
        "SELECT COUNT(*) FROM http_inspection"
    ).fetchone()[0]


def run():
    with tempfile.TemporaryDirectory(
        prefix="valmis-rotation-test-"
    ) as directory:

        root = Path(directory)
        logs = root / "logs"
        logs.mkdir()

        engine.ROOT = root
        engine.DB = root / "test.sqlite"
        engine.legacy.LOGDIR = logs
        engine.legacy.CUTOFF = int(time.time()) - 86400

        portal = next(iter(engine.legacy.PORTALS))

        timestamp = datetime.now().astimezone().strftime(
            "%d/%b/%Y:%H:%M:%S %z"
        )

        def line(ip="8.8.8.8"):
            return (
                f"{portal};{timestamp};{ip};"
                "GET / HTTP/1.1;200;123;-\n"
            ).encode()

        active = logs / engine.ACTIVE
        active.write_bytes(line() * 2)

        excluded = set()
        scope = json.dumps({
            "public_only": True,
            "excluded_public_ips": [],
            "retention_days": 30
        }, sort_keys=True)

        print("\nTEST 1 - Requetes identiques")

        engine.bootstrap(30, excluded, scope)

        db = engine.connect(engine.DB)

        assert count(db) == 2

        original_ids = db.execute(
            "SELECT id FROM http_events ORDER BY id"
        ).fetchall()

        db.close()

        print("OK : deux requetes identiques conservees")

        print("\nTEST 2 - Ligne partielle")

        raw = line()

        with active.open("ab") as stream:
            stream.write(raw[:-1])

        engine.incremental(30, excluded, scope)

        db = engine.connect(engine.DB)
        assert count(db) == 2
        db.close()

        with active.open("ab") as stream:
            stream.write(raw[-1:])

        engine.incremental(30, excluded, scope)

        db = engine.connect(engine.DB)
        assert count(db) == 3
        db.close()

        print("OK : ligne importee une seule fois")

        print("\nTEST 3 - Rotation et compression XZ")

        # Une requete arrive avant la rotation,
        # apres le dernier checkpoint.
        with active.open("ab") as stream:
            stream.write(line())

        previous_manifest = engine.archive_manifest()

        # Garder l'ancien inode ouvert afin de
        # simuler une rotation rename/create.
        old = logs / "old.log"
        active.rename(old)

        archive = logs / "nginx_access_log.1.xz"

        with lzma.open(archive, "wb") as stream:
            stream.write(old.read_bytes())

        active.write_bytes(
            line() * 2 + line("10.250.2.58")
        )

        db = engine.connect(engine.DB)

        db.execute("BEGIN IMMEDIATE")

        result = rotation.reconcile(
            db, excluded, previous_manifest
        )

        assert result["archived_events"] == 1
        assert result["active_events"] == 2
        assert result["excluded"] == 1

        engine.finish(
            db, 30, result["manifest"], scope
        )

        assert count(db) == 6

        ids = db.execute(
            "SELECT id FROM http_events ORDER BY id"
        ).fetchall()

        assert ids[:2] == original_ids

        check(db)
        db.close()

        print("OK : historique et identifiants conserves")
        print("OK : IP locale exclue")

        print("\nTEST 4 - Reexecution apres rotation")

        engine.incremental(30, excluded, scope)

        db = engine.connect(engine.DB)
        assert count(db) == 6
        db.close()

        print("OK : aucun doublon")

        print("\nTEST 5 - Annulation transactionnelle")

        with active.open("ab") as stream:
            stream.write(line())

        db = engine.connect(engine.DB)

        before = db.execute(
            "SELECT * FROM checkpoints"
        ).fetchall()

        db.execute("BEGIN IMMEDIATE")

        with active.open("rb") as stream:
            stream.seek(before[0][3])

            engine.ingest(
                db, stream, excluded,
                engine.legacy.MAX_FILE
            )

            engine.save_checkpoint(db, stream)

        assert count(db) == 7

        db.rollback()

        assert count(db) == 6

        assert db.execute(
            "SELECT * FROM checkpoints"
        ).fetchall() == before

        db.close()

        engine.incremental(30, excluded, scope)

        db = engine.connect(engine.DB)
        assert count(db) == 7
        check(db)
        db.close()

        print("OK : evenement recupere apres rollback")

        print("\nTEST 6 - Troncature non reconciliee")

        active.write_bytes(line())

        try:
            engine.incremental(
                30, excluded, scope
            )
        except RuntimeError:
            print("OK : troncature detectee")
        else:
            raise AssertionError(
                "Troncature non detectee"
            )

        db = engine.connect(engine.DB)

        assert count(db) == 7
        check(db)
        db.close()

        print("OK : historique intact")

        print("\nTEST 7 - Rotation ambigue")

        try:
            rotation.verify_single_rotation(
                json.dumps([
                    ["nginx_access_log.1.xz",1,2,3,4]
                ]),
                json.dumps([
                    ["nginx_access_log.1.xz",1,5,6,7],
                    ["nginx_access_log.2.xz",1,8,9,10]
                ])
            )
        except rotation.RotationError:
            print("OK : rotation ambigue refusee")
        else:
            raise AssertionError(
                "Rotation ambigue acceptee"
            )

        print("\n7 TESTS VALIDES")


if __name__ == "__main__":
    run()
