#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import ipaddress
import json
import lzma
import os
import sqlite3
import tempfile
import time

from pathlib import Path
from datetime import datetime, timezone

import collector as legacy

ROOT = Path(
    "/var/lib/valmis-private/intelligence/http"
)

DB = ROOT / "candidate.sqlite"
CONFIG = ROOT / "scope.json"

EXTRA_SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoints (
    name TEXT PRIMARY KEY,
    device INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    fingerprint TEXT NOT NULL
);
"""

ACTIVE = "nginx_access_log"


def configuration():
    cfg = json.loads(CONFIG.read_text())

    days = cfg["retention_days"]

    if type(days) is not int or not 1 <= days <= 90:
        raise ValueError("Retention invalide")

    if cfg.get("public_only") is not True:
        raise ValueError("Perimetre Internet obligatoire")

    excluded = {
        str(ipaddress.ip_address(ip))
        for ip in cfg["excluded_public_ips"]
    }

    return days, excluded


def eligible(value, excluded):
    try:
        addr = ipaddress.ip_address(value)

        if getattr(addr, "ipv4_mapped", None):
            addr = addr.ipv4_mapped

        return (
            addr.is_global
            and not addr.is_multicast
            and not addr.is_reserved
            and not addr.is_loopback
            and not addr.is_link_local
            and str(addr) not in excluded
        )

    except ValueError:
        return False


def fingerprint(stream, offset):
    previous = stream.tell()

    digest = hashlib.sha256()

    stream.seek(0)
    remaining = offset

    while remaining:
        block = stream.read(
            min(remaining, 65536)
        )

        if not block:
            raise RuntimeError(
                "Journal tronque pendant lecture"
            )

        digest.update(block)
        remaining -= len(block)

    stream.seek(previous)

    return digest.hexdigest()


def archive_manifest():
    result = []

    for path in legacy.files():
        if path.name == ACTIVE:
            continue

        st = path.stat()

        result.append([
            path.name,
            st.st_dev,
            st.st_ino,
            st.st_size,
            st.st_mtime_ns
        ])

    return json.dumps(result, sort_keys=True)


def ingest(db, stream, excluded, limit):
    batch = []
    imported = 0
    ignored = 0
    consumed = 0

    while consumed < limit:
        position = stream.tell()

        raw = stream.readline(
            legacy.MAX_LINE + 1
        )

        if not raw:
            break

        if len(raw) > legacy.MAX_LINE:
            raise RuntimeError(
                "Ligne trop volumineuse"
            )

        if not raw.endswith(b"\n"):
            stream.seek(position)
            break

        if consumed + len(raw) > limit:
            stream.seek(position)
            break

        consumed += len(raw)

        row = legacy.parse(
            raw.decode("utf-8", "replace")
        )

        if row is None:
            continue

        if not eligible(row[2], excluded):
            ignored += 1
            continue

        batch.append(row)
        imported += 1

        if len(batch) >= 1000:
            legacy.insert_batch(db, batch)
            batch.clear()

    if batch:
        legacy.insert_batch(db, batch)

    return imported, ignored, consumed


def metadata(db, key, value):
    db.execute(
        "INSERT OR REPLACE INTO metadata "
        "(key,value) VALUES (?,?)",
        (key, str(value))
    )


def save_checkpoint(db, stream):
    st = os.fstat(stream.fileno())
    offset = stream.tell()

    digest = fingerprint(stream, offset)

    current = (legacy.LOGDIR / ACTIVE).stat()

    if (
        current.st_dev != st.st_dev
        or current.st_ino != st.st_ino
        or current.st_size < offset
    ):
        raise RuntimeError(
            "Rotation pendant collecte"
        )

    db.execute(
        "INSERT OR REPLACE INTO checkpoints "
        "VALUES (?,?,?,?,?)",
        (
            ACTIVE,
            st.st_dev,
            st.st_ino,
            offset,
            digest
        )
    )


def finish(db, days, manifest, scope):
    cutoff = int(time.time()) - days * 86400

    db.execute(
        "DELETE FROM http_inspection "
        "WHERE event_id IN "
        "(SELECT id FROM http_events WHERE ts < ?)",
        (cutoff,)
    )

    db.execute(
        "DELETE FROM http_events WHERE ts < ?",
        (cutoff,)
    )

    metadata(
        db, "updated_at",
        datetime.now(timezone.utc).isoformat()
    )

    metadata(db, "collector_mode", "incremental_candidate")
    metadata(db, "retention_days", days)
    metadata(db, "archive_manifest", manifest)
    metadata(db, "scope", scope)

    db.commit()


def validate(db, excluded):
    assert db.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert not db.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    events = db.execute(
        "SELECT COUNT(*) FROM http_events"
    ).fetchone()[0]

    inspections = db.execute(
        "SELECT COUNT(*) FROM http_inspection"
    ).fetchone()[0]

    assert events == inspections

    for ip, in db.execute(
        "SELECT DISTINCT ip FROM http_events"
    ):
        assert eligible(ip, excluded)

    print("Integrite : OK")
    print("Evenements :", events)
    print("Inspections :", inspections)
    print("IP hors perimetre : 0")


def connect(path):
    db = sqlite3.connect(
        str(path), timeout=10
    )

    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=10000")

    return db


def bootstrap(days, excluded, scope):
    manifest = archive_manifest()

    fd, filename = tempfile.mkstemp(
        prefix=".candidate-",
        suffix=".sqlite",
        dir=str(ROOT)
    )

    os.close(fd)

    temp = Path(filename)
    db = None

    try:
        db = connect(temp)

        db.executescript(legacy.SCHEMA)
        db.executescript(
            legacy.INSPECTION_SCHEMA
        )
        db.executescript(EXTRA_SCHEMA)

        total = 0
        ignored = 0

        archives = [
            p for p in legacy.files()
            if p.name != ACTIVE
        ]

        for path in archives:
            with lzma.open(path, "rb") as stream:
                n, skip, consumed = ingest(
                    db, stream, excluded,
                    legacy.MAX_FILE
                )

                if stream.read(1):
                    raise RuntimeError(
                        "Archive incomplete ou trop grande"
                    )

                total += n
                ignored += skip

                print(path.name, ":", n)

        path = legacy.LOGDIR / ACTIVE

        with path.open("rb") as stream:
            n, skip, consumed = ingest(
                db, stream, excluded,
                legacy.MAX_FILE
            )

            total += n
            ignored += skip

            save_checkpoint(db, stream)

        if archive_manifest() != manifest:
            raise RuntimeError(
                "Rotation pendant initialisation"
            )

        if not total:
            raise RuntimeError(
                "Aucun evenement eligible"
            )

        finish(db, days, manifest, scope)
        validate(db, excluded)

        db.close()
        db = None

        os.chmod(temp, 0o600)
        os.replace(temp, DB)

        print("Mode : initialisation")
        print("Importes :", total)
        print("Exclus :", ignored)

    finally:
        if db is not None:
            db.close()

        if temp.exists():
            temp.unlink()


def incremental(days, excluded, scope):
    if not DB.exists():
        raise RuntimeError(
            "Initialisation necessaire"
        )

    db = connect(DB)

    try:
        db.execute("BEGIN IMMEDIATE")

        meta = dict(db.execute(
            "SELECT key,value FROM metadata"
        ))

        manifest = archive_manifest()

        # VALMIS_ROTATION_INTEGRATION
        if meta.get("scope") != scope:
            raise RuntimeError(
                "Perimetre modifie : reinitialisation requise"
            )

        if meta.get("archive_manifest") != manifest:
            import http_rotation

            result = http_rotation.reconcile(
                db,
                excluded,
                meta["archive_manifest"]
            )

            finish(
                db,
                days,
                result["manifest"],
                scope
            )

            print("Mode : rotation reconciliee")
            print("Evenements archives :",
                  result["archived_events"])
            print("Evenements actifs :",
                  result["active_events"])
            print("Evenements exclus :",
                  result["excluded"])
            return

        checkpoint = db.execute(
            "SELECT device,inode,offset,fingerprint "
            "FROM checkpoints WHERE name=?",
            (ACTIVE,)
        ).fetchone()

        if checkpoint is None:
            raise RuntimeError(
                "Checkpoint absent"
            )

        device, inode, offset, digest = checkpoint

        path = legacy.LOGDIR / ACTIVE

        with path.open("rb") as stream:
            st = os.fstat(stream.fileno())

            if (
                st.st_dev != device
                or st.st_ino != inode
                or st.st_size < offset
            ):
                raise RuntimeError(
                    "Rotation ou troncature detectee"
                )

            if fingerprint(stream, offset) != digest:
                raise RuntimeError(
                    "Contenu historique modifie"
                )

            stream.seek(offset)

            n, skip, consumed = ingest(
                db, stream, excluded,
                legacy.MAX_FILE
            )

            save_checkpoint(db, stream)

        if archive_manifest() != manifest:
            raise RuntimeError(
                "Rotation pendant collecte"
            )

        finish(db, days, manifest, scope)

        print("Mode : incremental")
        print("Nouveaux evenements :", n)
        print("Evenements exclus :", skip)
        print("Nouveaux octets analyses :", consumed)

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


def self_test():
    for ip in (
        "127.0.0.1",
        "10.250.2.101",
        "10.0.0.1",
        "172.16.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "224.0.0.1",
        "::ffff:10.250.2.58"
    ):
        assert not eligible(ip, set()), ip

    assert eligible("8.8.8.8", set())

    assert not eligible(
        "8.8.8.8", {"8.8.8.8"}
    )

    assert eligible(
        "2606:4700:4700::1111", set()
    )

    print("Tests de perimetre : OK")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--bootstrap", action="store_true"
    )

    parser.add_argument(
        "--self-test", action="store_true"
    )

    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    days, excluded = configuration()

    scope = json.dumps({
        "public_only": True,
        "excluded_public_ips": sorted(excluded),
        "retention_days": days
    }, sort_keys=True)

    legacy.CUTOFF = int(time.time()) - days * 86400

    started = time.monotonic()

    with (ROOT / "candidate.lock").open("a") as lock:
        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        if args.bootstrap:
            bootstrap(days, excluded, scope)
        else:
            incremental(days, excluded, scope)

    print(
        "Duree :",
        round(time.monotonic() - started, 3),
        "secondes"
    )


if __name__ == "__main__":
    main()
