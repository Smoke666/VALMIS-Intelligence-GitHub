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
    "/volume1/hive-web-private/intelligence/http"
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

# VALMIS_RETENTION_SCHEMA
EXTRA_SCHEMA += "\nCREATE TABLE http_event_classification (\n    event_id INTEGER PRIMARY KEY,\n\n    classification TEXT NOT NULL DEFAULT 'unknown'\n        CHECK (\n            classification IN (\n                'ordinary',\n                'security',\n                'incident',\n                'unknown'\n            )\n        ),\n\n    reason TEXT NOT NULL DEFAULT '',\n    classified_at INTEGER NOT NULL,\n    classified_by TEXT NOT NULL,\n\n    protected_until INTEGER NOT NULL DEFAULT 0\n        CHECK (protected_until >= 0),\n\n    legal_hold INTEGER NOT NULL DEFAULT 0\n        CHECK (legal_hold IN (0,1)),\n\n    FOREIGN KEY(event_id)\n        REFERENCES http_events(id)\n        ON DELETE RESTRICT\n);\n\nCREATE TABLE http_inspection_retention (\n    event_id INTEGER PRIMARY KEY,\n\n    removed_at INTEGER NOT NULL\n        CHECK (removed_at > 0),\n\n    retention_days INTEGER NOT NULL\n        CHECK (retention_days = 30),\n\n    classification_at_removal TEXT NOT NULL\n        CHECK (classification_at_removal = 'ordinary'),\n\n    policy_version TEXT NOT NULL\n        CHECK (length(policy_version) > 0),\n\n    reason TEXT NOT NULL\n        CHECK (reason = 'retention_expired'),\n\n    FOREIGN KEY(event_id)\n        REFERENCES http_events(id)\n        ON DELETE RESTRICT\n);\n\nCREATE INDEX idx_http_event_classification\nON http_event_classification (\n    classification,\n    legal_hold,\n    protected_until\n)\n;\n"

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


# VALMIS_MIXED_ROTATION

def open_archive(path):
    if path.suffix == ".xz":
        return lzma.open(path, "rb")
    return path.open("rb")


def physical_identity(st):
    return (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns
    )


def archive_identity(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("Archive non reguliere")

    before = path.stat()
    digest = hashlib.sha256()
    size = 0

    with open_archive(path) as stream:
        while True:
            block = stream.read(65536)

            if not block:
                break

            size += len(block)

            if size > legacy.MAX_FILE:
                raise RuntimeError("Archive trop grande")

            digest.update(block)

    after = path.stat()

    if physical_identity(before) != physical_identity(after):
        raise RuntimeError("Archive modifiee pendant lecture")

    return [
        path.name,
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        size,
        digest.hexdigest()
    ]


def archive_manifest():
    import re

    result = []
    numbers = set()

    for path in legacy.files():
        if path.name == ACTIVE:
            continue

        match = re.fullmatch(
            r"nginx_access_log\.(\d+)(?:\.xz)?",
            path.name
        )

        if not match:
            raise RuntimeError("Archive inconnue")

        number = int(match.group(1))

        if number < 1 or number in numbers:
            raise RuntimeError("Numerotation ambigue")

        numbers.add(number)
        result.append(archive_identity(path))

    if numbers and numbers != set(range(1, max(numbers) + 1)):
        raise RuntimeError("Archive intermediaire absente")

    return json.dumps(result, sort_keys=True)


def migrate_manifest(previous, current):
    old = json.loads(previous)
    new = json.loads(current)

    if not old:
        # Un manifeste vide est valide.
        # La premiere rotation doit etre reconciliee,
        # et non assimilee a une migration.
        return previous

    if all(len(row) == 7 for row in old):
        return previous

    if not all(len(row) == 5 for row in old):
        raise RuntimeError("Format historique invalide")

    if old != [row[:5] for row in new]:
        raise RuntimeError("Archives historiques modifiees")

    return current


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
    # VALMIS_HTTP_HISTORY_PROTECTION
    # Conservation temporaire pendant la migration Privacy.
    # Aucune suppression par anciennete dans cette fonction.

    metadata(
        db, "updated_at",
        datetime.now(timezone.utc).isoformat()
    )

    metadata(db, "collector_mode", "incremental_candidate")
    metadata(db, "retention_days", days)
    metadata(db, "archive_manifest", manifest)
    metadata(db, "scope", scope)
    metadata(db, "retention_mode", "preservation_hold")

    db.commit()


def validate(db, excluded):
    # VALMIS_RETENTION_REGISTRY_VALIDATION

    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "valmis_retention_validator",
        "/volume1/valmis-private/maintenance/"
        "privacy-retention/http_retention_validator.py"
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    result = module.validate_retention(db)

    for ip, in db.execute(
        "SELECT DISTINCT ip FROM http_events"
    ):
        if not eligible(ip, excluded):
            raise RuntimeError("Adresse hors perimetre")

    print("Integrite : OK")
    print("Evenements :", result["events"])
    print("Inspections :", result["inspections"])
    print("Absences justifiees :",
          result["allowed_missing_inspections"])
    print("IP hors perimetre : 0")


def connect(path):
    db = sqlite3.connect(
        str(path), timeout=10
    )

    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=10000")

    return db


def bootstrap(days, excluded, scope):
    if DB.exists():
        raise RuntimeError(
            "Bootstrap interdit : base existante"
        )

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
            with open_archive(path) as stream:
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
        os.link(temp, DB)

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

        previous = meta.get("archive_manifest")

        if previous is None:
            raise RuntimeError("Manifeste absent")

        previous = migrate_manifest(previous, manifest)

        if previous != manifest:
            import http_rotation

            result = http_rotation.reconcile(
                db,
                excluded,
                previous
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
        "10.77.0.101",
        "10.0.0.1",
        "172.16.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "224.0.0.1",
        "::ffff:10.77.0.58"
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
