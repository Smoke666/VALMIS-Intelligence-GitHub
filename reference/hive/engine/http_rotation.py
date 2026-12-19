#!/usr/bin/env python3

import json
import lzma
import os
import re

import http_incremental as engine


class RotationError(RuntimeError):
    pass


def archive_number(name):
    match = re.fullmatch(
        r"nginx_access_log\.(\d+)(?:\.xz)?",
        name
    )

    if not match:
        raise RotationError(
            "Archive non reconnue"
        )

    return int(match.group(1))


def manifest_entries(manifest):
    result = {}

    for row in json.loads(manifest):
        if len(row) != 7:
            raise RotationError("Manifeste incompatible")

        number = archive_number(row[0])

        if number < 1 or number in result:
            raise RotationError("Archives ambigues")

        result[number] = row

    if result and set(result) != set(range(1, max(result) + 1)):
        raise RotationError("Archive intermediaire absente")

    return result


def verify_single_rotation(previous, current):
    old = manifest_entries(previous)
    new = manifest_entries(current)

    if 1 not in new:
        raise RotationError("Archive precedente absente")

    if not len(old) <= len(new) <= len(old) + 1:
        raise RotationError("Rotation multiple ou incomplete")

    for number, row in new.items():
        if number == 1:
            continue

        prior = old.get(number - 1)

        if prior is None:
            raise RotationError("Rotation ambigue")

        if prior[5:] != row[5:]:
            raise RotationError("Contenu historique modifie")

        was_compressed = prior[0].endswith(".xz")
        is_compressed = row[0].endswith(".xz")

        if was_compressed and not is_compressed:
            raise RotationError("Format historique inattendu")

        if was_compressed == is_compressed:
            if prior[1:5] != row[1:5]:
                raise RotationError("Archive remplacee")

    for prior in old.values():
        if prior[1:3] == new[1][1:3]:
            raise RotationError("Nouvelle archive non identifiee")


def reconcile(db, excluded, previous_manifest):
    current_manifest = engine.archive_manifest()

    if current_manifest == previous_manifest:
        raise RotationError(
            "Aucune archive nouvelle disponible"
        )

    verify_single_rotation(
        previous_manifest,
        current_manifest
    )

    checkpoint = db.execute("""
        SELECT device,inode,offset,fingerprint
        FROM checkpoints
        WHERE name=?
    """, (engine.ACTIVE,)).fetchone()

    if checkpoint is None:
        raise RotationError(
            "Checkpoint absent"
        )

    device, inode, offset, digest = checkpoint


    if offset < 0:
        raise RotationError("Checkpoint invalide")

    entries = manifest_entries(current_manifest)
    archive = engine.legacy.LOGDIR / entries[1][0]

    if archive.suffix != ".xz":
        info = archive.stat()

        if (info.st_dev, info.st_ino) != (device, inode):
            raise RotationError("Inode archive incompatible")

    elif offset == 0:
        raise RotationError("Checkpoint compresse ambigu")

    active = (
        engine.legacy.LOGDIR
        / engine.ACTIVE
    )

    with engine.open_archive(archive) as stream:
        try:
            actual = engine.fingerprint(
                stream, offset
            )
        except Exception as exc:
            raise RotationError(
                "Archive trop courte ou illisible"
            ) from exc

        if actual != digest:
            raise RotationError(
                "Empreinte archive incompatible"
            )

        stream.seek(offset)

        archived, skipped_a, bytes_a = engine.ingest(
            db,
            stream,
            excluded,
            engine.legacy.MAX_FILE
        )

        if stream.read(1):
            raise RotationError(
                "Archive incomplete ou limite atteinte"
            )

    with active.open("rb") as stream:
        info = os.fstat(stream.fileno())

        # Refus conservateur d'un copytruncate
        # non encore valide sur ce DSM.
        if (
            info.st_dev == device
            and info.st_ino == inode
        ):
            raise RotationError(
                "Troncature sur inode identique"
            )

        live, skipped_b, bytes_b = engine.ingest(
            db,
            stream,
            excluded,
            engine.legacy.MAX_FILE
        )

        engine.save_checkpoint(db, stream)

    if engine.archive_manifest() != current_manifest:
        raise RotationError(
            "Rotation concurrente detectee"
        )

    return {
        "manifest": current_manifest,
        "archived_events": archived,
        "active_events": live,
        "excluded": skipped_a + skipped_b,
        "bytes": bytes_a + bytes_b
    }
