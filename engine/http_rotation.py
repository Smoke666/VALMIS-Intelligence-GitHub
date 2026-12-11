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
        r"nginx_access_log\.(\d+)\.xz",
        name
    )

    if not match:
        raise RotationError(
            "Archive non reconnue"
        )

    return int(match.group(1))


def verify_single_rotation(previous, current):
    old = {
        archive_number(row[0]): row[1:]
        for row in json.loads(previous)
    }

    new = {
        archive_number(row[0]): row[1:]
        for row in json.loads(current)
    }

    if 1 not in new:
        raise RotationError(
            "Archive precedente absente"
        )

    # Les anciennes archives doivent avoir
    # simplement avance d'une position.
    for number, identity in new.items():
        if number == 1:
            continue

        if old.get(number - 1) != identity:
            raise RotationError(
                "Rotation multiple ou ambigue"
            )

    if len(new) < len(old):
        raise RotationError(
            "Archives manquantes"
        )

    if len(new) > len(old) + 1:
        raise RotationError(
            "Rotation multiple suspectee"
        )

    for number in old:
        if number + 1 not in new:
            if number != max(old):
                raise RotationError(
                    "Archive intermediaire manquante"
                )

    if old and new[1] in old.values():
        raise RotationError(
            "Nouvelle archive non identifiee"
        )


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

    if offset <= 0:
        raise RotationError(
            "Checkpoint insuffisant pour identifier archive"
        )

    archive = (
        engine.legacy.LOGDIR
        / "nginx_access_log.1.xz"
    )

    active = (
        engine.legacy.LOGDIR
        / engine.ACTIVE
    )

    with lzma.open(archive, "rb") as stream:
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
