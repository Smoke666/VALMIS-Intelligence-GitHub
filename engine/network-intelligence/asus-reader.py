#!/usr/bin/env python3

import os
import sys
import re
import stat
import gzip
import json
import shutil

DIRECTORY = "/var/log/remote"

ALLOWED = re.compile(
    r"asus-router\.log(?:\.[1-7](?:\.gz)?)?"
)

def open_source(name):
    if not ALLOWED.fullmatch(name):
        raise ValueError("Source non autorisee")

    directory = os.open(
        DIRECTORY,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    try:
        fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory
        )
    finally:
        os.close(directory)

    info = os.fstat(fd)

    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise ValueError("Type de fichier non autorise")

    return os.fdopen(fd, "rb"), info

def inventory():
    result = []

    for name in sorted(os.listdir(DIRECTORY)):
        if not ALLOWED.fullmatch(name):
            continue

        try:
            stream, info = open_source(name)

            with stream:
                result.append({
                    "name": name,
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "size": info.st_size,
                    "mtime": int(info.st_mtime),
                    "compressed": name.endswith(".gz")
                })

        except FileNotFoundError:
            continue

    print(json.dumps(result))

def read_source(name, offset=0, limit=8388608):
    if offset < 0:
        raise ValueError("Offset invalide")

    if not 1 <= limit <= 16777216:
        raise ValueError("Limite invalide")

    stream, info = open_source(name)

    with stream:
        if name.endswith(".gz"):
            with gzip.GzipFile(fileobj=stream) as source:
                source.seek(offset)
                sys.stdout.buffer.write(source.read(limit))
        else:
            stream.seek(offset)
            sys.stdout.buffer.write(stream.read(limit))

def main():
    args = sys.argv[1:]

    if args == ["inventory"]:
        inventory()
        return

    if len(args) == 4 and args[0] == "read":
        read_source(
            args[1],
            int(args[2]),
            int(args[3])
        )
        return

    raise ValueError("Commande non autorisee")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            "ERREUR :", str(exc),
            file=sys.stderr
        )
        sys.exit(1)
