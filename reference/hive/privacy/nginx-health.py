#!/usr/bin/env python3

import os
import json
import stat
from pathlib import Path
from datetime import datetime, timezone

LOG = Path(
    "/var/packages/WebStation/var/log/nginx_access_log"
)

active = LOG.stat()

valid = []
obsolete = []

for process in Path("/proc").iterdir():

    if not process.name.isdigit():
        continue

    try:
        if (process / "comm").read_text().strip() != "nginx":
            continue

        for fd in (process / "fd").iterdir():

            try:
                target = os.readlink(str(fd))

                if "nginx_access_log" not in target:
                    continue

                info = fd.stat()

                if not stat.S_ISREG(info.st_mode):
                    continue

                entry = {
                    "pid": int(process.name),
                    "fd": fd.name,
                    "inode": info.st_ino,
                    "device": info.st_dev,
                    "bytes": info.st_size
                }

                if (
                    info.st_dev == active.st_dev
                    and info.st_ino == active.st_ino
                ):
                    valid.append(entry)

                elif (
                    target.endswith(" (deleted)")
                    and info.st_nlink == 0
                ):
                    obsolete.append(entry)

            except OSError:
                continue

    except OSError:
        continue

healthy = bool(valid) and not obsolete

result = {
    "generated_at": datetime.now(
        timezone.utc
    ).isoformat(),

    "mode": "monitoring_only",
    "healthy": healthy,

    "active_log": {
        "inode": active.st_ino,
        "device": active.st_dev,
        "bytes": active.st_size
    },

    "valid_descriptors": len(valid),
    "obsolete_descriptors": len(obsolete),

    "repair_required": bool(obsolete),
    "automatic_repair_enabled": False,
    "repair_executed": False
}

print(json.dumps(result, indent=2))

raise SystemExit(0 if healthy else 2)
