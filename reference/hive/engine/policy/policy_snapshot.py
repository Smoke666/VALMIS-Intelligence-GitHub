#!/bin/python3

import datetime
import hashlib
import json
import os
import pathlib
import pwd
import sqlite3
import tempfile

ROOT = pathlib.Path(
    "/volume1/hive-web-private/intelligence/policy"
)

OUT = pathlib.Path(
    "/volume1/hive-web-runtime/valmis/intelligence/policy"
)

MAP = pathlib.Path(
    "/usr/local/etc/nginx/conf.d/http.valmis-ip-policy.conf"
)

RULE = pathlib.Path(
    "/usr/local/etc/nginx/conf.d/"
    "SITE-ID/"
    "user.conf.valmis-ip-policy"
)

def read_json(name):
    return json.loads((ROOT / name).read_text())

def main():
    if os.geteuid() != 0:
        raise PermissionError("Root required")

    db = sqlite3.connect(
        (ROOT / "policies.sqlite").as_uri() + "?mode=ro",
        uri=True,
        timeout=5
    )

    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")

    try:
        policies = [
            dict(row) for row in db.execute(
                "SELECT id,ip,action,reason,created_at,"
                "expires_at,updated_at FROM policies "
                "ORDER BY updated_at DESC LIMIT 2000"
            )
        ]

        audit = [
            dict(row) for row in db.execute(
                "SELECT ts,action,ip FROM audit_trail "
                "ORDER BY id DESC LIMIT 100"
            )
        ]
    finally:
        db.close()

    publisher = read_json("publisher-status.json")
    expiration = read_json("expiration-status.json")

    emergency = (ROOT / "emergency-stop").exists()

    map_hash = hashlib.sha256(
        MAP.read_bytes()
    ).hexdigest()

    synchronized = (
        not emergency
        and RULE.is_file()
        and publisher.get("state") == "healthy"
        and publisher.get("configuration_sha256") == map_hash
    )

    data = {
        "schema": 1,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
        "mode": publisher.get("mode", "unknown"),
        "automatic_banning": False,
        "emergency_stop": emergency,
        "configuration_consistent": synchronized,
        "active_bans_published": publisher.get("active_bans", 0),
        "publisher_state": publisher.get("state"),
        "expiration_state": expiration.get("state"),
        "expiration_updated_at": expiration.get("updated_at"),
        "policies": policies,
        "audit": audit
    }

    fd, temp = tempfile.mkstemp(
        prefix=".policy-",
        dir=str(OUT)
    )

    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(data, handle, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())

        os.chown(temp, 0, pwd.getpwnam("http").pw_gid)
        os.chmod(temp, 0o640)
        os.replace(temp, str(OUT / "snapshot.json"))

    finally:
        if os.path.exists(temp):
            os.unlink(temp)

    print(json.dumps({
        "state": "healthy",
        "policies": len(policies),
        "configuration_consistent": synchronized
    }))

if __name__ == "__main__":
    main()
