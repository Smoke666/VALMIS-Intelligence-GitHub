#!/usr/bin/env python3

import os
import re
import json
import lzma
import fcntl
import sqlite3
import ipaddress
import tempfile

from pathlib import Path
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
from collections import Counter

# VALMIS_HTTP_INSPECTION_ENABLED
from http_inspection import (
    SCHEMA as INSPECTION_SCHEMA,
    inspect as inspect_http
)


STATE = Path(
    "/volume1/hive-web-runtime/valmis/"
    "intelligence/state"
)

LOGDIR = Path(
    "/var/packages/WebStation/var/log"
)

DB = STATE / "intelligence.sqlite"

PORTALS = {
    "129cfefe-154f-4b83-a3cf-51d699fccb57":
        "valmis.example",
    "441ccae1-f00b-45b9-8e54-02ac1b445cba":
        "www.valmis.example",
}

CUTOFF = int(
    (datetime.now(timezone.utc)
     - timedelta(days=30)).timestamp()
)

MAX_FILE = 128 * 1024 * 1024
MAX_LINE = 65536

PATTERN = re.compile(
    r"^(\S+)\s+(\S+)\s+HTTP/[\d.]+;"
    r"(\d{3});(\d+);(.*)$"
)

SCHEMA = """
CREATE TABLE http_events (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    host TEXT NOT NULL,
    ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    referer_domain TEXT NOT NULL,
    category TEXT NOT NULL
);

CREATE INDEX events_ts
ON http_events(ts);

CREATE INDEX events_ip_ts
ON http_events(ip, ts);

CREATE INDEX events_category_ts
ON http_events(category, ts);

CREATE INDEX events_status_ts
ON http_events(status, ts);

CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

def classify(path, method):
    p = path.lower()

    if p.rstrip("/") in (
        "/admin/login.php",
        "/admin/connexion",
    ):
        return "login_post" if method == "POST" \
            else "login_get"

    if p.startswith("/admin/"):
        return "administration"

    if p.startswith("/api/"):
        return "api"

    if p.startswith("/assets/"):
        return "static"

    if p.startswith("/veille"):
        return "veille"

    return "public"

def safe_path(target):
    # Ne conserve que les routes publiques connues.
    # Les chemins inconnus sont regroupes.
    try:
        path = urlsplit(target).path
    except ValueError:
        return "/[unknown]"

    if path == "/":
        return path

    allowed = {
        "/parcours", "/competences",
        "/formation", "/contact",
        "/cyber-lab", "/projets",
        "/veille", "/veille/",
        "/admin/login.php",
        "/admin/connexion",
        "/admin/connexion/",
        "/admin/index.php",
        "/robots.txt", "/sitemap.xml",
    }

    if path in allowed:
        return path

    if path.startswith("/admin/"):
        return "/admin/[resource]"

    if path.startswith("/api/"):
        return "/api/[resource]"

    if path.startswith("/assets/"):
        return "/assets/[resource]"

    if path.startswith("/veille/"):
        return "/veille/[resource]"

    return "/[other]"

def referer_domain(value):
    try:
        host = urlsplit(value).hostname or ""
        host = host.lower().rstrip(".")

        if re.fullmatch(
            r"[a-z0-9.-]{1,253}", host
        ):
            return host
    except ValueError:
        pass

    return ""

def parse(line):
    parts = line.rstrip("\r\n").split(";", 3)

    if len(parts) != 4:
        return None

    portal, date, address, request = parts

    if portal not in PORTALS:
        return None

    match = PATTERN.match(request)

    if not match:
        return None

    method, target, status, size, referer = \
        match.groups()

    try:
        ts = int(datetime.strptime(
            date, "%d/%b/%Y:%H:%M:%S %z"
        ).timestamp())

        address = str(
            ipaddress.ip_address(address)
        )

        status = int(status)
        size = int(size)

        if not 100 <= status <= 599:
            return None

    except (ValueError, OverflowError):
        return None

    if ts < CUTOFF:
        return None

    method = method.upper()

    if not re.fullmatch(r"[A-Z]{1,20}", method):
        method = "OTHER"

    path = safe_path(target)
    inspection = inspect_http(
        target, method, status
    )

    return (
        ts, PORTALS[portal], address,
        method, path, status, size,
        referer_domain(referer),
        classify(path, method),
        inspection
    )

def files():
    result = []

    for p in LOGDIR.iterdir():
        if re.fullmatch(
            r"nginx_access_log(?:\.\d+(?:\.xz)?)?",
            p.name
        ) and p.is_file():
            result.append(p)

    return sorted(result)


def insert_batch(db, batch):
    for row in batch:
        event = row[:9]
        inspection = row[9]

        cursor = db.execute(
            "INSERT INTO http_events "
            "(ts,host,ip,method,path,status,"
            "bytes,referer_domain,category) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            event
        )

        db.execute(
            "INSERT INTO http_inspection "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                cursor.lastrowid,
                inspection["path_preview"],
                inspection["query_present"],
                inspection["query_count"],
                inspection["encoded_request"],
                inspection["target_length"],
                json.dumps(
                    inspection["indicators"]
                ),
                inspection["risk_score"],
                inspection["redacted"]
            )
        )


def build():
    fd, tempname = tempfile.mkstemp(
        prefix=".intelligence-",
        suffix=".sqlite",
        dir=str(STATE)
    )

    os.close(fd)

    temp = Path(tempname)
    db = None

    try:
        db = sqlite3.connect(str(temp))
        db.executescript(SCHEMA)
        db.executescript(INSPECTION_SCHEMA)
        db.execute("PRAGMA foreign_keys=ON")

        total = 0
        counts = Counter()

        for source in files():
            opener = lzma.open \
                if source.suffix == ".xz" \
                else open

            consumed = 0
            imported = 0
            batch = []

            with opener(source, "rb") as stream:
                while True:
                    raw = stream.readline(MAX_LINE + 1)

                    if not raw:
                        break

                    consumed += len(raw)

                    if consumed > MAX_FILE:
                        raise RuntimeError(
                            "Journal trop volumineux"
                        )

                    if len(raw) > MAX_LINE:
                        raise RuntimeError(
                            "Ligne trop volumineuse"
                        )

                    # Ignore une ligne encore en cours
                    # d'ecriture dans le journal actif.
                    if not raw.endswith(b"\n"):
                        break

                    row = parse(
                        raw.decode("utf-8", "replace")
                    )

                    if row is None:
                        continue

                    batch.append(row)
                    counts[row[1]] += 1
                    imported += 1

                    if len(batch) >= 1000:
                        insert_batch(db, batch)
                        batch.clear()

            if batch:
                insert_batch(db, batch)

            total += imported

            print(source.name, ":", imported)

        if total == 0:
            raise RuntimeError(
                "Aucun evenement importe"
            )

        db.executemany(
            "INSERT INTO metadata VALUES (?,?)",
            [
                ("updated_at", datetime.now(
                    timezone.utc
                ).isoformat()),
                ("collector_mode", "snapshot"),
                ("retention_days", "30"),
            ]
        )

        events_count = db.execute(
            "SELECT COUNT(*) FROM http_events"
        ).fetchone()[0]

        inspection_count = db.execute(
            "SELECT COUNT(*) FROM http_inspection"
        ).fetchone()[0]

        if events_count != inspection_count:
            raise RuntimeError(
                "Incoherence HTTP / Inspection"
            )

        if db.execute(
            "PRAGMA foreign_key_check"
        ).fetchall():
            raise RuntimeError(
                "Association inspection invalide"
            )

        print("Inspections :", inspection_count)

        db.commit()

        integrity = db.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        if integrity != "ok":
            raise RuntimeError(integrity)

        unique = db.execute(
            "SELECT COUNT(DISTINCT ip) "
            "FROM http_events"
        ).fetchone()[0]

        db.close()
        db = None

        import grp

        os.chown(
            str(temp), 0,
            grp.getgrnam("http").gr_gid
        )

        os.chmod(str(temp), 0o640)

        os.replace(str(temp), str(DB))

        print("Evenements :", total)
        print("IP distinctes :", unique)
        print("Portails :", dict(counts))
        print("Integrite : OK")

    finally:
        if db is not None:
            db.close()

        if temp.exists():
            temp.unlink()

if __name__ == "__main__":
    with open(
        str(STATE / ".collector.lock"), "a"
    ) as lock:
        fcntl.flock(
            lock, fcntl.LOCK_EX | fcntl.LOCK_NB
        )
        build()
