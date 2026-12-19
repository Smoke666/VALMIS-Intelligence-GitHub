import os
import json
import time
import sqlite3
import tempfile
import datetime
from pathlib import Path

os.umask(0o077)

STATE = Path("/var/lib/valmis-network-intelligence")
DATABASE = STATE / "network.sqlite"
EXPORT = STATE / "export-preview"

MIN_EVENTS = 20
MIN_SOURCES = 3

def utc(value):
    if value is None:
        return None

    return datetime.datetime.fromtimestamp(
        value, datetime.timezone.utc
    ).isoformat()

def atomic_write(path, data):
    fd, tmp = tempfile.mkstemp(
        prefix=".export-",
        dir=path.parent
    )

    try:
        with os.fdopen(fd, "w") as file:
            json.dump(
                data, file,
                ensure_ascii=False,
                indent=2
            )

            file.flush()
            os.fsync(file.fileno())

        os.replace(tmp, path)

    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def main():

    if os.getuid() == 0:
        raise PermissionError("Execution root interdite")

    EXPORT.mkdir(mode=0o700, exist_ok=True)

    db = sqlite3.connect(
        f"file:{DATABASE}?mode=ro",
        uri=True,
        timeout=30
    )

    db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN")

    now = int(time.time())

    snapshot = {
        "source": "VALMIS Network Intelligence",
        "generated_at": utc(now),
        "mode": "preview",
        "publication_enabled": False,
        "periods": {}
    }

    try:

        first, last = db.execute("""
            SELECT MIN(event_time), MAX(event_time)
            FROM network_events
        """).fetchone()

        print("Debut historique :", utc(first))
        print("Dernier evenement :", utc(last))

        for period, seconds in (
            ("24h", 86400),
            ("7d", 604800),
            ("30d", 2592000)
        ):

            cutoff = now - seconds

            predicate = """
                event_time >= ?
                AND event_time <= ?
                AND source_global = 1
                AND direction IN ('WAN_INPUT','WAN_FORWARD')
                AND action IN ('ACCEPT','DROP')
            """

            totals = {
                "accept": 0,
                "drop": 0
            }

            for action, count in db.execute(
                f"""
                SELECT action, COUNT(*)
                FROM network_events
                WHERE {predicate}
                GROUP BY action
                """,
                (cutoff, now)
            ):
                totals[action.lower()] = count

            countries = []

            rows = db.execute(
                f"""
                SELECT
                    country,
                    SUM(CASE WHEN action='ACCEPT'
                        THEN 1 ELSE 0 END),
                    SUM(CASE WHEN action='DROP'
                        THEN 1 ELSE 0 END),
                    COUNT(DISTINCT source_ip)
                FROM network_events
                WHERE {predicate}
                    AND country GLOB '[A-Z][A-Z]'
                GROUP BY country
                HAVING COUNT(*) >= ?
                    AND COUNT(DISTINCT source_ip) >= ?
                ORDER BY COUNT(*) DESC
                LIMIT 60
                """,
                (cutoff, now, MIN_EVENTS, MIN_SOURCES)
            )

            for country, accept, drop, sources in rows:

                countries.append({
                    "country": country,
                    "accept": accept,
                    "drop": drop
                })

            published_count = sum(
                c["accept"] + c["drop"]
                for c in countries
            )

            snapshot["periods"][period] = {
                "period": period,
                "updated_at": utc(now),
                "scope": "Global-source inbound WAN events",
                "geography_complete": False,
                "history_available_from": utc(first),
                "history_available_until": utc(last),
                "totals": totals,
                "countries": countries
            }

            print()
            print("=== PERIODE", period, "===")
            print("ACCEPT :", totals["accept"])
            print("DROP :", totals["drop"])
            print("Pays retenus :", len(countries))
            print("Evenements cartographiables :", published_count)
            print("Principaux pays :")

            for country in countries[:10]:
                print(
                    country["country"],
                    "| ACCEPT", country["accept"],
                    "| DROP", country["drop"]
                )

        db.commit()

    finally:
        db.close()

    atomic_write(
        EXPORT / "public.json",
        snapshot
    )

    print()
    print("Export JSON :", EXPORT / "public.json")
    print("Publication : DESACTIVEE")

if __name__ == "__main__":
    main()
