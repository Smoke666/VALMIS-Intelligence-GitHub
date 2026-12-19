#!/usr/bin/env python3

import os
import sys
import grp
import fcntl
import sqlite3
import tempfile
import ipaddress
import maxminddb

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(
    "/volume1/hive-web-runtime/valmis/intelligence"
)

SOURCE = ROOT / "state/intelligence.sqlite"
CACHE = ROOT / "cache/geoip"
TARGET = CACHE / "geoip.sqlite"

GEO = Path(
    "/volume1/hive-web-private/intelligence/geoip"
)

SCHEMA = """
CREATE TABLE ip_geolocation (
    ip TEXT PRIMARY KEY,
    country_code TEXT,
    country_name TEXT,
    region TEXT,
    city TEXT,
    latitude REAL,
    longitude REAL,
    asn INTEGER,
    organization TEXT,
    resolution_status TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    first_seen INTEGER,
    last_seen INTEGER,
    last_enriched INTEGER
);

CREATE INDEX geo_last_seen
ON ip_geolocation(last_seen);

CREATE INDEX geo_country
ON ip_geolocation(country_code);

CREATE INDEX geo_asn
ON ip_geolocation(asn);

CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

def name(obj):
    names = (obj or {}).get("names", {})
    return names.get("fr") or names.get("en") or ""

def enrich(base, edition):

    now = int(datetime.now(timezone.utc).timestamp())


    # VALMIS_GEOIP_TEMPORALITY

    private = Path(
        "/volume1/hive-web-private/intelligence"
    )

    observations = {}
    previous = {}

    def merge(raw, first, last):

        try:
            ip = str(ipaddress.ip_address(raw))
        except (ValueError, TypeError):
            return

        valid = [
            t for t in (first, last)
            if type(t) is int and 0 < t <= now
        ]

        if not valid:
            return

        first = min(valid)
        last = max(valid)

        if ip in observations:
            old_first, old_last = observations[ip]
            first = min(first, old_first)
            last = max(last, old_last)

        observations[ip] = (first, last)

    # Preserve the previous cache and known history.

    if TARGET.is_file():

        db = sqlite3.connect(
            TARGET.as_uri() + "?mode=ro",
            uri=True,
            timeout=10
        )

        try:
            db.execute("PRAGMA query_only=ON")

            columns = {
                row[1] for row in db.execute(
                    "PRAGMA table_info(ip_geolocation)"
                )
            }

            temporal_columns = {
                "first_seen", "last_seen",
                "last_enriched"
            }

            if temporal_columns.issubset(columns):

                rows = db.execute(
                    "SELECT ip, first_seen, last_seen "
                    "FROM ip_geolocation"
                )

            else:

                rows = db.execute(
                    "SELECT ip, NULL, NULL "
                    "FROM ip_geolocation"
                )

            for raw, first, last in rows:

                try:
                    ip = str(ipaddress.ip_address(raw))
                except (ValueError, TypeError):
                    raise RuntimeError(
                        "Adresse historique invalide"
                    )

                previous[ip] = True
                merge(ip, first, last)

        finally:
            db.close()

    sources = (
        (SOURCE, "http_events", "ip", False),
        (
            private / "network/network.sqlite",
            "internet_samples",
            "remote_ip",
            True
        ),
        (
            private / "process/process.sqlite",
            "process_samples",
            "remote_ip",
            True
        ),
    )

    for path, table, column, global_only in sources:

        db = sqlite3.connect(
            path.as_uri() + "?mode=ro",
            uri=True,
            timeout=10
        )

        try:
            db.execute("PRAGMA query_only=ON")

            sql = (
                "SELECT {0}, MIN(ts), MAX(ts) "
                "FROM {1} "
                "WHERE typeof(ts)='integer' "
                "AND ts > 0 AND ts <= ? "
                "GROUP BY {0}"
            ).format(column, table)

            for raw, first, last in db.execute(
                sql, (now,)
            ):

                try:
                    address = ipaddress.ip_address(raw)
                except (ValueError, TypeError):
                    continue

                if global_only and (
                    not address.is_global
                    or address.is_multicast
                    or address.is_reserved
                    or address.is_loopback
                    or address.is_link_local
                ):
                    continue

                merge(str(address), first, last)

        finally:
            db.close()

    combined = set(previous) | set(observations)

    addresses = [(ip,) for ip in sorted(combined)]

    print("IP historiques :", len(previous))
    print("IP avec observations :", len(observations))
    print(
        "IP sans date connue :",
        len(combined - set(observations))
    )

    fd, filename = tempfile.mkstemp(
        prefix=".geoip-",
        suffix=".sqlite",
        dir=str(CACHE)
    )

    os.close(fd)

    temp = Path(filename)
    output = None

    counts = {
        "total": 0,
        "country": 0,
        "coordinates": 0,
        "asn": 0,
        "non_global": 0,
        "unknown": 0,
    }

    try:
        output = sqlite3.connect(str(temp))
        output.executescript(SCHEMA)

        with maxminddb.open_database(
            str(base / "city.mmdb")
        ) as citydb, maxminddb.open_database(
            str(base / "asn.mmdb")
        ) as asndb:

            for (raw,) in addresses:

                counts["total"] += 1

                try:
                    address = ipaddress.ip_address(raw)
                except ValueError:
                    counts["unknown"] += 1
                    continue

                ip = str(address)

                if not address.is_global:

                    counts["non_global"] += 1

                    output.execute(
                        "INSERT INTO ip_geolocation "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            ip, "", "", "", "",
                            None, None, None, "",
                            "non_global", now,
                            *observations.get(
                                ip, (None, None)
                            ),
                            now
                        )
                    )

                    continue

                city = citydb.get(ip) or {}
                network = asndb.get(ip) or {}

                country = city.get("country", {})
                location = city.get("location", {})
                subdivisions = city.get(
                    "subdivisions", []
                )

                code = country.get("iso_code", "")
                country_name = name(country)

                region = (
                    name(subdivisions[0])
                    if subdivisions else ""
                )

                city_name = name(city.get("city", {}))

                lat = location.get("latitude")
                lon = location.get("longitude")

                asn = network.get(
                    "autonomous_system_number"
                )

                organization = network.get(
                    "autonomous_system_organization", ""
                )

                if code:
                    counts["country"] += 1

                if lat is not None and lon is not None:
                    counts["coordinates"] += 1

                if asn is not None:
                    counts["asn"] += 1

                status = (
                    "resolved"
                    if code and asn is not None
                    else "partial"
                    if code or asn is not None
                    else "unknown"
                )

                if status == "unknown":
                    counts["unknown"] += 1

                output.execute(
                    "INSERT INTO ip_geolocation "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        ip, code, country_name,
                        region, city_name, lat, lon,
                        asn, organization, status, now,
                        *observations.get(
                            ip, (None, None)
                        ),
                        now
                    )
                )

        output.executemany(
            "INSERT INTO metadata VALUES (?,?)",
            [
                ("provider", "DB-IP Lite"),
                ("edition", edition),
                ("license", "CC BY 4.0"),
                ("attribution", "IP Geolocation by DB-IP"),
                ("updated_at", str(now)),
            ]
        )

        output.commit()

        actual = output.execute(
            "SELECT COUNT(*) FROM ip_geolocation"
        ).fetchone()[0]

        if actual != len(combined):
            raise RuntimeError(
                "Perte inattendue de lignes GeoIP"
            )

        invalid = output.execute(
            "SELECT COUNT(*) FROM ip_geolocation "
            "WHERE first_seen > last_seen "
            "OR (first_seen IS NULL "
            "AND last_seen IS NOT NULL) "
            "OR (first_seen IS NOT NULL "
            "AND last_seen IS NULL)"
        ).fetchone()[0]

        if invalid:
            raise RuntimeError(
                "Chronologie GeoIP incoherente"
            )


        if output.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] != "ok":
            raise RuntimeError("Integrite SQLite invalide")

        if counts["total"] == 0:
            raise RuntimeError("Aucune IP source")

        if counts["country"] == 0 or counts["asn"] == 0:
            raise RuntimeError(
                "Enrichissement anormalement vide"
            )

        countries = output.execute(
            "SELECT COUNT(DISTINCT country_code) "
            "FROM ip_geolocation "
            "WHERE country_code != ''"
        ).fetchone()[0]

        networks = output.execute(
            "SELECT COUNT(DISTINCT asn) "
            "FROM ip_geolocation "
            "WHERE asn IS NOT NULL"
        ).fetchone()[0]

        output.close()
        output = None

        os.chown(
            str(temp), 0,
            grp.getgrnam("http").gr_gid
        )

        os.chmod(str(temp), 0o640)
        os.replace(str(temp), str(TARGET))

        print("IP analysees :", counts["total"])
        print("Pays resolus :", counts["country"])
        print("Coordonnees :", counts["coordinates"])
        print("ASN resolus :", counts["asn"])
        print("IP non globales :", counts["non_global"])
        print("IP inconnues :", counts["unknown"])
        print("Pays distincts :", countries)
        print("ASN distincts :", networks)
        print("Integrite SQLite : OK")

    finally:
        if output is not None:
            output.close()

        if temp.exists():
            temp.unlink()

if __name__ == "__main__":

    base = Path(sys.argv[1]) if len(sys.argv) > 1 \
        else GEO / "current"

    edition = sys.argv[2] if len(sys.argv) > 2 \
        else (base / "edition.txt").read_text().strip()

    with open(str(CACHE / ".geoip.lock"), "a") as lock:
        fcntl.flock(
            lock, fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        enrich(base, edition)
