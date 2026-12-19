"""Nonprivileged worker: normalize, enrich and commit records and cursors together."""
import datetime as dt
import gzip
import hashlib
import ipaddress
import json
import os
import re
import select
import sqlite3
import subprocess
import sys
import time
from collections import Counter

APP = "/opt/valmis-network-intelligence"
CONF = "/etc/valmis-network-intelligence/config.json"
sys.path.insert(0, APP)
from normalizer import normalize

UTC = dt.timezone.utc
MONTHS = dict(zip("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), range(1, 13)))
STAMP = re.compile(rb"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s")
PREFIX = 16384
BATCH = 3000
MAX_LINE = 65536

def event_time(raw, mtime):
    match = STAMP.match(raw)
    if not match:
        return None
    month = MONTHS.get(match[1].decode("ascii"))
    if not month:
        return None
    day, hour, minute, second = map(int, match.groups()[1:])
    reference = dt.datetime.fromtimestamp(mtime, UTC)
    # RFC3164 has no year. Archived files are interpreted relative to mtime in UTC.
    for year in (reference.year, reference.year - 1):
        try:
            a = dt.datetime(year, month, day, hour, minute, second, tzinfo=UTC)
        except ValueError:
            continue
        if a.timestamp() <= max(mtime, 0) + 86400:
            return int(a.timestamp())
    return None

class GeoIP:
    def __init__(self, db):
        self.db = db
        self.proc = None

    def lookup(self, ip):
        now = int(time.time())
        row = self.db.execute(
            "SELECT country,asn,latitude,longitude FROM network_geoip_cache "
            "WHERE ip=? AND refreshed_at>=?", (ip, now - 7*86400)
        ).fetchone()
        if row is not None:
            return tuple(row)
        addr = ipaddress.ip_address(ip)
        if not addr.is_global or addr.is_multicast:
            return (None, None, None, None)
        if self.proc is None:
            self.proc = subprocess.Popen(
                [APP + "/geoip-lookup"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=None, bufsize=0
            )
        p = self.proc
        p.stdin.write((str(addr) + "\n").encode("ascii"))
        p.stdin.flush()
        # One request at a time; bound the entire response, not only its first byte.
        raw = bytearray()
        deadline = time.monotonic() + 15
        while not raw.endswith(b"\n"):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([p.stdout], [], [], remaining)[0]:
                raise RuntimeError("GeoIP : delai depasse")
            chunk = os.read(p.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError("GeoIP : processus termine")
            raw.extend(chunk)
            if len(raw) > 65536:
                raise RuntimeError("GeoIP : reponse trop longue")
        data = json.loads(raw)
        if data.get("ip") != str(addr) or "error" in data:
            raise RuntimeError("GeoIP : reponse invalide")
        country = data.get("country")
        if country is not None and not re.fullmatch(r"[A-Z]{2}", str(country)):
            raise RuntimeError("GeoIP : pays invalide")
        asn = data.get("asn")
        if asn is not None and (not isinstance(asn, int) or asn < 0):
            raise RuntimeError("GeoIP : ASN invalide")
        lat, lon = data.get("latitude"), data.get("longitude")
        if lat is not None and not -90 <= lat <= 90:
            raise RuntimeError("GeoIP : latitude invalide")
        if lon is not None and not -180 <= lon <= 180:
            raise RuntimeError("GeoIP : longitude invalide")
        values = (country, asn, lat, lon)
        self.db.execute(
            """INSERT INTO network_geoip_cache
               (ip,country,asn,latitude,longitude,refreshed_at) VALUES (?,?,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET country=excluded.country,asn=excluded.asn,
               latitude=excluded.latitude,longitude=excluded.longitude,
               refreshed_at=excluded.refreshed_at""", (ip, *values, now)
        )
        return values

    def close(self):
        if self.proc is not None:
            p = self.proc
            try:
                p.stdin.close()
                p.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                p.kill()
                p.wait()
            finally:
                p.stdout.close()

def init_db(db):
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA busy_timeout=10000")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS network_ingest_sources (
            fingerprint TEXT PRIMARY KEY,
            offset INTEGER NOT NULL,
            last_name TEXT NOT NULL,
            device INTEGER NOT NULL,
            inode INTEGER NOT NULL,
            compressed_done INTEGER NOT NULL DEFAULT 0,
            lines INTEGER NOT NULL DEFAULT 0,
            ignored INTEGER NOT NULL DEFAULT 0,
            invalid_time INTEGER NOT NULL DEFAULT 0,
            inserted INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS network_geoip_cache (
            ip TEXT PRIMARY KEY,
            country TEXT,
            asn INTEGER,
            latitude REAL,
            longitude REAL,
            refreshed_at INTEGER NOT NULL
        );
    """)
    db.commit()

def save_cursor(db, key, src, offset, done, counts):
    db.execute("""
        INSERT INTO network_ingest_sources
            (fingerprint,offset,last_name,device,inode,compressed_done,lines,ignored,
             invalid_time,inserted,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(fingerprint) DO UPDATE SET
            offset=excluded.offset,last_name=excluded.last_name,
            device=excluded.device,inode=excluded.inode,
            compressed_done=max(network_ingest_sources.compressed_done,excluded.compressed_done),
            lines=network_ingest_sources.lines+excluded.lines,
            ignored=network_ingest_sources.ignored+excluded.ignored,
            invalid_time=network_ingest_sources.invalid_time+excluded.invalid_time,
            inserted=network_ingest_sources.inserted+excluded.inserted,
            updated_at=excluded.updated_at
    """, (key, offset, src["name"], src["device"], src["inode"], int(done),
          counts["lines"], counts["ignored"], counts["invalid_time"], counts["inserted"],
          int(time.time())))
    db.commit()
    counts.clear()

def ingest(db, geo, config, src):
    counts, totals = Counter(), Counter()
    end = None if src["compressed"] else src["size"]
    with os.fdopen(src["fd"], "rb") as file:
        wrapper = gzip.GzipFile(fileobj=file) if src["compressed"] else file
        try:
            prefix = wrapper.read(PREFIX if end is None else min(PREFIX, end))
            if not prefix or (src["active"] and len(prefix) < PREFIX):
                print("Attente du premier bloc :", src["name"], flush=True)
                return
            # Same plaintext prefix before and after rename/compression. New live
            # files below PREFIX are postponed until their identity is stable.
            key = hashlib.sha256(prefix).hexdigest()
            old = db.execute(
                "SELECT offset,compressed_done FROM network_ingest_sources WHERE fingerprint=?",
                (key,)
            ).fetchone()
            offset = old[0] if old else 0
            if old and old[1] and src["compressed"]:
                return
            if end is not None and offset > end:
                raise RuntimeError("Source tronquee : " + src["name"])
            wrapper.seek(offset)
            if wrapper.tell() != offset:
                raise RuntimeError("Offset non accessible : " + src["name"])
            pos = offset
            complete = False
            while end is None or pos < end:
                start = pos
                cap = MAX_LINE + 1 if end is None else min(MAX_LINE + 1, end - pos)
                raw = wrapper.readline(cap)
                if not raw:
                    complete = True
                    break
                oversized = len(raw) > MAX_LINE
                if not raw.endswith(b"\n"):
                    # For a partial line, do not advance the committed cursor.
                    if len(raw) <= MAX_LINE:
                        break
                    while not raw.endswith(b"\n"):
                        remaining = MAX_LINE if end is None else min(MAX_LINE, end - wrapper.tell())
                        if remaining <= 0:
                            break
                        raw = wrapper.readline(remaining)
                        if not raw:
                            break
                    if not raw.endswith(b"\n"):
                        break
                pos = wrapper.tell()
                counts["lines"] += 1
                totals["lines"] += 1
                event = None if oversized else normalize(
                    raw.decode("utf-8", errors="replace"),
                    wan=config["wan_interfaces"], lan=config["lan_interfaces"]
                )
                if event is None:
                    counts["ignored"] += 1
                    totals["ignored"] += 1
                else:
                    stamp = event_time(raw, src["mtime"])
                    if stamp is None:
                        counts["invalid_time"] += 1
                        totals["invalid_time"] += 1
                    else:
                        values = (None, None, None, None)
                        if config["geoip_enabled"] and event["source_global"]:
                            values = geo.lookup(event["source_ip"])
                        cur = db.execute("""
                            INSERT INTO network_events
                               (event_time,source_file,source_offset,event_key,action,direction,
                                interface_in,interface_out,source_ip,destination_ip,source_global,
                                protocol,source_port,destination_port,country,asn,latitude,longitude)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                            ON CONFLICT(event_key) DO NOTHING
                        """, (stamp,src["name"],start,key+":"+str(start),event["action"],
                              event["direction"],event["interface_in"],event["interface_out"],
                              event["source_ip"],event["destination_ip"],event["source_global"],
                              event["protocol"],event["source_port"],event["destination_port"],*values))
                        counts["inserted"] += cur.rowcount
                        totals["inserted"] += cur.rowcount
                if counts["lines"] >= BATCH:
                    save_cursor(db,key,src,pos,False,counts)
            if counts or (complete and src["compressed"]) or old is None:
                save_cursor(db,key,src,pos,complete and src["compressed"],counts)
            if totals:
                print(src["name"], "lignes=", totals["lines"], "inserts=", totals["inserted"],
                      "ignores=", totals["ignored"], "horodatages_invalides=", totals["invalid_time"],
                      "offset=", pos, flush=True)
        finally:
            if src["compressed"]:
                wrapper.close()

def main():
    if os.getuid() == 0:
        raise RuntimeError("Le collecteur refuse de fonctionner en root")
    with open(CONF, encoding="utf-8") as file:
        config = json.load(file)
    sources = json.loads(sys.argv[1])
    db = sqlite3.connect(config["database"], timeout=10)
    geo = GeoIP(db)
    try:
        init_db(db)
        print("Cycle : sources=", len(sources), "uid=", os.getuid(), flush=True)
        for src in sources:
            ingest(db,geo,config,src)
        print("Cycle OK ; publication non activee", flush=True)
    finally:
        # A failed batch is rolled back; the next cycle resumes at the last cursor.
        db.rollback()
        geo.close()
        db.close()

if __name__ == "__main__":
    main()
