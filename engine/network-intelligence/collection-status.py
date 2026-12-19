import datetime as dt
import sqlite3
import time
from pathlib import Path
path = "/var/lib/valmis-network-intelligence/network.sqlite"
db = sqlite3.connect("file:" + path + "?mode=ro", uri=True, timeout=5)
def utc(value):
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat() if value is not None else "N/A"
try:
    n, oldest, newest = db.execute("SELECT COUNT(*),MIN(event_time),MAX(event_time) FROM network_events").fetchone()
    print("Evenements stockes :", n)
    print("Premier / dernier evenement UTC :", utc(oldest), "/", utc(newest))
    print("Couverture observee (jours) :", round((newest-oldest)/86400, 2) if n else 0)
    print("Classification globale :")
    for direction, action, count in db.execute("SELECT direction,action,COUNT(*) FROM network_events GROUP BY direction,action ORDER BY 3 DESC"):
        print(" ", direction, action, count)
    print("Candidats publics PROVISOIRES : WAN + source globale, sans publication")
    for label, days in (("24h",1),("7j",7),("30j",30)):
        rows = db.execute("""SELECT action,COUNT(*),COUNT(country)
              FROM network_events WHERE event_time>=? AND source_global=1
              AND direction IN ('WAN_INPUT','WAN_FORWARD') GROUP BY action""",
              (int(time.time())-days*86400,)).fetchall()
        print(label, "|", " / ".join(f"{r[0]}={r[1]} (GeoIP={r[2]})" for r in rows) or "aucun")
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='network_ingest_sources'").fetchone():
        print("Sources suivies :")
        for r in db.execute("SELECT last_name,offset,lines,inserted,ignored,invalid_time,compressed_done FROM network_ingest_sources ORDER BY updated_at DESC LIMIT 12"):
            print(" ", r)
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='network_geoip_cache'").fetchone():
        print("Cache GeoIP :",db.execute("SELECT COUNT(*) FROM network_geoip_cache").fetchone()[0])
    print("Taille SQLite :", round(Path(path).stat().st_size/1048576, 2), "Mio")
    print("Retention automatique : non activee ; publication : non activee")
finally:
    db.close()
