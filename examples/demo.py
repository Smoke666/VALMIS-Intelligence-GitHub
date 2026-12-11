"""Generate synthetic SQLite data, never production data."""
import sqlite3, time, random
from pathlib import Path
root=Path(__file__).resolve().parents[1]
random.seed(42)
for name, schema in [('state/intelligence.sqlite','intelligence-schema.sql'),('cache/geoip/geoip.sqlite','geoip-schema.sql')]:
 p=root/'runtime'/name; p.parent.mkdir(parents=True,exist_ok=True)
 if p.exists(): raise SystemExit(f'Refusing to overwrite {p}')
 with sqlite3.connect(p) as db:
  db.executescript((root/'database'/schema).read_text())
  if name.startswith('state'):
   for i in range(1,301):
    ip=f'192.0.2.{1+i%20}'; status=random.choice([200,200,200,404,403,429]); ts=int(time.time())-random.randrange(3600)
    db.execute('INSERT INTO http_events VALUES (?,?,?,?,?,?,?,?,?,?)',(i,ts,'example.org',ip,'GET','/demo',status,1000,'','other'))
    db.execute('INSERT INTO http_inspection VALUES (?,?,?,?,?,?,?,?,?)',(i,'/demo',0,0,0,5,'[]',0,0))
   db.execute('INSERT INTO metadata VALUES (?,?)',('updated_at',str(int(time.time()))))
  else:
   for i in range(1,21):
    db.execute('INSERT INTO ip_geolocation VALUES (?,?,?,?,?,?,?,?,?,?,?)',(f'192.0.2.{i}','FR','France','','',48.85,2.35,64512,'Synthetic network','resolved',int(time.time())))
   db.execute('INSERT INTO metadata VALUES (?,?)',('edition','synthetic'))
