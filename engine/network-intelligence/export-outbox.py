import os
import re
import sys
import json
import tempfile
import subprocess
from pathlib import Path
from datetime import datetime

APP = Path("/opt/valmis-network-intelligence")

SOURCE = Path(
    "/var/lib/valmis-network-intelligence/"
    "export-preview/public.json"
)

DESTINATION = Path(
    "/var/lib/valmis-threatmap-outbox/public.json"
)

os.umask(0o077)

def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Compteur invalide")
    return value

def stamp(value):
    if value is None:
        return None

    value = datetime.fromisoformat(value)

    if value.tzinfo is None:
        raise ValueError("Horodatage invalide")

    return value.isoformat()

if os.getuid() == 0:
    raise PermissionError("Execution root interdite")

subprocess.run(
    [sys.executable, "-I", "-B",
     str(APP / "export-public.py")],
    timeout=90,
    check=True
)

with SOURCE.open("rb") as file:
    raw = file.read(131073)

if len(raw) > 131072:
    raise ValueError("Export trop volumineux")

data = json.loads(raw)

assert data["mode"] == "preview"
assert data["publication_enabled"] is False
assert set(data["periods"]) == {"24h", "7d", "30d"}

output = {
    "source": "VALMIS Network Intelligence",
    "generated_at": stamp(data["generated_at"]),
    "mode": "preview",
    "publication_enabled": False,
    "periods": {}
}

for period in ("24h", "7d", "30d"):

    source = data["periods"][period]

    totals = {
        action: count(source["totals"][action])
        for action in ("accept", "drop")
    }

    countries = []
    seen = set()

    for row in source["countries"]:

        country = row["country"]

        if (
            not re.fullmatch(r"[A-Z]{2}", country)
            or country in seen
        ):
            raise ValueError("Pays invalide")

        seen.add(country)

        countries.append({
            "country": country,
            "accept": count(row["accept"]),
            "drop": count(row["drop"])
        })

    assert len(countries) <= 60

    for action in ("accept", "drop"):
        assert sum(
            c[action] for c in countries
        ) <= totals[action]

    output["periods"][period] = {
        "period": period,
        "updated_at": stamp(source["updated_at"]),
        "scope": "Global-source inbound WAN events",
        "geography_complete": False,
        "history_available_from": stamp(
            source["history_available_from"]
        ),
        "history_available_until": stamp(
            source["history_available_until"]
        ),
        "totals": totals,
        "countries": countries
    }

fd, tmp = tempfile.mkstemp(
    prefix=".public-",
    dir=DESTINATION.parent
)

try:
    with os.fdopen(fd, "w") as file:
        json.dump(output, file, ensure_ascii=False)
        file.flush()
        os.fsync(file.fileno())
        os.fchmod(file.fileno(), 0o640)

    os.replace(tmp, DESTINATION)

finally:
    if os.path.exists(tmp):
        os.unlink(tmp)

print("Export HTTP pret :", DESTINATION)
print("Taille :", DESTINATION.stat().st_size)
