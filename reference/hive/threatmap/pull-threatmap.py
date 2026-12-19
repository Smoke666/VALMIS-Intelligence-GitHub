import os
import re
import grp
import json
import time
import tempfile
import datetime
import http.client
from pathlib import Path

APP = Path(
    "/volume1/valmis-private/maintenance/threatmap-pull"
)

CACHE = Path(
    "/volume1/hive-web-runtime/valmis/threatmap/next"
)

HOST = "10.77.0.25"
PORT = 8096
ENDPOINT = "/api/threatmap/public"

UTC = datetime.timezone.utc

def timestamp(value):

    date = datetime.datetime.fromisoformat(value)

    if date.tzinfo is None:
        raise ValueError("Horodatage invalide")

    return date.astimezone(UTC)

def count(value):

    if type(value) is not int or value < 0:
        raise ValueError("Compteur invalide")

    return value

def fetch():

    connection = http.client.HTTPConnection(
        HOST, PORT, timeout=8
    )

    try:
        connection.request(
            "GET",
            ENDPOINT,
            headers={"Accept": "application/json"}
        )

        response = connection.getresponse()

        if response.status != 200:
            raise RuntimeError(
                "HTTP upstream : " + str(response.status)
            )

        if not response.getheader(
            "Content-Type", ""
        ).startswith("application/json"):
            raise ValueError("Type de contenu invalide")

        raw = response.read(131073)

        if len(raw) > 131072:
            raise ValueError("Export trop volumineux")

        return json.loads(raw)

    finally:
        connection.close()

def main():

    data = fetch()

    assert data["source"] == "VALMIS Network Intelligence"
    assert data["mode"] == "preview"
    assert data["publication_enabled"] is False
    assert set(data["periods"]) == {"24h", "7d", "30d"}

    generated = timestamp(data["generated_at"])

    now = datetime.datetime.now(UTC)

    age = (now - generated).total_seconds()

    if not -60 <= age <= 900:
        raise ValueError("Export perime ou date invalide")

    centers = json.loads(
        (APP / "centers.json").read_text()
    )

    output = {
        "source": "VALMIS Network Intelligence",
        "generated_at": generated.isoformat(),
        "retrieved_at": now.isoformat(),
        "mode": "preview",
        "publication_enabled": False,
        "periods": {}
    }

    for period, seconds in (
        ("24h", 86400),
        ("7d", 604800),
        ("30d", 2592000)
    ):

        item = data["periods"][period]

        assert item["period"] == period

        totals = {
            action: count(item["totals"][action])
            for action in ("accept", "drop")
        }

        first = timestamp(
            item["history_available_from"]
        )

        last = timestamp(
            item["history_available_until"]
        )

        if first > last:
            raise ValueError("Historique invalide")

        if (last - generated).total_seconds() > 60:
            raise ValueError("Horodatage futur")

        points = []
        seen = set()
        missing = []

        assert len(item["countries"]) <= 60

        for country in item["countries"]:

            code = country["country"]

            if (
                not re.fullmatch(r"[A-Z]{2}", code)
                or code in seen
            ):
                raise ValueError("Code pays invalide")

            seen.add(code)

            accept = count(country["accept"])
            drop = count(country["drop"])

            if accept + drop < 20:
                raise ValueError("Seuil public insuffisant")

            if code not in centers:
                missing.append(code)
                continue

            lat, lon = centers[code]

            points.append({
                "country": code,
                "lat": lat,
                "lon": lon,
                "accept": accept,
                "drop": drop
            })

        for action in ("accept", "drop"):

            if sum(
                row[action] for row in item["countries"]
            ) > totals[action]:
                raise ValueError("Totaux incoherents")

        history_partial = (
            first > generated -
                datetime.timedelta(seconds=seconds)
        )

        note = (
            "Country-level aggregation. "
            "Low-volume countries are excluded."
        )

        if history_partial:
            note += " Historical coverage is partial."

        output["periods"][period] = {
            "period": period,
            "updated_at": generated.isoformat(),
            "scope": "Global-source inbound WAN events",
            "geography_complete": False,
            "geography_note": note,
            "history_partial": history_partial,
            "history_available_from": first.isoformat(),
            "history_available_until": last.isoformat(),
            "totals": totals,
            "countries": points
        }

        print(
            period,
            "| ACCEPT :", totals["accept"],
            "| DROP :", totals["drop"],
            "| pays cartographies :", len(points),
            "| historique partiel :", history_partial,
            flush=True
        )

        if missing:
            print("Centres manquants :", ", ".join(missing))

    fd, tmp = tempfile.mkstemp(
        prefix=".threatmap-",
        dir=CACHE
    )

    try:
        with os.fdopen(fd, "w") as file:

            json.dump(output, file, ensure_ascii=False)

            file.flush()
            os.fsync(file.fileno())

            os.fchown(
                file.fileno(),
                0,
                grp.getgrnam("http").gr_gid
            )

            os.fchmod(file.fileno(), 0o640)

        os.replace(tmp, CACHE / "public.json")

    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    print("OK : cache Hive mis a jour")
    print("Publication : DESACTIVEE")

if __name__ == "__main__":
    main()
