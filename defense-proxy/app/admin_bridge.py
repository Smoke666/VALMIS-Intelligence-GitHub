#!/usr/local/bin/python3.9
import json
import sys
import re

sys.path.insert(0, "/volume1/valmis-defense-proxy/app")

import policy

def output(data):
    print(json.dumps(data, ensure_ascii=False))
    sys.exit(0)

try:
    raw = sys.stdin.read(8192)
    request = json.loads(raw)

    if not isinstance(request, dict):
        raise ValueError("Requete invalide")

    if set(request) != {
        "ip", "action", "reason", "duration"
    }:
        raise ValueError("Parametres invalides")

    ip = request["ip"]
    action = request["action"]
    reason = request["reason"]
    duration = request["duration"]

    if not isinstance(ip, str) or len(ip) > 45:
        raise ValueError("Adresse invalide")

    if action not in {"ban", "allow", "watch", "remove"}:
        raise ValueError("Action interdite")

    if not isinstance(reason, str) or not 3 <= len(reason) <= 500:
        raise ValueError("Motif invalide")

    if action == "ban":
        if duration not in policy.DURATIONS:
            raise ValueError("Duree invalide")
    else:
        if duration not in (None, ""):
            raise ValueError("Duree non applicable")
        duration = None

    result = policy.apply_policy(
        ip,
        action,
        reason,
        duration=duration
    )

    output({
        "status": "ok",
        "result": result
    })

except Exception as exc:
    output({
        "status": "error",
        "message": str(exc)[:300]
    })
