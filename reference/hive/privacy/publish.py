#!/usr/bin/env python3

import json
import os
import tempfile
import grp
from pathlib import Path

ENGINE = Path(
    "/volume1/valmis-private/maintenance/privacy-retention"
)

DEST = Path(
    "/volume1/hive-web-runtime/valmis/"
    "intelligence/privacy/retention-summary.json"
)

with (ENGINE / "retention-report.json").open() as f:
    report = json.load(f)

checks = report["checks"]

def integer(value):
    return value if type(value) is int and value >= 0 else None

def metric(name, data, field="older_than_threshold"):
    return {
        "name": name,
        "total": integer(data.get("total")),
        "days": integer(data.get("retention_days")),
        "candidates": integer(data.get(field)),
        "status": (
            "ok" if data.get("status") == "ok"
            else "review_required"
        )
    }

rows = [
    metric(
        "HTTP normalise",
        checks.get("http", {}).get("normalized", {})
    ),
    metric(
        "HTTP detaille",
        checks.get("http", {}).get("detailed", {})
    ),
    metric(
        "GeoIP",
        checks.get("geoip", {})
    ),
    metric(
        "Login Guard",
        checks.get("login_guard", {}),
        "old_inactive_candidates"
    ),
    metric(
        "Demandes de defense",
        checks.get("defense_requests", {})
    )
]


# VALMIS_TELEMETRY_REPORT

rows.append(
    metric(
        "HTTP Request Inspector",
        checks.get("http_telemetry", {})
    )
)

summary = {
    "generated_at": report["generated_at"],
    "mode": "simulation",
    "automatic_purge_enabled": False,
    "checks_completed": report["summary"]["checks_completed"],
    "checks_failed": report["summary"]["checks_failed"],
    "rows_deleted": 0,
    "total_records": sum(
        r["total"] or 0 for r in rows
    ),
    "rows": rows
}

if not DEST.parent.is_dir():
    raise SystemExit("Repertoire de publication absent.")

gid = grp.getgrnam("http").gr_gid

fd, tmp = tempfile.mkstemp(
    prefix=".retention-summary-",
    dir=str(DEST.parent)
)

try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())

    os.chown(tmp, 0, gid)
    os.chmod(tmp, 0o640)
    os.replace(tmp, str(DEST))

finally:
    if os.path.exists(tmp):
        os.unlink(tmp)

print("Rapport agrege publie :", DEST)


# VALMIS_RETENTION_CONSOLIDATION
if __name__ == "__main__":
    import subprocess
    import sys
    subprocess.run(
        [
            sys.executable,
            "-B",
            "/volume1/valmis-private/maintenance/privacy-retention/consolidate.py"
        ],
        check=True
    )
