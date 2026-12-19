#!/usr/bin/env python3

import json
import os
import subprocess
import tempfile

from pathlib import Path
from datetime import datetime, timezone

BASE = Path(
    "/volume1/valmis-private/"
    "maintenance/privacy-retention"
)

PUBLIC = Path(
    "/volume1/hive-web-runtime/valmis/"
    "intelligence/privacy/retention-summary.json"
)

def service_state(unit, command):

    result = subprocess.run(
        ["systemctl", command, unit],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=10
    )

    return result.stdout.strip()


def timer_state(unit):

    return {
        "enabled": service_state(
            unit, "is-enabled"
        ) == "enabled",

        "active": service_state(
            unit, "is-active"
        ) == "active"
    }


def read_report(name):

    path = BASE / name

    if not path.is_file():
        return {}

    report = json.loads(path.read_text())

    return {
        key: report.get(key)
        for key in (
            "generated_at",
            "component",
            "mode",
            "retention_days",
            "total_before",
            "candidates",
            "rows_deleted",
            "total_after",
            "status"
        )
    }


def atomic_write(path, data):

    stat = path.stat()

    fd, tmp = tempfile.mkstemp(
        prefix=".retention-",
        dir=str(path.parent)
    )

    try:

        with os.fdopen(fd, "w") as stream:

            json.dump(
                data, stream,
                indent=2,
                ensure_ascii=False
            )

            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        os.chown(tmp, stat.st_uid, stat.st_gid)
        os.chmod(tmp, stat.st_mode & 0o777)
        os.replace(tmp, path)

    finally:

        if os.path.exists(tmp):
            os.unlink(tmp)


def main():

    summary = json.loads(PUBLIC.read_text())

    classifier = timer_state(
        "valmis-http-classification.timer"
    )

    retention = timer_state(
        "valmis-privacy-retention.timer"
    )

    http = read_report(
        "http-retention-report.json"
    )

    login = read_report(
        "login-retention-report.json"
    )

    scheduled = (
        retention["active"]
        and retention["enabled"]
    )

    executed = (
        http.get("mode") == "apply"
        and http.get("status") == "ok"
    )

    summary["consolidated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    summary["mode"] = (
        "partial_production"
        if scheduled
        else "simulation"
    )

    summary["automatic_purge_enabled"] = scheduled

    summary["automatic_purge_scope"] = (
        ["http_telemetry_ordinary"]
        if scheduled else []
    )

    summary["classification_scheduler"] = classifier
    summary["retention_scheduler"] = retention

    summary["purge_executed"] = executed

    summary["rows_deleted"] = (
        int(http.get("rows_deleted") or 0)
    )

    summary["latest_purge_reports"] = {
        "http_telemetry": http,
        "login_guard": login
    }

    summary["retention_scope"] = {
        "http_telemetry_ordinary": {
            "days": 7,
            "automatic": scheduled
        },
        "login_guard": {
            "days": 30,
            "automatic": False,
            "manual_purge_validated": (
                login.get("mode") == "apply"
                and login.get("status") == "ok"
            )
        },
        "http_historical": {
            "automatic": False
        },
        "geoip": {
            "automatic": False
        },
        "security_events": {
            "automatic": False
        },
        "confirmed_incidents": {
            "automatic": False
        },
        "unknown_events": {
            "automatic": False
        }
    }

    for row in summary.get("rows", []):

        if row.get("name") == "HTTP Request Inspector":

            row["automatic_purge_enabled"] = scheduled
            row["automatic_purge_scope"] = "ordinary"
            row["last_purge_deleted"] = (
                http.get("rows_deleted", 0)
            )

        elif row.get("name") == "Login Guard":

            row["automatic_purge_enabled"] = False
            row["last_manual_purge_deleted"] = (
                login.get("rows_deleted", 0)
            )

    atomic_write(PUBLIC, summary)

    print(json.dumps({
        "mode": summary["mode"],
        "automatic_purge_enabled": scheduled,
        "automatic_purge_scope":
            summary["automatic_purge_scope"],
        "classification_scheduler": classifier,
        "retention_scheduler": retention,
        "latest_purge_reports":
            summary["latest_purge_reports"],
        "status": "ok"
    }, indent=2))


if __name__ == "__main__":
    main()
