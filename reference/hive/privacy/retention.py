#!/usr/bin/env python3

import sqlite3
import json
import os
import time
import tempfile

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path("/volume1/hive-web-runtime/valmis")
ENGINE = Path(
    "/volume1/valmis-private/maintenance/privacy-retention"
)

STATUS = ROOT / "intelligence/privacy/status.json"
REPORT = ENGINE / "retention-report.json"

NOW = int(time.time())

def iso(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(
        ts, timezone.utc
    ).isoformat()

def open_readonly(path):

    if not path.is_file():
        raise FileNotFoundError(str(path))

    conn = sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro",
        uri=True,
        timeout=5
    )

    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA busy_timeout=5000")

    return conn

def scalar(conn, sql, params=()):

    return conn.execute(
        sql, params
    ).fetchone()[0]

def atomic_json(path, data):

    fd, tmp = tempfile.mkstemp(
        prefix=".retention-",
        dir=str(path.parent)
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:

            json.dump(
                data, f,
                indent=2,
                ensure_ascii=False
            )

            f.write("\n")
            f.flush()
            os.fsync(f.fileno())

        os.chmod(tmp, 0o600)
        os.replace(tmp, str(path))

    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

print("=== CHARGEMENT DE LA POLITIQUE ===")

with STATUS.open(encoding="utf-8") as f:
    status = json.load(f)

retention = status["retention"]

keys = [
    "http_detailed_days",
    "http_normalized_days",
    "geoip_days",
    "security_events_days",
    "confirmed_incidents_days",
    "expired_ip_policies_days"
]

policy = {}

for key in keys:

    value = retention[key]

    if type(value) is not int or not 1 <= value <= 3650:
        raise ValueError(
            "Parametre invalide : " + key
        )

    policy[key] = value

    print(key, "=", value)

policy["login_guard_days"] = 30

report = {
    "engine": "VALMIS Privacy Retention Engine",
    "generated_at": iso(NOW),
    "mode": "simulation",
    "database_write_enabled": False,
    "automatic_purge_enabled": False,
    "policy": policy,
    "proposed_rules": ["login_guard_days"],
    "checks": {},
    "errors": [],
    "pending": [
        "security_event_classification",
        "confirmed_incident_classification",
        "expired_ip_policy_retention",
        "geoip_unknown_observations_review",
        "postgresql_soc_retention",
        "backup_retention",
        "legal_review"
    ]
}

def measure(conn, table, column, days):

    cutoff = NOW - days * 86400

    total, oldest, newest = conn.execute(
        "SELECT COUNT(*), MIN({0}), MAX({0}) "
        "FROM {1}".format(column, table)
    ).fetchone()

    invalid = scalar(
        conn,
        "SELECT COUNT(*) FROM {0} "
        "WHERE {1} IS NULL "
        "OR typeof({1}) NOT IN ('integer','real') "
        "OR {1} <= 0 OR {1} > ?".format(
            table, column
        ),
        (NOW,)
    )

    if invalid:

        return {
            "total": total,
            "invalid_timestamps": invalid,
            "older_than_threshold": None,
            "status": "review_required"
        }

    expired = scalar(
        conn,
        "SELECT COUNT(*) FROM {0} "
        "WHERE {1} < ?".format(table, column),
        (cutoff,)
    )

    return {
        "total": total,
        "oldest": iso(oldest),
        "newest": iso(newest),
        "retention_days": days,
        "cutoff": iso(cutoff),
        "older_than_threshold": expired,
        "invalid_timestamps": invalid,
        "status": "review_required" if expired else "ok"
    }

def execute_check(name, path, callback):

    print("\n===", name, "===")

    conn = None

    try:

        conn = open_readonly(path)
        conn.execute("BEGIN")

        result = callback(conn)

        report["checks"][name] = result

        print(json.dumps(
            result,
            indent=2,
            ensure_ascii=False
        ))

    except Exception as exc:

        report["errors"].append({
            "check": name,
            "error": str(exc)
        })

        print("[ERREUR]", str(exc))

    finally:

        if conn is not None:
            conn.close()

def check_http(conn):

    normalized = measure(
        conn,
        "http_events",
        "ts",
        policy["http_normalized_days"]
    )

    cutoff = (
        NOW - policy["http_detailed_days"] * 86400
    )

    detailed_total = scalar(
        conn,
        "SELECT COUNT(*) FROM http_inspection"
    )

    detailed_expired = scalar(
        conn,
        "SELECT COUNT(*) "
        "FROM http_inspection AS i "
        "JOIN http_events AS e ON e.id=i.event_id "
        "WHERE typeof(e.ts) IN ('integer','real') "
        "AND e.ts > 0 AND e.ts < ?",
        (cutoff,)
    )

    orphans = scalar(
        conn,
        "SELECT COUNT(*) FROM http_inspection AS i "
        "LEFT JOIN http_events AS e "
        "ON e.id=i.event_id "
        "WHERE e.id IS NULL"
    )

    return {
        "normalized": normalized,
        "detailed": {
            "total": detailed_total,
            "retention_days": policy[
                "http_detailed_days"
            ],
            "older_than_threshold": detailed_expired,
            "orphan_rows": orphans,
            "status": "review_required"
                if detailed_expired or orphans
                or normalized["invalid_timestamps"]
                else "ok"
        },
        "note": (
            "Age-based counts only. "
            "Incident preservation must be defined "
            "before any deletion."
        )
    }


def check_geoip(conn):

    # VALMIS_GEOIP_LAST_SEEN

    days = policy["geoip_days"]
    cutoff = NOW - days * 86400

    total = scalar(
        conn,
        "SELECT COUNT(*) FROM ip_geolocation"
    )

    known = scalar(
        conn,
        "SELECT COUNT(*) FROM ip_geolocation "
        "WHERE typeof(first_seen)='integer' "
        "AND typeof(last_seen)='integer' "
        "AND first_seen > 0 "
        "AND first_seen <= last_seen "
        "AND last_seen <= ?",
        (NOW,)
    )

    unknown = scalar(
        conn,
        "SELECT COUNT(*) FROM ip_geolocation "
        "WHERE first_seen IS NULL "
        "AND last_seen IS NULL"
    )

    invalid = total - known - unknown

    expired = scalar(
        conn,
        "SELECT COUNT(*) FROM ip_geolocation "
        "WHERE typeof(first_seen)='integer' "
        "AND typeof(last_seen)='integer' "
        "AND first_seen > 0 "
        "AND first_seen <= last_seen "
        "AND last_seen < ?",
        (cutoff,)
    )

    return {
        "total": total,
        "known_observations": known,
        "unknown_observations": unknown,
        "invalid_timestamps": invalid,
        "retention_days": days,
        "cutoff": iso(cutoff),
        "older_than_threshold": expired,
        "timestamp_basis": "last_seen",
        "status": "review_required"
            if expired or unknown or invalid
            else "ok",
        "note": (
            "Age-based simulation only. "
            "Unknown dates are excluded. "
            "Incident preservation must be reviewed."
        )
    }

def check_login(conn):

    cutoff = NOW - policy["login_guard_days"] * 86400

    result = measure(
        conn,
        "login_attempts",
        "updated_at",
        policy["login_guard_days"]
    )

    active = scalar(
        conn,
        "SELECT COUNT(*) FROM login_attempts "
        "WHERE blocked_until > ?",
        (NOW,)
    )

    candidates = scalar(
        conn,
        "SELECT COUNT(*) FROM login_attempts "
        "WHERE typeof(updated_at) IN ('integer','real') "
        "AND updated_at > 0 AND updated_at < ? "
        "AND blocked_until <= ?",
        (cutoff, NOW)
    )

    result["active_blocks"] = active
    result["old_inactive_candidates"] = candidates
    result["rule_status"] = "proposed"

    return result

def check_requests(conn):

    return {
        "total": scalar(
            conn,
            "SELECT COUNT(*) FROM requests"
        ),
        "confirmed": scalar(
            conn,
            "SELECT COUNT(*) FROM requests "
            "WHERE confirmed=1"
        ),
        "status": "review_required",
        "note": (
            "Policy expiration cannot be inferred "
            "from request creation time alone."
        )
    }

execute_check(
    "http",
    ROOT / "intelligence/state/intelligence.sqlite",
    check_http
)

execute_check(
    "geoip",
    ROOT / "intelligence/cache/geoip/geoip.sqlite",
    check_geoip
)

execute_check(
    "login_guard",
    ROOT / "state/login-guard/attempts.sqlite",
    check_login
)

execute_check(
    "defense_requests",
    ROOT / "intelligence/policy/requests/requests.sqlite",
    check_requests
)


# VALMIS_TELEMETRY_RETENTION

def check_telemetry(conn):
    row = conn.execute(
        "SELECT value FROM metadata "
        "WHERE key='retention_days'"
    ).fetchone()

    if not row:
        raise RuntimeError("Retention telemetry absente")

    days = int(row[0])

    if days != 7:
        raise RuntimeError("Retention telemetry inattendue")

    result = measure(
        conn, "http_details", "ts", days
    )

    result["storage_limit"] = 100000
    result["capacity_percent"] = round(
        result["total"] / 100000 * 100, 2
    )
    result["automatic_purge_enabled"] = False
    result["deletion_authorized"] = False
    result["note"] = (
        "Simulation. Investigation preservation "
        "must be implemented before deletion."
    )

    return result

execute_check(
    "http_telemetry",
    Path("/volume1/valmis-defense-proxy/data/http-details.sqlite"),
    check_telemetry
)

report["summary"] = {
    "checks_completed": len(report["checks"]),
    "checks_failed": len(report["errors"]),
    "rows_deleted": 0,
    "purge_executed": False
}

atomic_json(REPORT, report)

print("\n=== RAPPORT FINAL ===")

print(json.dumps(
    report["summary"],
    indent=2
))

print("Rapport :", REPORT)
print("Aucune donnee SQLite modifiee.")

if report["errors"]:
    raise SystemExit(2)

