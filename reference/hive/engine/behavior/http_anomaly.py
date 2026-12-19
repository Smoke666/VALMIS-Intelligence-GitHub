import sqlite3
import statistics
import ipaddress
import json

from datetime import datetime, timezone


METRICS = (
    "requests",
    "errors4",
    "errors5",
    "login_post"
)

# Conservative initial observation floors.
# These are not firewall rules.
FLOORS = {
    "requests": 100,
    "errors4": 50,
    "errors5": 5,
    "login_post": 5
}

WINDOW_SECONDS = 1800
PUBLICATION_DELAY = 600
MINIMUM_SAMPLES = 240


def public_ip(value):

    try:
        ip = ipaddress.ip_address(value)

        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped

        if ip.is_global and not ip.is_multicast:
            return str(ip)

    except (ValueError, TypeError):
        pass

    return None


def percentile(values, fraction):

    values = sorted(values)

    if not values:
        return 0.0

    position = (len(values) - 1) * fraction

    lower = int(position)
    upper = min(lower + 1, len(values) - 1)

    return (
        values[lower]
        + (values[upper] - values[lower])
        * (position - lower)
    )


def reference(values, floor):

    if len(values) < MINIMUM_SAMPLES:
        return None

    median = statistics.median(values)

    mad = statistics.median(
        abs(value - median)
        for value in values
    )

    return max(
        floor,
        percentile(values, 0.99),
        median + 8 * 1.4826 * mad
    )


def record(db, ts, rule, entity,
           severity, measured, limit, detail):

    before = db.total_changes

    db.execute("""
        INSERT OR IGNORE INTO observations (
            ts,source,rule,entity,
            severity,confidence,
            measured,threshold,detail
        )
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (
        ts,
        "http",
        rule,
        entity,
        severity,
        "limited",
        measured,
        limit,
        json.dumps(
            detail,
            ensure_ascii=True,
            separators=(",", ":")
        )
    ))

    return db.total_changes - before


def metadata(http):

    return dict(http.execute("""
        SELECT key,value FROM metadata
    """))


def minute_rows(http, start, end):

    return list(http.execute("""
        SELECT
            (ts / 60) * 60,
            COUNT(*),
            SUM(CASE WHEN status BETWEEN
                400 AND 499 THEN 1 ELSE 0 END),
            SUM(CASE WHEN status BETWEEN
                500 AND 599 THEN 1 ELSE 0 END),
            SUM(CASE WHEN category='login_post'
                THEN 1 ELSE 0 END)
        FROM http_events
        WHERE ts >= ? AND ts < ?
        GROUP BY ts / 60
        ORDER BY ts / 60
    """, (start, end)))


def update(db, http, now):

    meta = metadata(http)

    if meta.get("collector_mode") != \
            "incremental_production":

        return {
            "state": "deferred_source",
            "live_detection": False,
            "automatic_blocking": False
        }

    scope = json.loads(meta["scope"])

    if scope.get("public_only") is not True:
        raise RuntimeError("Public HTTP scope required")

    published = datetime.fromisoformat(
        meta["published_at"]
    )

    if published.tzinfo is None:
        raise RuntimeError("Publication timezone missing")

    publication_ts = int(published.timestamp())

    if publication_ts > now + 60:
        raise RuntimeError("HTTP publication in future")

    publication_age = max(0, now - publication_ts)

    if publication_age > 900:

        return {
            "state": "deferred_stale_source",
            "publication_age": publication_age,
            "live_detection": False,
            "automatic_blocking": False
        }

    # Analyze complete, delayed windows.
    end = min(now, publication_ts)
    end = end // 60 * 60 - PUBLICATION_DELAY

    start = end - WINDOW_SECONDS

    # Keep the reference strictly before the
    # entire observation window.
    historical = minute_rows(
        http,
        start - 14 * 86400,
        start
    )

    limits = {}

    for index, metric in enumerate(METRICS, 1):

        limits[metric] = reference(
            [row[index] for row in historical],
            FLOORS[metric]
        )

    current = minute_rows(http, start, end)

    inserted = 0

    for row in current:

        ts = row[0]

        for index, metric in enumerate(METRICS, 1):

            limit = limits[metric]

            if limit is None:
                continue

            measured = row[index]

            if measured <= limit:
                continue

            severity = (
                "high"
                if metric == "errors5"
                else "medium"
            )

            inserted += record(
                db,
                ts,
                "global_" + metric + "_anomaly",
                "all_public_http",
                severity,
                measured,
                limit,
                {
                    "metric": metric,
                    "reference_samples": len(historical),
                    "reference_type": "active_minutes",
                    "classification": "statistical_observation",
                    "confirmed_attack": False
                }
            )

    # Aggregate observations by public client IP.
    # No raw query strings, credentials or payloads.
    clients = list(http.execute("""
        SELECT
            (ts / 60) * 60,
            ip,
            COUNT(*),
            SUM(CASE WHEN status BETWEEN
                400 AND 499 THEN 1 ELSE 0 END),
            SUM(CASE WHEN status=404
                THEN 1 ELSE 0 END),
            SUM(CASE WHEN category='login_post'
                THEN 1 ELSE 0 END)
        FROM http_events
        WHERE ts >= ? AND ts < ?
        GROUP BY ts / 60,ip
    """, (start, end)))

    # Use the historical population distribution
    # rather than treating every client as identical.
    historical_clients = [
        row[0]
        for row in http.execute("""
            SELECT COUNT(*)
            FROM http_events
            WHERE ts >= ? AND ts < ?
            GROUP BY ts / 60,ip
        """, (
            start - 14 * 86400,
            start
        ))
    ]

    client_limit = reference(
        historical_clients, 100
    )

    for ts, address, count, errors, missing, logins \
            in clients:

        ip = public_ip(address)

        if ip is None:
            continue

        if client_limit is not None \
                and count > client_limit:

            inserted += record(
                db, ts,
                "client_request_concentration",
                ip, "medium",
                count, client_limit,
                {
                    "classification": "volume_observation",
                    "confirmed_attack": False
                }
            )

        if count >= 30 and missing >= 25 \
                and missing / count >= 0.8:

            inserted += record(
                db, ts,
                "client_missing_resource_concentration",
                ip, "medium",
                missing, 25,
                {
                    "requests": count,
                    "missing_ratio": round(
                        missing / count, 3
                    ),
                    "confirmed_attack": False
                }
            )

        if logins >= 5:

            inserted += record(
                db, ts,
                "client_authentication_activity",
                ip, "medium",
                logins, 5,
                {
                    "classification": "authentication_activity",
                    "authentication_failure_verified": False,
                    "confirmed_attack": False
                }
            )

    return {
        "state": "observing",
        "live_detection": True,
        "automatic_blocking": False,
        "publication_age": publication_age,
        "window_start": start,
        "window_end": end,
        "window_seconds": WINDOW_SECONDS,
        "publication_delay": PUBLICATION_DELAY,
        "historical_active_minutes": len(historical),
        "analyzed_active_minutes": len(current),
        "client_minute_groups": len(clients),
        "new_observations": inserted,
        "reference_limits": limits,
        "client_reference_limit": client_limit,
        "temporal_detection": False,
        "coverage": "published_active_minutes_only"
    }


def self_test():

    assert public_ip("127.0.0.1") is None
    assert public_ip("10.77.0.101") is None
    assert public_ip("224.0.0.1") is None
    assert public_ip("8.8.8.8") == "8.8.8.8"

    assert reference([2] * 100, 100) is None
    assert reference([2] * 300, 100) == 100
    assert percentile([0, 100], 0.95) == 95

    db = sqlite3.connect(":memory:")

    db.execute("""
        CREATE TABLE observations (
            id INTEGER PRIMARY KEY,
            ts INTEGER NOT NULL,
            source TEXT NOT NULL,
            rule TEXT NOT NULL,
            entity TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            measured REAL,
            threshold REAL,
            detail TEXT NOT NULL,
            UNIQUE(ts,source,rule,entity)
        )
    """)

    for _ in range(2):

        record(
            db, 1800000000,
            "synthetic",
            "test",
            "medium",
            200, 100,
            {"synthetic": True}
        )

    assert db.execute("""
        SELECT COUNT(*) FROM observations
    """).fetchone()[0] == 1

    db.close()

    print("HTTP Anomaly tests : OK")


if __name__ == "__main__":
    self_test()
