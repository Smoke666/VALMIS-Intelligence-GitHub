import sqlite3
import statistics
import json
import ipaddress

from collections import defaultdict
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS http_context_events (
    ts INTEGER NOT NULL,
    entity TEXT NOT NULL,
    category TEXT NOT NULL,
    rule TEXT NOT NULL,
    priority INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY(ts,entity,category,rule)
);

CREATE INDEX IF NOT EXISTS http_context_ts
ON http_context_events(ts);

CREATE TABLE IF NOT EXISTS http_category_baselines (
    category TEXT PRIMARY KEY,
    samples INTEGER NOT NULL,
    median REAL NOT NULL,
    mad REAL NOT NULL,
    p95 REAL NOT NULL,
    p99 REAL NOT NULL,
    updated_at INTEGER NOT NULL
);
"""

CATEGORIES = {
    "public", "veille", "administration",
    "static", "api", "login_post", "login_get"
}

WINDOW = 1800
DELAY = 600
HISTORY = 14 * 86400
MINIMUM_SAMPLES = 120


def public_ip(value):
    try:
        address = ipaddress.ip_address(value)

        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped

        if address.is_global and not address.is_multicast:
            return str(address)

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


def describe(values):
    if not values:
        return None

    median = statistics.median(values)

    return {
        "samples": len(values),
        "median": median,
        "mad": statistics.median(
            abs(value - median)
            for value in values
        ),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99)
    }


def category_references(http, start):

    grouped = defaultdict(list)

    for category, count in http.execute("""
        SELECT category,COUNT(*)
        FROM http_events
        WHERE ts >= ? AND ts < ?
        GROUP BY category,ts / 60
    """, (start - HISTORY, start)):

        if category in CATEGORIES:
            grouped[category].append(count)

    return {
        category: describe(values)
        for category, values in grouped.items()
    }


def record(db, ts, entity, category,
           rule, priority, detail):

    before = db.total_changes

    db.execute("""
        INSERT OR IGNORE INTO http_context_events
        VALUES (?,?,?,?,?,?,?)
    """, (
        ts,
        entity,
        category,
        rule,
        max(0, min(100, int(priority))),
        "limited",
        json.dumps(
            detail,
            ensure_ascii=True,
            separators=(",", ":")
        )
    ))

    return db.total_changes - before



# VALMIS_CONTEXT_CALIBRATION

def individual_references(http, start):

    grouped = defaultdict(list)

    for category, count in http.execute("""
        SELECT category,COUNT(*)
        FROM http_events
        WHERE ts >= ? AND ts < ?
        GROUP BY category,ts / 60,ip
    """, (start - HISTORY, start)):

        if category in CATEGORIES:
            grouped[category].append(count)

    result = {}

    for category, values in grouped.items():

        stats = describe(values)

        result[category] = {
            "samples": stats["samples"],
            "state": (
                "provisional"
                if stats["samples"] >= MINIMUM_SAMPLES
                else "learning"
            ),
            "median": stats["median"],
            "mad": stats["mad"],
            "p95": stats["p95"],
            "p99": stats["p99"]
        }

    return result


def persistence_summary(db, start, end):

    rows = list(db.execute("""
        SELECT entity,
               COUNT(DISTINCT ts),
               COUNT(DISTINCT category)
        FROM http_context_events
        WHERE ts >= ? AND ts < ?
        GROUP BY entity
    """, (start, end)))

    return {
        "observed_entities": len(rows),
        "repeated_entities": sum(
            1 for row in rows if row[1] > 1
        ),
        "multicategory_entities": sum(
            1 for row in rows if row[2] > 1
        ),
        "maximum_observed_minutes": max(
            (row[1] for row in rows),
            default=0
        )
    }


def analyze(db, http, start, end, replay=False):

    references = category_references(http, start)
    individual = individual_references(http, start)

    if not replay:

        db.execute("DELETE FROM http_category_baselines")

        for category, stats in references.items():

            db.execute("""
                INSERT INTO http_category_baselines
                VALUES (?,?,?,?,?,?,?)
            """, (
                category,
                stats["samples"],
                stats["median"],
                stats["mad"],
                stats["p95"],
                stats["p99"],
                end
            ))

    rows = list(http.execute("""
        SELECT
            (ts / 60) * 60,
            ip,
            category,
            COUNT(*),
            SUM(CASE WHEN status=404
                THEN 1 ELSE 0 END),
            SUM(CASE WHEN status BETWEEN 400 AND 499
                THEN 1 ELSE 0 END),
            SUM(CASE WHEN status BETWEEN 500 AND 599
                THEN 1 ELSE 0 END)
        FROM http_events
        WHERE ts >= ? AND ts < ?
        GROUP BY ts / 60,ip,category
        ORDER BY ts / 60
    """, (start, end)))

    clients = defaultdict(set)
    totals = defaultdict(int)
    inserted = 0

    for ts, address, category, count, missing, e4, e5 in rows:

        ip = public_ip(address)

        if ip is None or category not in CATEGORIES:
            continue

        clients[(ts, category)].add(ip)
        totals[(ts, category)] += count

        # A priority score is not a probability
        # of malicious activity.
        score = 0
        evidence = []

        if count >= 30 and missing / count >= 0.8:
            score += 30
            evidence.append("missing_resource_concentration")

        if e5 >= 5:
            score += 20
            evidence.append("server_error_concentration")

        stats = individual.get(category)

        if stats and stats["state"] == "provisional":

            limit = max(
                20,
                stats["p95"],
                stats["median"] + 8 * 1.4826 * stats["mad"]
            )

            if count > limit:
                score += 20
                evidence.append("category_volume_deviation")

        if category == "login_post" and count >= 5:
            score += 20
            evidence.append("authentication_activity")

        if evidence:

            inserted += record(
                db, ts, ip, category,
                "contextual_activity",
                score,
                {
                    "requests": count,
                    "errors404": missing,
                    "errors4": e4,
                    "errors5": e5,
                    "evidence": evidence,
                    "reference_scope": "individual_category",
                    "historical_replay": replay,
                    "confirmed_attack": False
                }
            )

    return {
        "new_events": inserted,
        "client_category_groups": len(rows),
        "categories": len(references),
        "individual_references": individual,
        "persistence": persistence_summary(db, start, end),
        "maximum_clients_per_category_minute": max(
            (len(value) for value in clients.values()),
            default=0
        ),
        "maximum_category_volume": max(
            totals.values(),
            default=0
        )
    }


def update(db, http, now, retention_days):

    meta = dict(http.execute(
        "SELECT key,value FROM metadata"
    ))

    if meta.get("collector_mode") != "incremental_production":
        return {"state": "deferred_source"}

    scope = json.loads(meta["scope"])

    if scope.get("public_only") is not True:
        raise RuntimeError("Public scope required")

    publication = datetime.fromisoformat(
        meta["published_at"]
    )

    if publication.tzinfo is None:
        raise RuntimeError("Publication timezone missing")

    published = int(publication.timestamp())

    if published > now + 60:
        raise RuntimeError("Publication in future")

    if now - published > 900:
        return {"state": "deferred_stale_source"}

    end = min(now, published) // 60 * 60 - DELAY
    start = end - WINDOW

    result = analyze(db, http, start, end)

    db.execute("""
        DELETE FROM http_context_events
        WHERE ts < ?
    """, (now - retention_days * 86400,))

    result.update({
        "state": "observing",
        "automatic_blocking": False,
        "window_start": start,
        "window_end": end,
        "coverage": "published_active_minutes_only",
        "total_events": db.execute(
            "SELECT COUNT(*) FROM http_context_events"
        ).fetchone()[0]
    })

    return result


def self_test():

    assert public_ip("127.0.0.1") is None
    assert public_ip("10.77.0.101") is None
    assert public_ip("8.8.8.8") == "8.8.8.8"

    assert percentile([0, 100], 0.95) == 95

    stats = describe([2] * 200)

    assert stats["median"] == 2
    assert stats["mad"] == 0

    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA)

    for _ in range(2):

        record(
            db, 1800000000, "synthetic",
            "public", "test", 40,
            {"synthetic": True}
        )

    assert db.execute(
        "SELECT COUNT(*) FROM http_context_events"
    ).fetchone()[0] == 1

    db.close()

    print("HTTP Context tests : OK")


if __name__ == "__main__":
    self_test()
