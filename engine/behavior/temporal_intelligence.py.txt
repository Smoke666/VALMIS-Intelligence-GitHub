import sqlite3
import statistics

from collections import defaultdict
from datetime import datetime, timezone


SCHEMA = """
CREATE TABLE IF NOT EXISTS temporal_baselines (
    source TEXT NOT NULL,
    metric TEXT NOT NULL,
    period TEXT NOT NULL,
    slot INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    distinct_days INTEGER NOT NULL,
    distinct_weeks INTEGER NOT NULL,
    median REAL NOT NULL,
    mad REAL NOT NULL,
    p95 REAL NOT NULL,
    p99 REAL NOT NULL,
    maximum REAL NOT NULL,
    maturity TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(source,metric,period,slot)
);

CREATE INDEX IF NOT EXISTS temporal_maturity
ON temporal_baselines(source,maturity);
"""

RULES = {
    "hour": (7, 240, 7, 0),
    "weekday": (14, 480, 2, 2),
    "weekhour": (28, 120, 4, 4)
}


def percentile(values, fraction):

    values = sorted(values)

    if not values:
        return 0.0

    position = (len(values) - 1) * fraction

    lower = int(position)
    upper = min(lower + 1, len(values) - 1)

    weight = position - lower

    return (
        values[lower] * (1 - weight)
        + values[upper] * weight
    )


def describe(values):

    median = statistics.median(values)

    return (
        len(values),
        median,
        statistics.median(
            abs(value - median)
            for value in values
        ),
        percentile(values, 0.95),
        percentile(values, 0.99),
        max(values)
    )


def slots(ts):

    dt = datetime.fromtimestamp(
        ts, timezone.utc
    )

    return (
        ("hour", dt.hour),
        ("weekday", dt.weekday()),
        ("weekhour", dt.weekday() * 24 + dt.hour)
    )


def maturity(period, samples, days, weeks,
             history_days):

    history, minimum, min_days, min_weeks = (
        RULES[period]
    )

    if (
        history_days >= history
        and samples >= minimum
        and days >= min_days
        and weeks >= min_weeks
    ):
        return "provisional"

    return "learning"


def build(db, source, rows, metrics, now):

    buckets = defaultdict(list)

    db.execute(
        "DELETE FROM temporal_baselines WHERE source=?",
        (source,)
    )

    if not rows:
        return

    history_days = (
        max(row[0] for row in rows)
        - min(row[0] for row in rows)
    ) / 86400

    for row in rows:

        ts = row[0]

        for period, slot in slots(ts):

            for index, metric in metrics:

                value = row[index]

                if value is not None:

                    buckets[
                        (metric, period, slot)
                    ].append((ts, value))

    for (metric, period, slot), values in buckets.items():

        days = len({
            ts // 86400
            for ts, value in values
        })

        weeks = len({
            (ts + 3 * 86400) // 604800
            for ts, value in values
        })

        stats = describe([
            value for ts, value in values
        ])

        state = maturity(
            period,
            stats[0],
            days,
            weeks,
            history_days
        )

        db.execute("""
            INSERT INTO temporal_baselines
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            source,
            metric,
            period,
            slot,
            stats[0],
            days,
            weeks,
            stats[1],
            stats[2],
            stats[3],
            stats[4],
            stats[5],
            state,
            now
        ))


def summary(db, now):

    row = db.execute("""
        SELECT value
        FROM behavior_metadata
        WHERE key='temporal_updated_at'
    """).fetchone()

    updated = int(row[0]) if row else 0

    references = []

    for row in db.execute("""
        SELECT source,period,COUNT(*),
               SUM(
                   CASE WHEN maturity='provisional'
                   THEN 1 ELSE 0 END
               )
        FROM temporal_baselines
        GROUP BY source,period
        ORDER BY source,period
    """):

        references.append({
            "source": row[0],
            "period": row[1],
            "references": row[2],
            "provisional": row[3]
        })

    return {
        "state": "learning",
        "timezone": "UTC",
        "refresh_interval": 900,
        "updated_at": updated,
        "age_seconds": (
            now - updated if updated else None
        ),
        "live_detection": False,
        "references": references
    }


def update(db, minutes, http_rows, now, config):

    current = summary(db, now)
    previous = current["updated_at"]

    if previous and now < previous:
        raise RuntimeError("Temporal clock regression")

    if (
        previous
        and now - previous < 900
        and current["references"]
    ):
        return current

    end = now // 60 * 60 - 120

    qualified = [
        tuple(row)
        for row in minutes
        if row[0] < end
        and row[1] >= config["minimum_coverage"]
    ]

    build(
        db,
        "network",
        qualified,
        (
            (2, "rx_bytes"),
            (3, "tx_bytes"),
            (4, "egress_tx_bytes")
        ),
        now
    )

    normalized_http = [
        (row[0] * 60,) + tuple(row[1:])
        for row in http_rows
    ]

    build(
        db,
        "http_active_minutes",
        normalized_http,
        (
            (1, "requests"),
            (2, "errors4"),
            (3, "errors5"),
            (4, "login_post")
        ),
        now
    )

    db.execute("""
        INSERT OR REPLACE INTO behavior_metadata
        VALUES ('temporal_updated_at',?)
    """, (str(now),))

    return summary(db, now)


def self_test():

    monday = int(datetime(
        2026, 12, 7, 14, 30,
        tzinfo=timezone.utc
    ).timestamp())

    assert dict(slots(monday)) == {
        "hour": 14,
        "weekday": 0,
        "weekhour": 14
    }

    assert percentile([0, 100], 0.95) == 95

    assert maturity(
        "hour", 300, 7, 2, 8
    ) == "provisional"

    assert maturity(
        "hour", 300, 2, 1, 8
    ) == "learning"

    assert maturity(
        "weekhour", 200, 4, 4, 29
    ) == "provisional"

    assert maturity(
        "weekhour", 200, 4, 4, 21
    ) == "learning"

    db = sqlite3.connect(":memory:")

    db.executescript("""
        CREATE TABLE behavior_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    """ + SCHEMA)

    rows = [
        (monday + i * 60, 100)
        for i in range(10)
    ]

    for _ in range(2):

        build(
            db,
            "synthetic",
            rows,
            ((1, "volume"),),
            monday + 600
        )

    result = db.execute("""
        SELECT samples,median,mad,maturity
        FROM temporal_baselines
        WHERE period='hour'
    """).fetchone()

    assert result == (
        10, 100.0, 0.0, "learning"
    )

    assert db.execute("""
        SELECT COUNT(*)
        FROM temporal_baselines
    """).fetchone()[0] == 3

    db.close()

    print("Temporal Intelligence tests : OK")


if __name__ == "__main__":
    self_test()
