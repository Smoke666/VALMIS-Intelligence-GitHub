import json
import statistics
import ipaddress

from collections import defaultdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS transfer_behavior_baselines (
    metric TEXT NOT NULL,
    window_minutes INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    median REAL NOT NULL,
    mad REAL NOT NULL,
    p95 REAL NOT NULL,
    p99 REAL NOT NULL,
    maximum REAL NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(metric,window_minutes)
);

CREATE TABLE IF NOT EXISTS transfer_behavior_observations (
    ts INTEGER NOT NULL,
    window_minutes INTEGER NOT NULL,
    rule TEXT NOT NULL,
    measured REAL NOT NULL,
    reference_limit REAL NOT NULL,
    confidence TEXT NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY(ts,window_minutes,rule)
);

CREATE INDEX IF NOT EXISTS transfer_behavior_ts
ON transfer_behavior_observations(ts);
"""

WINDOWS = (1, 5, 15, 60)

METRICS = (
    "ingress_tx_bytes",
    "egress_tx_bytes",
    "total_tx_bytes"
)

FLOOR_BYTES = 65536


def percentile(values, fraction):

    values = sorted(values)

    if not values:
        return 0.0

    pos = (len(values) - 1) * fraction
    lo = int(pos)
    hi = min(lo + 1, len(values) - 1)

    return values[lo] + (
        values[hi] - values[lo]
    ) * (pos - lo)


def describe(values):

    values = list(values)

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
        "p99": percentile(values, 0.99),
        "maximum": max(values)
    }


def reference_limit(stats, minutes):

    return max(
        FLOOR_BYTES * minutes,
        stats["p99"],
        stats["median"] + 8 * 1.4826 * stats["mad"]
    )


def public_ip(value):

    try:

        ip = ipaddress.ip_address(value)

        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                ip = ip.ipv4_mapped

        return ip.is_global and not ip.is_multicast

    except ValueError:
        return False


def qualified_minutes(db, behavior, start, end, coverage):

    qualified = {
        row[0]
        for row in behavior.execute("""
            SELECT ts
            FROM network_minutes
            WHERE ts >= ? AND ts < ?
              AND coverage >= ?
        """, (start, end, coverage))
    }

    result = {}

    for ts, ingress, egress, rx, intervals in db.execute("""
        SELECT ts,
               ingress_tx_bytes,
               egress_tx_bytes,
               rx_bytes,
               intervals
        FROM transfer_minutes
        WHERE ts >= ? AND ts < ?
    """, (start, end)):

        # Require both a qualified network minute
        # and observed transfer intervals.
        if ts not in qualified or intervals < 1:
            continue

        result[ts] = (
            ingress,
            egress,
            ingress + egress,
            rx
        )

    return result


def complete_window(minutes, start, end):

    expected = list(range(start, end, 60))

    if not expected:
        return None

    if any(ts not in minutes for ts in expected):
        return None

    return [
        sum(minutes[ts][index] for ts in expected)
        for index in range(4)
    ]


def historical_windows(minutes, start, end, duration):

    seconds = duration * 60
    cursor = ((start + seconds - 1) // seconds) * seconds

    result = []

    while cursor + seconds <= end:

        values = complete_window(
            minutes,
            cursor,
            cursor + seconds
        )

        if values is not None:
            result.append(values)

        cursor += seconds

    return result


def record(db, ts, duration, rule, measured, limit):

    cursor = db.execute("""
        INSERT OR IGNORE INTO transfer_behavior_observations
        VALUES (?,?,?,?,?,?,?)
    """, (
        ts,
        duration,
        rule,
        measured,
        limit,
        "limited",
        json.dumps({
            "confirmed_exfiltration": False,
            "coverage": "sampled_partial",
            "automatic_blocking": False,
            "classification": "volume_anomaly"
        }, separators=(",", ":"))
    ))

    return max(0, cursor.rowcount)


def window_context(db, start, end):

    destinations = list(db.execute("""
        SELECT remote_ip,
               direction,
               SUM(tx_bytes),
               SUM(rx_bytes),
               COUNT(DISTINCT ts)
        FROM destination_minutes
        WHERE ts >= ? AND ts < ?
        GROUP BY remote_ip,direction
    """, (start, end)))

    destinations = [
        row for row in destinations
        if public_ip(row[0])
    ]

    tx = sum(row[2] for row in destinations)
    rx = sum(row[3] for row in destinations)

    positive = [
        row for row in destinations
        if row[2] > 0
    ]

    largest = max(
        (row[2] for row in positive),
        default=0
    )

    processes = list(db.execute("""
        SELECT process_name,
               confidence,
               direction,
               SUM(tx_bytes),
               COUNT(DISTINCT ts)
        FROM process_minutes
        WHERE ts >= ? AND ts < ?
        GROUP BY process_name,confidence,direction
    """, (start, end)))

    stable = sum(
        row[3] for row in processes
        if row[1] == "stable"
    )

    probable = sum(
        row[3] for row in processes
        if row[1] == "probable"
    )

    previous = {
        row[0]
        for row in db.execute("""
            SELECT DISTINCT remote_ip
            FROM destination_minutes
            WHERE ts >= ? AND ts < ?
              AND tx_bytes > 0
        """, (start - 7 * 86400, start))
    }

    current = {
        row[0]
        for row in positive
    }

    return {
        "tx_bytes": tx,
        "rx_bytes": rx,
        "tx_rx_ratio": (
            round(tx / rx, 3)
            if rx > 0 else None
        ),
        "destinations": len(current),
        "new_to_retained_history": len(
            current - previous
        ),
        "largest_destination_share": (
            round(largest / tx, 4)
            if tx else None
        ),
        "maximum_destination_active_minutes": max(
            (row[4] for row in positive),
            default=0
        ),
        "maximum_process_active_minutes": max(
            (row[4] for row in processes if row[3] > 0),
            default=0
        ),
        "stable_tx_bytes": stable,
        "probable_tx_bytes": probable,
        "stable_attribution_percent": (
            round(stable * 100 / tx, 2)
            if tx else None
        ),
        "context_only": True
    }


def update(db, behavior, now, config):

    db.executescript(SCHEMA)

    # Keep a delay for late samples and
    # Behavioral Engine publication.
    end = now // 60 * 60 - 120

    historical_end = end - 3600
    historical_start = historical_end - 7 * 86400

    minutes = qualified_minutes(
        db,
        behavior,
        historical_start,
        end,
        config["minimum_coverage"]
    )

    historical = sorted(
        ts for ts in minutes
        if ts < historical_end
    )

    history_hours = (
        (historical[-1] - historical[0] + 60) / 3600
        if historical else 0
    )

    mature = (
        len(historical) >= config["minimum_baseline_samples"]
        and history_hours >= config["warmup_hours"]
    )

    windows = {}
    inserted = 0

    with db:

        db.execute(
            "DELETE FROM transfer_behavior_baselines"
        )

        for duration in WINDOWS:

            start = end - duration * 60

            current = complete_window(
                minutes, start, end
            )

            history = historical_windows(
                minutes,
                historical_start,
                historical_end,
                duration
            )

            minimum_windows = max(
                20,
                config["minimum_baseline_samples"]
                // duration
            )

            ready = (
                mature
                and len(history) >= minimum_windows
                and current is not None
            )

            references = {}

            for index, metric in enumerate(METRICS):

                stats = describe(
                    row[index] for row in history
                )

                if stats is None:
                    continue

                limit = reference_limit(
                    stats, duration
                )

                references[metric] = {
                    **stats,
                    "reference_limit": limit
                }

                db.execute("""
                    INSERT INTO transfer_behavior_baselines
                    VALUES (?,?,?,?,?,?,?,?,?)
                """, (
                    metric,
                    duration,
                    stats["samples"],
                    stats["median"],
                    stats["mad"],
                    stats["p95"],
                    stats["p99"],
                    stats["maximum"],
                    now
                ))

                # Only evaluate the aggregate TX rule.
                # Directional references remain available
                # as context without duplicate alerts.
                if (
                    ready
                    and metric == "total_tx_bytes"
                    and current[index] > limit
                ):

                    inserted += record(
                        db,
                        end,
                        duration,
                        "unusual_outbound_volume",
                        current[index],
                        limit
                    )

            windows[str(duration)] = {
                "complete_qualified_window": (
                    current is not None
                ),
                "historical_windows": len(history),
                "minimum_historical_windows": minimum_windows,
                "reference_state": (
                    "provisional" if ready else "learning"
                ),
                "references": references,
                "context": window_context(
                    db, start, end
                )
            }

        db.execute("""
            DELETE FROM transfer_behavior_observations
            WHERE ts < ?
        """, (
            now - config["retention_days"] * 86400,
        ))

    return {
        "state": "observing",
        "automatic_blocking": False,
        "learning_state": (
            "provisional_baseline"
            if mature else "learning"
        ),
        "qualified_transfer_minutes": len(historical),
        "history_hours": round(history_hours, 3),
        "minimum_samples": config[
            "minimum_baseline_samples"
        ],
        "analysis_end": end,
        "windows": windows,
        "new_observations": inserted,
        "live_detection": any(
            item["reference_state"] == "provisional"
            for item in windows.values()
        ),
        "confirmed_exfiltration": False
    }


def self_test():

    assert describe([5] * 200)["median"] == 5
    assert describe([5] * 200)["mad"] == 0

    assert not public_ip("10.77.0.101")
    assert public_ip("8.8.8.8")

    minutes = {
        60: (100, 200, 300, 50),
        120: (200, 300, 500, 60)
    }

    assert complete_window(
        minutes, 60, 180
    ) == [300, 500, 800, 110]

    assert complete_window(
        minutes, 60, 240
    ) is None

    stats = describe([10] * 200)

    assert reference_limit(
        stats, 1
    ) == FLOOR_BYTES

    print("Transfer Behavioral tests : OK")


if __name__ == "__main__":
    self_test()
