#!/usr/bin/env python3

import argparse
import fcntl
import json
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import time

from pathlib import Path
from logging.handlers import RotatingFileHandler
from datetime import datetime, timezone

BASE = Path(
    "/volume1/hive-web-maintenance/intelligence"
)

STATE = Path(
    "/volume1/hive-web-private/intelligence/scheduler"
)

LIVE = Path(
    "/volume1/hive-web-runtime/valmis/"
    "intelligence/state/intelligence.sqlite"
)

sys.path.insert(0, str(BASE))

import http_incremental as engine
import http_publish as publisher

CONFIG = Path(
    (STATE / "config-path").read_text().strip()
)

STATUS = STATE / "status.json"

STOP = False

logger = logging.getLogger("valmis.scheduler")
logger.setLevel(logging.INFO)

handler = RotatingFileHandler(
    STATE / "logs/scheduler.log",
    maxBytes=1024 * 1024,
    backupCount=3
)

handler.setFormatter(logging.Formatter(
    "%(asctime)s %(levelname)s %(message)s"
))

logger.addHandler(handler)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def stop_handler(signum, frame):
    global STOP
    STOP = True


signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)


def configuration():
    data = json.loads(CONFIG.read_text())

    for key, minimum, maximum in (
        ("http_interval", 60, 86400),
        ("geoip_interval", 300, 86400),
        ("process_interval", 30, 3600),
        ("network_interval", 30, 3600),
        ("behavior_interval", 60, 3600),
        ("cpu_threshold", 5, 100),
        ("memory_threshold", 5, 100)
    ):
        value = data[key]

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not minimum <= value <= maximum
        ):
            raise RuntimeError(
                "Configuration invalide : " + key
            )

    return data


def cpu_counters():
    with open("/proc/stat") as stream:
        values = list(map(
            int, stream.readline().split()[1:9]
        ))

    return sum(values), values[3] + values[4]


def resources():
    total_a, idle_a = cpu_counters()

    time.sleep(1)

    total_b, idle_b = cpu_counters()

    total = total_b - total_a
    idle = idle_b - idle_a

    cpu = (
        100 * (1 - idle / total)
        if total > 0 else 0
    )

    memory = {}

    with open("/proc/meminfo") as stream:
        for line in stream:
            key, value = line.split(":", 1)
            memory[key] = int(value.split()[0])

    total_memory = memory["MemTotal"]

    available = memory.get(
        "MemAvailable",
        memory["MemFree"]
    )

    used = 100 * (
        1 - available / total_memory
    )

    return {
        "cpu_percent": round(cpu, 2),
        "memory_percent": round(used, 2),
        "memory_available_mib": round(
            available / 1024
        )
    }


def snapshot(path):
    # VALMIS_CLASSIFICATION_PUBLICATION
    import hashlib
    import json

    db = sqlite3.connect(
        "file:" + str(path) + "?mode=ro",
        uri=True,
        timeout=5
    )

    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")

        meta = dict(db.execute(
            "SELECT key,value FROM metadata"
        ))

        count, maximum_id, latest = db.execute("""
            SELECT COUNT(*),
                   COALESCE(MAX(id),0),
                   COALESCE(MAX(ts),0)
            FROM http_events
        """).fetchone()

        def fingerprint(table, order):
            exists = db.execute(
                "SELECT 1 FROM sqlite_master "
                "WHERE type='table' AND name=?",
                (table,)
            ).fetchone()

            if not exists:
                return None, None

            digest = hashlib.sha256()
            rows = 0

            for row in db.execute(
                "SELECT * FROM " + table +
                " ORDER BY " + order
            ):
                digest.update(json.dumps(
                    row,
                    ensure_ascii=False,
                    separators=(",", ":")
                ).encode("utf-8"))

                digest.update(b"\\n")
                rows += 1

            return rows, digest.hexdigest()

        inspections, inspection_hash = fingerprint(
            "http_inspection", "event_id"
        )

        classifications, classification_hash = fingerprint(
            "http_event_classification", "event_id"
        )

        registry_count, registry_hash = fingerprint(
            "http_inspection_retention", "event_id"
        )

        return {
            "retention_registry_count": registry_count,
            "retention_registry_hash": registry_hash,
            "events": count,
            "max_id": maximum_id,
            "latest_event": latest,
            "scope": meta.get("scope"),
            "published_at": meta.get("published_at"),
            "collector_mode": meta.get("collector_mode"),
            "retention_mode": meta.get("retention_mode"),
            "classification_schema":
                meta.get("classification_schema"),
            "inspections": inspections,
            "inspection_hash": inspection_hash,
            "classifications": classifications,
            "classification_hash": classification_hash
        }

    finally:
        db.close()


def http_job():
    days, excluded = engine.configuration()

    scope = json.dumps({
        "public_only": True,
        "excluded_public_ips": sorted(excluded),
        "retention_days": days
    }, sort_keys=True)

    engine.legacy.CUTOFF = (
        int(time.time()) - days * 86400
    )

    legacy_lock_path = (
        LIVE.parent / ".collector.lock"
    )

    with legacy_lock_path.open("a") as legacy_lock:

        fcntl.flock(
            legacy_lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        with (
            engine.ROOT / "candidate.lock"
        ).open("a") as lock:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

            engine.incremental(
                days,
                excluded,
                scope
            )

            candidate = snapshot(engine.DB)
            production = snapshot(LIVE)

            fields = (
                "events",
                "max_id",
                "latest_event",
                "scope",
                "retention_mode",
                "classification_schema",
                "inspections",
                "inspection_hash",
                "classifications",
                "classification_hash",
                "retention_registry_count",
                "retention_registry_hash"
            )

            changed = any(
                candidate[key] != production[key]
                for key in fields
            )

            if (
                production["collector_mode"]
                != "incremental_production"
            ):
                changed = True

            if not changed:
                return {
                    "result": "unchanged",
                    "events": candidate["events"],
                    "published": False
                }

            publisher.verify_history(
                days,
                excluded
            )

            publisher.publish(excluded)

            return {
                "result": "published",
                "events": candidate["events"],
                "published": True
            }


def geoip_job():
    result = subprocess.run(
        [
            str(BASE / "venv/bin/python"),
            str(BASE / "enrich_geoip.py")
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=180,
        check=False
    )

    if result.returncode:
        raise RuntimeError(
            "GeoIP exit code "
            + str(result.returncode)
        )

    logger.info("GeoIP actualise")

    return {
        "result": "updated"
    }



# VALMIS_PROCESS_INTEGRATION

def process_job():
    result = subprocess.run(
        [
            "/bin/python3",
            str(BASE / "process/process_collector.py")
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False
    )

    if result.returncode:
        raise RuntimeError(
            "Process Collector exit code "
            + str(result.returncode)
        )

    payload = json.loads(
        result.stdout.decode("utf-8")
    )

    state = payload.get("state")

    if state == "deferred":
        return {
            "result": "deferred",
            "collector_state": state,
            "reason": payload.get("reason")
        }

    if state != "healthy":
        raise RuntimeError(
            "Etat Process Collector inattendu"
        )

    return {
        "result": "collected",
        "collector_state": state,
        "sockets": payload["sockets"],
        "attributed": payload["attributed"],
        "unattributed": payload["unattributed"],
        "established": payload["established"],
        "established_attributed":
            payload["established_attributed"],
        "attribution_percent":
            payload["attribution_percent"],
        "established_attribution_percent":
            payload["established_attribution_percent"],
        "shared_sockets": payload["shared_sockets"],
        "collector_duration_seconds":
            payload["duration_seconds"],
        "sample_timestamp": payload["updated_at"]
    }



# VALMIS_NETWORK_PUBLISHER_INTEGRATION

def network_job():
    result = subprocess.run(
        [
            "/bin/python3",
            str(BASE / "network/network_publisher.py")
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False
    )

    if result.returncode:
        raise RuntimeError(
            "Network Publisher exit code "
            + str(result.returncode)
        )

    payload = json.loads(
        result.stdout.decode("utf-8")
    )

    if payload.get("state") != "healthy":
        raise RuntimeError(
            "Etat Network Publisher inattendu"
        )

    return {
        "result": "published",
        "generated_at": payload["generated_at"],
        "publication_seconds":
            payload["publication_seconds"]
    }



# VALMIS_BEHAVIOR_INTEGRATION

def behavior_job():
    result = subprocess.run(
        [
            "/bin/python3",
            str(BASE / "behavior/behavior_engine.py"),
            "--once"
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False
    )

    if result.returncode:
        raise RuntimeError(
            "Behavioral Engine exit code "
            + str(result.returncode)
        )

    payload = json.loads(
        result.stdout.decode("utf-8")
    )

    state = payload.get("state")

    if state == "deferred_overload":
        return {
            "result": "deferred",
            "engine_state": state
        }

    if state != "healthy":
        raise RuntimeError(
            "Etat Behavioral Engine inattendu"
        )

    if (
        payload.get("mode") != "observation"
        or payload.get("automatic_blocking") is not False
    ):
        raise RuntimeError(
            "Configuration Behavioral non autorisee"
        )

    network = payload["network"]

    return {
        "result": "analyzed",
        "engine_state": state,
        "mode": payload["mode"],
        "automatic_blocking": False,
        "learning_state": network["state"],
        "qualified_minutes":
            network["qualified_minutes"],
        "history_hours":
            network["history_hours"],
        "minimum_samples":
            network["minimum_samples"],
        "observations":
            payload["observations"],
        "analysis_timestamp":
            payload["updated_at"],
        "analysis_duration_seconds":
            payload["duration_seconds"]
    }


def write_status(status):
    temporary = STATE / "status.json.tmp"

    temporary.write_text(json.dumps(
        status,
        indent=2,
        ensure_ascii=False
    ) + "\n")

    os.chmod(temporary, 0o600)
    os.replace(temporary, STATUS)


def run_job(name, function, status):
    job = status["jobs"][name]

    started = time.monotonic()

    job["state"] = "running"
    job["last_attempt"] = now_iso()

    write_status(status)

    try:
        result = function()

        job.update(result)

        if result.get("result") == "deferred":
            job["state"] = "deferred_overload"
            logger.info("%s : collecte differee", name)
            return

        job["state"] = "healthy"
        job["last_success"] = now_iso()
        job["consecutive_errors"] = 0
        job["error"] = None

        logger.info(
            "%s : %s",
            name,
            result.get("result")
        )

    except Exception as exc:
        job["state"] = "error"

        job["consecutive_errors"] = (
            job.get("consecutive_errors", 0) + 1
        )

        job["error"] = str(exc)[:500]

        logger.error(
            "%s : %s",
            name,
            str(exc)[:500]
        )

    finally:
        job["duration_seconds"] = round(
            time.monotonic() - started, 3
        )

        write_status(status)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--once",
        action="store_true"
    )

    args = parser.parse_args()

    with (STATE / "scheduler.lock").open("a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            raise SystemExit(
                "Scheduler deja actif"
            )

        status = {
            "pid": os.getpid(),
            "started_at": now_iso(),
            "state": "running",
            "scope": "public_remote_ip_only",
            "jobs": {
                "http": {
                    "state": "pending"
                },
                "geoip": {
                    "state": "pending"
                },
                "process": {
                    "state": "pending"
                },
                "network": {
                    "state": "pending"
                },
                "behavior": {
                    "state": "pending"
                }
            }
        }

        last_attempt = {
            "http": None,
            "geoip": None,
            "process": None,
            "network": None,
            "behavior": None
        }

        functions = {
            "http": http_job,
            "geoip": geoip_job,
            "process": process_job,
            "network": network_job,
            "behavior": behavior_job
        }

        logger.info("Scheduler demarre")

        try:
            while not STOP:

                status["updated_at"] = now_iso()

                try:
                    config = configuration()

                    status["configuration_error"] = None

                except Exception as exc:
                    status["configuration_error"] = (
                        str(exc)[:500]
                    )

                    write_status(status)

                    if args.once:
                        raise

                    time.sleep(10)
                    continue

                usage = resources()

                status["resources"] = usage

                status["profile"] = config["profile"]

                status["intervals"] = {
                    "http": config["http_interval"],
                    "geoip": config["geoip_interval"],
                    "process": config["process_interval"],
                    "network": config["network_interval"],
                    "behavior": config["behavior_interval"]
                }

                overloaded = bool(
                    config.get(
                        "adaptive_performance",
                        True
                    )
                    and (
                        usage["cpu_percent"]
                        >= config["cpu_threshold"]
                        or usage["memory_percent"]
                        >= config["memory_threshold"]
                    )
                )

                status["overloaded"] = overloaded

                for name, function in functions.items():

                    if STOP:
                        break

                    interval = config[
                        name + "_interval"
                    ]

                    previous = last_attempt[name]

                    due = (
                        previous is None
                        or time.monotonic() - previous
                        >= interval
                    )

                    if not due:
                        continue

                    if overloaded:
                        status["jobs"][name]["state"] = (
                            "deferred_overload"
                        )
                        continue

                    last_attempt[name] = (
                        time.monotonic()
                    )

                    run_job(
                        name,
                        function,
                        status
                    )

                try:
                    production = snapshot(LIVE)

                    status["production"] = production

                    status["latest_event_age_seconds"] = (
                        max(
                            0,
                            int(time.time())
                            - production["latest_event"]
                        )
                    )

                except Exception as exc:
                    status["production_error"] = (
                        str(exc)[:500]
                    )

                status["updated_at"] = now_iso()

                write_status(status)

                if args.once:
                    failed = any(
                        job["state"] != "healthy"
                        for job in status["jobs"].values()
                    )

                    return 1 if failed else 0

                for _ in range(10):
                    if STOP:
                        break
                    time.sleep(1)

        finally:
            status["state"] = "stopped"
            status["updated_at"] = now_iso()

            write_status(status)

            logger.info("Scheduler arrete")

    return 0


if __name__ == "__main__":
    sys.exit(main())
