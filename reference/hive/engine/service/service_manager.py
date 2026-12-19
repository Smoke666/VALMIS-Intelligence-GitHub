#!/bin/python3

import argparse
import fcntl
import json
import logging
import os
import subprocess
import sys
import time

from pathlib import Path
from logging.handlers import RotatingFileHandler

BASE = Path("/volume1/hive-web-maintenance/intelligence")
PRIVATE = Path("/volume1/hive-web-private/intelligence")
STATE = PRIVATE / "service"

ACCOUNTING = Path(
    "/proc/sys/net/netfilter/nf_conntrack_acct"
)

SERVICES = {
    # VALMIS_POLICY_EXPIRATION_SERVICE
    "policy_expiration": {
        "script": BASE / "policy/expiration_manager.py",
        "status": PRIVATE / "policy/expiration-status.json"
    },

    "network": {
        "script": BASE / "network/network_engine.py",
        "status": PRIVATE / "network/engine-status.json"
    },
    "scheduler": {
        "script": BASE / "scheduler/intelligence_scheduler.py",
        "status": PRIVATE / "scheduler/status.json"
    }
}

COLLECTORS = {
    "physical": BASE / "network/network_collector.py",
    "internet": BASE / "network/internet_collector.py"
}

logger = logging.getLogger("valmis.service")
logger.setLevel(logging.INFO)

handler = RotatingFileHandler(
    STATE / "service.log",
    maxBytes=1024 * 1024,
    backupCount=2
)

handler.setFormatter(logging.Formatter(
    "%(asctime)s %(levelname)s %(message)s"
))

logger.addHandler(handler)


def find_processes(script):
    matches = []

    for proc in Path("/proc").iterdir():

        if not proc.name.isdigit():
            continue

        try:
            if proc.stat().st_uid != 0:
                continue

            raw = (proc / "cmdline").read_bytes()
            args = raw.split(b"\0")

            if len(args) < 2:
                continue

            executable = Path(
                os.fsdecode(args[0])
            ).name

            if not executable.startswith("python"):
                continue

            if os.fsdecode(args[1]) != str(script):
                continue

            matches.append(int(proc.name))

        except (OSError, ValueError):
            continue

    return sorted(matches)


def read_status(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def start_service(name, script):
    process = subprocess.Popen(
        ["/bin/python3", str(script)],
        cwd=str(script.parent),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True
    )

    time.sleep(3)

    if process.poll() is not None:
        raise RuntimeError(
            name + " : demarrage echoue"
        )

    logger.info(
        "%s demarre : PID %s",
        name, process.pid
    )

    return process.pid


def publish(data):
    temporary = STATE / "status.json.tmp"

    temporary.write_text(
        json.dumps(data, indent=2) + "\n"
    )

    os.chmod(temporary, 0o600)
    os.replace(temporary, STATE / "status.json")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["ensure", "status"]
    )

    args = parser.parse_args()
    os.umask(0o077)

    if os.geteuid() != 0:
        raise SystemExit("Execution root requise")

    with (STATE / "manager.lock").open("a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            print("Service Manager deja actif")
            return 0

        result = {
            "updated_at": int(time.time()),
            "action": args.action,
            "accounting": None,
            "services": {},
            "errors": []
        }

        try:
            accounting = ACCOUNTING.read_text().strip()

            if accounting != "1" and args.action == "ensure":
                ACCOUNTING.write_text("1\n")
                logger.info("Conntrack accounting restaure")

            result["accounting"] = (
                ACCOUNTING.read_text().strip() == "1"
            )

        except OSError as exc:
            result["errors"].append(str(exc))

        for name, service in SERVICES.items():

            pids = find_processes(service["script"])

            entry = {
                "pids": pids,
                "state": "unknown",
                "action": "none"
            }

            try:
                if len(pids) > 1:
                    raise RuntimeError(
                        "Instances multiples detectees"
                    )

                if len(pids) == 1:
                    entry["state"] = "running"

                elif args.action == "status":
                    entry["state"] = "stopped"

                else:
                    if name == "network":

                        orphaned = {
                            key: find_processes(path)
                            for key, path in COLLECTORS.items()
                        }

                        if any(orphaned.values()):
                            raise RuntimeError(
                                "Collecteurs orphelins : "
                                "intervention requise"
                            )

                        if not result["accounting"]:
                            raise RuntimeError(
                                "Accounting indisponible"
                            )

                    pid = start_service(
                        name,
                        service["script"]
                    )

                    entry["pids"] = [pid]
                    entry["state"] = "running"
                    entry["action"] = "started"

                entry["reported_status"] = read_status(
                    service["status"]
                )

            except Exception as exc:
                entry["state"] = "error"
                entry["error"] = str(exc)

                result["errors"].append(
                    name + ": " + str(exc)
                )

                logger.error(
                    "%s : %s", name, exc
                )

            result["services"][name] = entry

        result["updated_at"] = int(time.time())

        publish(result)

        print(json.dumps(result, indent=2))

        return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
