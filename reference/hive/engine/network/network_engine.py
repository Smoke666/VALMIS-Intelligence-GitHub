#!/bin/python3

import fcntl
import json
import os
import signal
import subprocess
import sys
import time

from pathlib import Path

BASE = Path(
    "/volume1/hive-web-maintenance/"
    "intelligence/network"
)

ROOT = Path(
    "/volume1/hive-web-private/"
    "intelligence/network"
)

LOGS = ROOT / "logs"
STATUS = ROOT / "engine-status.json"

MAX_LOG_SIZE = 5 * 1024 * 1024
CHECK_INTERVAL = 5

STOP = False

SERVICES = {
    "physical": {
        "script": "network_collector.py",
        "status": "status.json",
        "max_age": 90
    },
    "internet": {
        "script": "internet_collector.py",
        "status": "internet-status.json",
        "max_age": 90
    }
}

def stop_handler(signum, frame):
    global STOP
    STOP = True

signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)

def publish(data):
    temp = ROOT / "engine-status.json.tmp"

    temp.write_text(
        json.dumps(data, indent=2)
    )

    os.chmod(temp, 0o600)
    os.replace(temp, STATUS)

def accounting_enabled():
    try:
        return Path(
            "/proc/sys/net/netfilter/"
            "nf_conntrack_acct"
        ).read_text().strip() == "1"
    except OSError:
        return False

def rotate(name):
    path = LOGS / (name + ".log")

    if (
        path.exists()
        and path.stat().st_size >= MAX_LOG_SIZE
    ):
        old = LOGS / (name + ".log.1")

        if old.exists():
            old.unlink()

        os.replace(path, old)

def start_service(name, config):

    rotate(name)

    log = (
        LOGS / (name + ".log")
    ).open("ab")

    try:
        process = subprocess.Popen(
            [
                sys.executable,
                str(BASE / config["script"])
            ],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            close_fds=True
        )
    finally:
        log.close()

    return process

def stop_service(process):

    if process.poll() is not None:
        return

    process.terminate()

    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)

def freshness(config):
    try:
        data = json.loads(
            (ROOT / config["status"]).read_text()
        )

        return max(
            0,
            int(time.time()) - int(
                data["updated_at"]
            )
        )

    except (
        OSError, ValueError,
        KeyError, TypeError
    ):
        return None

def main():

    LOGS.mkdir(mode=0o700, exist_ok=True)

    with (ROOT / "engine.lock").open("a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            print("Engine deja actif")
            return

        children = {}
        started = {}
        retries = {}
        retry_after = {}

        start_time = int(time.time())

        try:
            while not STOP:

                now = time.time()
                states = {}

                for name, config in SERVICES.items():

                    proc = children.get(name)

                    if (
                        name == "internet"
                        and not accounting_enabled()
                    ):
                        if proc:
                            stop_service(proc)
                            children.pop(name, None)

                        states[name] = {
                            "state": "accounting_disabled"
                        }
                        continue

                    age = freshness(config)

                    if proc and proc.poll() is None:

                        stale = (
                            now - started[name]
                            > config["max_age"]
                            and (
                                age is None
                                or age > config["max_age"]
                            )
                        )

                        log_path = LOGS / (name + ".log")

                        oversized = (
                            log_path.exists()
                            and log_path.stat().st_size
                            >= MAX_LOG_SIZE
                        )

                        if stale or oversized:
                            stop_service(proc)

                    if proc is None or proc.poll() is not None:

                        if now < retry_after.get(name, 0):
                            states[name] = {
                                "state": "restart_wait"
                            }
                            continue

                        proc = start_service(name, config)

                        children[name] = proc
                        started[name] = now

                        retries[name] = (
                            retries.get(name, 0) + 1
                        )

                        retry_after[name] = now + 30

                    states[name] = {
                        "state": (
                            "running"
                            if proc.poll() is None
                            else "exited"
                        ),
                        "pid": proc.pid,
                        "last_sample_age_seconds": age,
                        "starts": retries.get(name, 0)
                    }

                publish({
                    "updated_at": int(now),
                    "started_at": start_time,
                    "engine_pid": os.getpid(),
                    "accounting_enabled": accounting_enabled(),
                    "scope": "public_remote_ip_only",
                    "services": states,
                    "payload_capture": False
                })

                time.sleep(CHECK_INTERVAL)

        finally:
            for process in children.values():
                stop_service(process)

            publish({
                "updated_at": int(time.time()),
                "state": "stopped"
            })

if __name__ == "__main__":
    main()
