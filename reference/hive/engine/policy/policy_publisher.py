#!/bin/python3

import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import subprocess
import time

import policy_sync as sync

BASE = sync.BASE
STATE = sync.STATE
MAP = sync.MAP
RULE = sync.RULE

STATUS = STATE / "publisher-status.json"
RECOVERY = STATE / "emergency-stop"

BACKUPS = pathlib.Path(
    "/volume1/hive-web-private/backups"
)


def execute(command):
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30
    )

    if result.returncode:
        raise RuntimeError(result.stdout)

    return result.stdout


def check_sites():
    results = {}

    for host in (
        "valmis.example",
        "www.valmis.example",
        "secondary.example",
        "www.secondary.example"
    ):
        code = execute([
            "curl",
            "-sS",
            "--max-time", "10",
            "--resolve",
            host + ":443:10.77.0.101",
            "-o", "/dev/null",
            "-w", "%{http_code}",
            "https://" + host + "/"
        ]).strip()

        results[host] = code

        if code != "200":
            raise RuntimeError(
                host + " HTTP " + code
            )

    return results


def write_status(result):
    sync.atomic_write(
        STATUS,
        json.dumps(result, indent=2) + "\n"
    )


def publish():
    if RECOVERY.exists():
        raise RuntimeError(
            "Arret d'urgence actif"
        )

    if not RULE.is_file():
        raise RuntimeError(
            "Regle Nginx absente : publication interdite"
        )

    config = json.loads(sync.CONFIG.read_text())

    if config.get("automatic_banning") is not False:
        raise RuntimeError(
            "Bannissement automatique interdit"
        )


    enabled = config.get("enforcement") is True

    if enabled and (
        config.get("nginx_reload_enabled") is not True
        or config.get("client_identity_verified") is not True
        or config.get("mode") != "manual"
    ):
        raise RuntimeError("Manual enforcement not authorized")

    result = sync.synchronize()

    if not enabled and result["candidate_bans"]:
        raise RuntimeError("Observation mode: publication refused")

    candidate = sync.CANDIDATE.read_text()

    if hashlib.sha256(candidate.encode()).hexdigest() != result["candidate_sha256"]:
        raise RuntimeError("Candidate integrity failure")

    candidate = candidate.replace(
        "# Generated candidate - not deployed",
        "# Validated manual policy table"
    )

    original = MAP.read_text()

    if candidate == original and STATUS.is_file():
        previous = json.loads(STATUS.read_text())

        if (
            previous.get("state") == "healthy"
            and previous.get("configuration_sha256")
                == hashlib.sha256(candidate.encode()).hexdigest()
            and previous.get("enforcement_enabled") == enabled
        ):
            previous["checked_at"] = sync.utc()
            previous["configuration_changed"] = False
            previous["nginx_reload_requested"] = False
            write_status(previous)
            return previous

    execute(["nginx", "-t"])

    before = check_sites()

    backup = BACKUPS / (
        "policy-publication-" +
        datetime.datetime.now().strftime(
            "%Y%m%d-%H%M%S-%f"
        )
    )

    backup.mkdir(mode=0o700)

    sync.atomic_write(
        backup / "nginx-map.original",
        original
    )

    changed = candidate != original

    try:
        if changed:
            sync.atomic_write(MAP, candidate)
            os.chmod(MAP, 0o640)

            execute(["nginx", "-t"])
            execute(["nginx", "-s", "reload"])

            time.sleep(3)

        after = check_sites()

    except Exception:
        if changed:
            sync.atomic_write(MAP, original)
            os.chmod(MAP, 0o640)

            execute(["nginx", "-t"])
            execute(["nginx", "-s", "reload"])

        raise

    status = {
        "state": "healthy",
        "mode": "manual" if enabled else "observation",
        "published_at": sync.utc(),
        "active_bans": result["candidate_bans"],
        "automatic_banning": False,
        "enforcement_enabled": enabled,
        "configuration_changed": changed,
        "nginx_reload_requested": changed,
        "configuration_sha256": hashlib.sha256(
            candidate.encode()
        ).hexdigest(),
        "sites_before": before,
        "sites_after": after,
        "backup": str(backup)
    }

    write_status(status)

    return status


def main():
    if os.geteuid() != 0:
        raise SystemExit("Execution root requise")

    with open(STATE / "engine.lock", "a+") as lock:
        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        print(json.dumps(publish(), indent=2))


if __name__ == "__main__":
    main()
