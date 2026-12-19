"""Privileged entrypoint: open only the fixed ASUS log files, then drop privileges."""
import json
import os
import pwd
import re
import stat
import subprocess
import sys

APP = "/opt/valmis-network-intelligence"
DIRECTORY = "/var/log/remote"
PATTERN = re.compile(r"asus-router\.log(?:\.([1-7])(?:\.gz)?)?")

def main():
    directory = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    sources, fds, seen = [], [], set()
    try:
        names = []
        for name in os.listdir(directory):
            match = PATTERN.fullmatch(name)
            if match:
                names.append((int(match.group(1) or 0), name))
        for rank, name in sorted(names, reverse=True):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory)
            except FileNotFoundError:
                print("Rotation pendant inventaire :", name, flush=True)
                continue
            info = os.fstat(fd)
            identity = (info.st_dev, info.st_ino)
            if not stat.S_ISREG(info.st_mode):
                os.close(fd)
                raise RuntimeError("Source non reguliere : " + name)
            if identity in seen:
                os.close(fd)
                continue
            seen.add(identity)
            fds.append(fd)
            sources.append(dict(name=name, fd=fd, size=info.st_size,
                                mtime=int(info.st_mtime), device=info.st_dev,
                                inode=info.st_ino, compressed=name.endswith(".gz"),
                                active=rank == 0))
        if not sources:
            raise RuntimeError("Aucun journal ASUS accessible")
        user = pwd.getpwnam("valmis-network")

        # VALMIS_DIRECT_DROP

        def show_security(label):

            print(label, flush=True)

            with open("/proc/self/status") as status:
                for line in status:
                    if line.startswith((
                        "Uid:",
                        "Gid:",
                        "Groups:",
                        "CapInh:",
                        "CapPrm:",
                        "CapEff:",
                        "CapBnd:",
                        "CapAmb:",
                        "NoNewPrivs:",
                        "Seccomp:"
                    )):
                        print(line.rstrip(), flush=True)

            for name in ("uid_map", "gid_map", "setgroups"):
                try:
                    with open("/proc/self/" + name) as f:
                        print(name + ":", f.read().strip(), flush=True)
                except OSError:
                    pass

        show_security("=== AVANT ABANDON DES PRIVILEGES ===")

        os.chdir(APP)

        for fd in fds:
            os.set_inheritable(fd, True)

        try:
            print("ETAPE : suppression des groupes", flush=True)

            if os.getgroups():
                os.setgroups([])

            print("OK : groupes supplementaires supprimes",
                  flush=True)

            print("ETAPE : changement GID", flush=True)

            os.setresgid(
                user.pw_gid,
                user.pw_gid,
                user.pw_gid
            )

            print("OK : GID", os.getresgid(), flush=True)

            print("ETAPE : changement UID", flush=True)

            os.setresuid(
                user.pw_uid,
                user.pw_uid,
                user.pw_uid
            )

            print("OK : UID", os.getresuid(), flush=True)

        except PermissionError as exc:

            print("ERREUR ABANDON PRIVILEGES :", exc,
                  flush=True)

            show_security("=== ETAT APRES ECHEC ===")

            raise

        assert os.getresuid() == (user.pw_uid,) * 3
        assert os.getresgid() == (user.pw_gid,) * 3
        assert not os.getgroups()

        security = {}

        with open("/proc/self/status") as status:
            for line in status:
                if ":" in line:
                    key, value = line.split(":", 1)
                    security[key] = value.strip()

        for key in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
            if int(security.get(key, "0"), 16) != 0:
                raise RuntimeError(
                    "Capacites residuelles : " + key
                )

        show_security("=== APRES ABANDON DES PRIVILEGES ===")

        print("OK : execution sans privilege root", flush=True)

        os.execve(
            sys.executable,
            [
                sys.executable,
                "-I",
                "-B",
                APP + "/collect-network.py",
                json.dumps(sources)
            ],
            {
                "PATH": "/usr/bin:/bin",
                "HOME": user.pw_dir,
                "LANG": "C.UTF-8",
                "PYTHONUNBUFFERED": "1"
            }
        )
    finally:
        os.close(directory)
        for fd in fds:
            os.close(fd)

if __name__ == "__main__":
    sys.exit(main())
