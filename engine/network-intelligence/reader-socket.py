import os
import re
import pwd
import sys
import stat
import json
import array
import socket
import struct

DIRECTORY = "/var/log/remote"

ALLOWED = re.compile(
    r"asus-router\.log(?:\.([1-7])(?:\.gz)?)?"
)

def main():

    account = pwd.getpwnam("valmis-network")
    syslog_uid = pwd.getpwnam("syslog").pw_uid

    fds = []
    sources = []
    seen = set()

    with socket.socket(fileno=0) as connection:

        connection.settimeout(10)

        credentials = connection.getsockopt(
            socket.SOL_SOCKET,
            socket.SO_PEERCRED,
            struct.calcsize("3i")
        )

        pid, uid, gid = struct.unpack("3i", credentials)

        if uid != account.pw_uid:
            raise PermissionError("Client non autorise")

        directory = os.open(
            DIRECTORY,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )

        try:

            names = []

            for name in os.listdir(directory):

                match = ALLOWED.fullmatch(name)

                if match:
                    names.append(
                        (int(match.group(1) or 0), name)
                    )

            for rank, name in sorted(names, reverse=True):

                try:
                    fd = os.open(
                        name,
                        os.O_RDONLY |
                        os.O_NOFOLLOW |
                        os.O_NONBLOCK,
                        dir_fd=directory
                    )

                except FileNotFoundError:
                    continue

                info = os.fstat(fd)

                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid not in (0, syslog_uid)
                    or info.st_nlink != 1
                ):
                    os.close(fd)
                    raise PermissionError(
                        "Source non autorisee : " + name
                    )

                identity = (info.st_dev, info.st_ino)

                if identity in seen:
                    os.close(fd)
                    continue

                seen.add(identity)
                fds.append(fd)

                sources.append({
                    "name": name,
                    "size": info.st_size,
                    "mtime": int(info.st_mtime),
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "compressed": name.endswith(".gz"),
                    "active": rank == 0
                })

            if not sources:
                raise RuntimeError("Aucune source ASUS disponible")

            payload = json.dumps(sources).encode("utf-8")

            rights = array.array("i", fds)

            sent = connection.sendmsg(
                [payload],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        rights
                    )
                ]
            )

            if sent <= 0:
                raise RuntimeError("Transmission echouee")

            if sent < len(payload):
                connection.sendall(payload[sent:])

            print(
                "OK : descripteurs transmis :",
                len(fds),
                "| UID destinataire :", uid,
                flush=True
            )

        finally:
            os.close(directory)

            for fd in fds:
                os.close(fd)

if __name__ == "__main__":
    main()
