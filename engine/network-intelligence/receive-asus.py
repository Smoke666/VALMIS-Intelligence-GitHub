import os
import sys
import pwd
import json
import stat
import array
import socket
import struct
import fcntl

APP = "/opt/valmis-network-intelligence"
SOCKET = "/run/valmis-network-intelligence-reader.sock"

def main():

    account = pwd.getpwnam("valmis-network")

    if os.getuid() != account.pw_uid:
        raise PermissionError("Compte de service incorrect")

    with open("/proc/self/status") as status:

        for line in status:

            if line.startswith((
                "CapEff:",
                "CapPrm:",
                "CapInh:",
                "CapAmb:"
            )):
                print(line.rstrip(), flush=True)

                if int(line.split(":")[1].strip(), 16) != 0:
                    raise PermissionError("Capacite residuelle")

    fds = []
    payload = bytearray()

    try:

        with socket.socket(
            socket.AF_UNIX,
            socket.SOCK_STREAM
        ) as connection:

            connection.settimeout(30)
            connection.connect(SOCKET)

            credentials = connection.getsockopt(
                socket.SOL_SOCKET,
                socket.SO_PEERCRED,
                struct.calcsize("3i")
            )

            _, peer_uid, _ = struct.unpack("3i", credentials)

            if peer_uid != 0:
                raise PermissionError("Lecteur non autorise")

            itemsize = array.array("i").itemsize

            while True:

                data, ancillary, flags, _ = connection.recvmsg(
                    65536,
                    socket.CMSG_SPACE(32 * itemsize),
                    socket.MSG_CMSG_CLOEXEC
                )

                for level, kind, value in ancillary:

                    if (
                        level == socket.SOL_SOCKET
                        and kind == socket.SCM_RIGHTS
                    ):
                        received = array.array("i")

                        received.frombytes(
                            value[:len(value) -
                                  len(value) % itemsize]
                        )

                        fds.extend(received)

                if flags & (
                    socket.MSG_CTRUNC | socket.MSG_TRUNC
                ):
                    raise RuntimeError("Transmission tronquee")

                if not data:
                    break

                payload.extend(data)

                if len(payload) > 65536 or len(fds) > 32:
                    raise RuntimeError("Limite de reception depassee")

        sources = json.loads(payload)

        if not isinstance(sources, list):
            raise RuntimeError("Inventaire invalide")

        if len(sources) != len(fds) or not fds:
            raise RuntimeError("Nombre de descripteurs incorrect")

        for source, fd in zip(sources, fds):

            info = os.fstat(fd)

            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_ino != source["inode"]
                or info.st_dev != source["device"]
            ):
                raise RuntimeError("Identite du fichier invalide")

            if (
                fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
            ) != os.O_RDONLY:
                raise PermissionError("Descripteur non lecture seule")

            source["fd"] = fd

            os.set_inheritable(fd, True)

        print(
            "OK : sources recues :",
            len(sources),
            "| UID :", os.getuid(),
            flush=True
        )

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
                "HOME": account.pw_dir,
                "LANG": "C.UTF-8",
                "PYTHONUNBUFFERED": "1"
            }
        )

    finally:
        for fd in fds:
            os.close(fd)

if __name__ == "__main__":
    main()
