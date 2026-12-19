import os
import stat
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

BIND = os.environ["VALMIS_BIND"]
PORT = int(os.environ["VALMIS_PORT"])

ALLOWED = {
    BIND,
    os.environ["VALMIS_HIVE"]
}

SOURCE = "/var/lib/valmis-threatmap-outbox/public.json"

class Server(HTTPServer):

    def verify_request(self, request, address):
        return address[0] in ALLOWED

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(3)
        return connection, address

class Handler(BaseHTTPRequestHandler):

    server_version = "VALMIS"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, data, body=True):

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )
        self.send_header(
            "Content-Length", str(len(data))
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()

        if body:
            self.wfile.write(data)

    def serve(self, body=True):

        if self.path != "/api/threatmap/public":

            self.send_json(
                404,
                b'{"error":"Not found"}',
                body
            )
            return

        try:

            fd = os.open(
                SOURCE,
                os.O_RDONLY | os.O_NOFOLLOW
            )

            with os.fdopen(fd, "rb") as file:

                info = os.fstat(file.fileno())

                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("Fichier invalide")

                if not 0 <= time.time() - info.st_mtime <= 900:
                    raise ValueError("Export perime")

                data = file.read(131073)

                if not data or len(data) > 131072:
                    raise ValueError("Export invalide")

        except (OSError, ValueError):

            self.send_json(
                503,
                b'{"error":"Data unavailable"}',
                body
            )
            return

        self.send_json(200, data, body)

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        self.serve(False)

if __name__ == "__main__":

    print(f"VALMIS HTTP : {BIND}:{PORT}", flush=True)

    Server((BIND, PORT), Handler).serve_forever()
