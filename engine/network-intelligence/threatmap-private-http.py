#!/usr/bin/env python3

import hashlib
import hmac
import json
import re
import ssl
import time

from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

HOST = "192.0.2.25"
PORT = 8097

CLIENTS = {
    "192.0.2.101",
    "192.0.2.25",
}

ROOT = Path("/etc/valmis-threatmap-private")
SNAPSHOT = Path("/var/lib/valmis-threatmap-private/private.json")
TOKEN_HASH = (ROOT / "token.sha256").read_text().strip()

def select_rows(rows, action):
    result = []

    for row in rows:
        item = dict(row)

        if action == "ACCEPT":
            item["drop"] = 0

        elif action == "DROP":
            item["accept"] = 0

        item["total"] = item["accept"] + item["drop"]

        if item["total"] > 0:
            result.append(item)

    return result

class Handler(BaseHTTPRequestHandler):

    server_version = "VALMIS-Private"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, data):
        body = json.dumps(
            data,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()

        if self.command != "HEAD":
            self.wfile.write(body)

        self.close_connection = True

    def authorized(self):
        if self.client_address[0] not in CLIENTS:
            return False

        value = self.headers.get("Authorization", "")

        if not re.fullmatch(r"Bearer [0-9a-f]{64}", value):
            return False

        digest = hashlib.sha256(
            value[7:].encode()
        ).hexdigest()

        return hmac.compare_digest(digest, TOKEN_HASH)

    def do_GET(self):
        if not self.authorized():
            self.send_json(401, {"error": "Unauthorized"})
            return

        try:
            url = urlsplit(self.path)

            routes = {
                "/api/health",
                "/api/summary",
                "/api/sources",
                "/api/ports",
            }

            if url.path not in routes:
                self.send_json(404, {"error": "Unknown route"})
                return

            values = parse_qs(
                url.query,
                max_num_fields=4,
                keep_blank_values=True,
            )

            if any(len(v) != 1 for v in values.values()):
                raise ValueError("Invalid parameters")

            if set(values) - {
                "period", "action", "limit", "min_events"
            }:
                raise ValueError("Unknown parameters")

            def param(name, default):
                return values.get(name, [default])[0]

            period = param("period", "24h")
            action = param("action", "ALL")

            if period not in ("24h", "7d", "30d", "all"):
                raise ValueError("Invalid period")

            if action not in ("ALL", "ACCEPT", "DROP"):
                raise ValueError("Invalid action")

            limit = int(param("limit", "500"))
            minimum = int(param("min_events", "1"))

            if not 1 <= limit <= 1000:
                raise ValueError("Invalid limit")

            if not 1 <= minimum <= 1000000:
                raise ValueError("Invalid minimum")

            if SNAPSHOT.stat().st_size > 128 * 1024 * 1024:
                raise RuntimeError("Snapshot too large")

            with SNAPSHOT.open(encoding="utf-8") as handle:
                snapshot = json.load(handle)

            now = time.time()
            age = now - snapshot["generated_epoch"]
            event_age = now - snapshot["last_event_epoch"]

            if not -60 <= age <= 900:
                raise RuntimeError("Stale export")

            if not -60 <= event_age <= 1800:
                raise RuntimeError("Stale telemetry")

            if url.path == "/api/health":
                self.send_json(200, {
                    "status": "ok",
                    "source": snapshot["source"],
                    "updated_at": snapshot["generated_at"],
                })
                return

            data = snapshot["periods"][period]

            if url.path == "/api/summary":
                sources = select_rows(
                    data["sources"], action
                )

                accept = sum(r["accept"] for r in sources)
                drop = sum(r["drop"] for r in sources)

                protocols = select_rows(
                    data["protocols"], action
                )

                self.send_json(200, {
                    "source": snapshot["source"],
                    "period": period,
                    "action": action,
                    "updated_at": data["updated_at"],
                    "history_partial": data["history_partial"],
                    "history_available_from":
                        data["history_available_from"],
                    "history_available_until":
                        data["history_available_until"],
                    "actions": {
                        "ACCEPT": accept,
                        "DROP": drop,
                    },
                    "total": accept + drop,
                    "total_events": accept + drop,
                    "unique_ips": len(sources),
                    "protocols": protocols,
                })
                return

            if url.path == "/api/sources":
                rows = select_rows(data["sources"], action)

                rows = [
                    row for row in rows
                    if row["total"] >= minimum
                ]

                rows.sort(
                    key=lambda r: (-r["total"], r["ip"])
                )

                self.send_json(200, rows[:limit])
                return

            if url.path == "/api/ports":
                rows = select_rows(data["ports"], action)

                rows.sort(
                    key=lambda r: (-r["total"], r["port"])
                )

                self.send_json(200, rows)
                return

        except (ValueError, TypeError):
            self.send_json(400, {
                "error": "Invalid parameters"
            })

        except Exception:
            self.send_json(503, {
                "error": "Private export unavailable"
            })

class Server(ThreadingHTTPServer):

    daemon_threads = True

    def get_request(self):
        sock, address = super().get_request()

        try:
            if address[0] not in CLIENTS:
                raise OSError("Client refused")

            sock.settimeout(8)

            return context.wrap_socket(
                sock,
                server_side=True,
            ), address

        except Exception:
            sock.close()
            raise

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    str(ROOT / "server.pem"),
    str(ROOT / "server.key"),
)

print(f"VALMIS Private HTTPS : {HOST}:{PORT}", flush=True)

Server((HOST, PORT), Handler).serve_forever()
