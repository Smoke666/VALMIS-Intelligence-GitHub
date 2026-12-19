import ipaddress
import json
import logging
import time
from pathlib import Path

from aiohttp import web
from http_telemetry import build_metadata
from http_storage import Storage
from http_details import build_details
from client_identity import client_identity

SCOPE = Path(
    "/volume1/valmis-defense-proxy/config/http-capture-scope.json"
)

HOSTS = {"valmis.example", "www.valmis.example"}
logger = logging.getLogger("http-capture")


def eligible(ip, excluded):
    address = ipaddress.ip_address(ip)

    if address.ipv4_mapped if address.version == 6 else False:
        address = address.ipv4_mapped

    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_loopback
        and not address.is_link_local
        and str(address) not in excluded
    )


async def startup(app):
    app["http_storage"] = Storage()
    app["http_capture_ready"] = False

    try:
        # Respect du perimetre de confidentialite.
        config = json.loads(SCOPE.read_text())

        if config.get("public_only") is not True:
            raise ValueError("Invalid capture scope")

        app["http_excluded"] = {
            str(ipaddress.ip_address(value))
            for value in config["excluded_public_ips"]
        }

        await app["http_storage"].start()
        app["http_capture_ready"] = True

    except Exception:
        logger.warning(
            "HTTP capture disabled: scope unavailable"
        )


async def cleanup(app):
    await app["http_storage"].stop()


@web.middleware
async def capture(request, handler):
    started = time.monotonic()
    response = None
    status = 500

    try:
        response = await handler(request)
        status = response.status
        return response

    except web.HTTPException as error:
        status = error.status
        raise

    finally:
        try:
            if request.app.get("http_capture_ready"):
                record(request, response, status, started)

        except Exception:
            # La telemetrie ne doit jamais interrompre
            # le traitement HTTP.
            pass


def record(request, response, status, started):
    host = request.headers.get("Host", "").lower()

    if host not in HOSTS:
        return

    # Exclusion des interfaces administratives.
    path = request.rel_url.path

    if path == "/admin" or path.startswith("/admin/"):
        return

    ip = client_identity(
        request.remote,
        request.headers.getall("X-Real-IP", [])
    )

    if not eligible(ip, request.app["http_excluded"]):
        return

    row = build_metadata(
        host,
        request.method,
        "HTTP/%s.%s" % (
            request.version.major,
            request.version.minor
        ),
        request.rel_url.raw_path_qs,
        request.headers
    )

    row.update({
        "ip": ip,
        "status": status,
        "decision": request.get(
            "valmis_policy_decision", "error"
        ),
        "duration_ms": round(
            (time.monotonic() - started) * 1000
        ),
        "response_bytes": (
            response.content_length
            if response is not None else None
        )
    })


    try:
        row.update(build_details(
            request, row["decision"], status
        ))
    except Exception:
        pass

    request.app["http_storage"].submit(row)
