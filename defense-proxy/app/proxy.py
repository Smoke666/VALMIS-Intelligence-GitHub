import logging
# VALMIS_HTTP_CAPTURE
import http_capture
import os
from client_identity import client_identity
from policy import evaluate, canonical
from aiohttp import web, ClientSession, ClientTimeout, DummyCookieJar
from multidict import CIMultiDict

UPSTREAM = "http://127.0.0.1:915"

# VALMIS_CLIENT_IDENTITY_MODE
PRODUCTION_MODE = (
    os.environ.get("VALMIS_PRODUCTION_MODE", "0") == "1"
)

HOSTS = {"valmis.example", "www.valmis.example"}

HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade"
}

logging.basicConfig(level=logging.INFO)

def clean_headers(headers):
    excluded = set(HOP_HEADERS)

    for value in headers.getall("Connection", []):
        excluded.update(
            item.strip().lower()
            for item in value.split(",")
        )

    return CIMultiDict(
        (key, value)
        for key, value in headers.items()
        if key.lower() not in excluded
    )

async def startup(app):
    app["client"] = ClientSession(
        cookie_jar=DummyCookieJar(),
        timeout=ClientTimeout(total=120),
        auto_decompress=False,
        trust_env=False
    )

async def cleanup(app):
    await app["client"].close()

async def proxy(request):
    host = request.headers.get("Host", "").lower()

    if host not in HOSTS:
        return web.Response(
            status=421,
            text="Host not allowed"
        )

    if request.method not in {
        "GET", "HEAD", "POST", "OPTIONS"
    }:
        return web.Response(status=405)


    # VALMIS_DYNAMIC_FILTER
    try:
        if PRODUCTION_MODE:
            client_ip = client_identity(
                request.remote,
                request.headers.getall("X-Real-IP", [])
            )
        else:
            client_ip = str(canonical(request.remote))
        decision = evaluate(client_ip)
        request["valmis_policy_decision"] = decision
    except Exception:
        logging.exception("Evaluation IP impossible")
        return web.Response(
            status=503,
            text="Policy engine unavailable"
        )

    if decision == "ban":
        logging.info("Access denied: %s", client_ip)
        return web.Response(
            status=403,
            text="Access denied"
        )

    headers = clean_headers(request.headers)

    for name in list(headers):
        lower = name.lower()

        if (
            lower.startswith("x-forwarded-")
            or lower in {"forwarded", "x-real-ip"}
        ):
            headers.popall(name, None)

    headers["Host"] = host

    # VALMIS_WEBSTATION_BACKEND
    headers["X-Forwarded-By"] = "10.77.0.101"
    headers["X-Real-IP"] = client_ip
    headers["X-Forwarded-Proto"] = "https"
    headers["X-Forwarded-Port"] = "443"


    try:
        body = await request.read()

        async with request.app["client"].request(
            request.method,
            UPSTREAM + request.rel_url.raw_path_qs,
            headers=headers,
            data=body,
            allow_redirects=False
        ) as upstream:

            response = web.StreamResponse(
                status=upstream.status,
                headers=clean_headers(upstream.headers)
            )

            await response.prepare(request)

            async for chunk in upstream.content.iter_chunked(65536):
                await response.write(chunk)

            await response.write_eof()
            return response

    except Exception:
        logging.exception("Erreur de transmission")
        return web.Response(
            status=502,
            text="Backend unavailable"
        )

app = web.Application(
    middlewares=[http_capture.capture],
    client_max_size=32 * 1024 * 1024,
    handler_args={"auto_decompress": False}
)

app.on_startup.append(startup)
app.on_startup.append(http_capture.startup)
app.on_cleanup.append(http_capture.cleanup)
app.on_cleanup.append(cleanup)

app.router.add_route("*", "/{path:.*}", proxy)

web.run_app(
    app,
    host="127.0.0.1",
    port=9180,
    access_log=None
)
