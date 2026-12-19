#!/usr/local/bin/python3.9

import time
import uuid
import re
import sqlite3

from pathlib import Path
from urllib.parse import urlsplit

DATABASE = Path(
    "/volume1/valmis-defense-proxy/data/http-details.sqlite"
)

HOSTS = {"valmis.example", "www.valmis.example"}

KNOWN_PATHS = {
    "/", "/index.php", "/robots.txt", "/sitemap.xml",
    "/parcours", "/competences", "/formation",
    "/contact", "/cyber-lab", "/projets", "/veille",
    "/veille/", "/admin/connexion",
    "/admin/login.php", "/admin/index.php"
}

CONTENT_TYPES = {
    "application/json",
    "application/xml",
    "application/x-www-form-urlencoded",
    "application/octet-stream",
    "multipart/form-data",
    "text/plain",
    "text/html",
    "text/xml"
}

def normalize_target(target):
    from urllib.parse import unquote
    import unicodedata

    target = str(target)[:8192]

    try:
        parts = urlsplit(target)

        raw_path = parts.path or "/"

        if not raw_path.startswith("/"):
            return "/[invalid-target]", 0

        decoded = unquote(raw_path, errors="replace")

        def sanitize(value):
            value = "".join(
                char if not unicodedata.category(char).startswith("C")
                else "[CONTROL]"
                for char in value
            )

            segments = value.split("/")
            result = []
            sensitive_next = False

            for segment in segments:
                lower = segment.lower()

                if sensitive_next:
                    result.append("[REDACTED]")
                    sensitive_next = False
                    continue

                if lower in {
                    "token", "secret", "password",
                    "passwd", "session", "reset",
                    "apikey", "api-key", "auth",
                    "access_token", "refresh_token"
                }:
                    result.append(segment)
                    sensitive_next = True
                    continue

                if (
                    len(segment) > 48
                    or "@" in segment
                    or re.fullmatch(r"[a-fA-F0-9]{32,}", segment)
                    or re.fullmatch(r"\d{10,}", segment)
                    or re.search(
                        r"(?i)(token|secret|password|apikey|session)=",
                        segment
                    )
                ):
                    result.append("[REDACTED]")
                    continue

                result.append(segment)

            return "/".join(result)[:2048]

        query_count = (
            min(parts.query.count("&") + 1, 256)
            if parts.query else 0
        )

        return sanitize(decoded), query_count

    except (ValueError, UnicodeError):
        return "/[invalid-target]", 0


def normalize_content_type(value):
    value = str(value or "").split(";", 1)[0]
    value = value.strip().lower()

    if not value:
        return None

    return value if value in CONTENT_TYPES else "other"


def normalize_length(value):
    try:
        value = int(value)

        if 0 <= value <= 2147483647:
            return value

    except (ValueError, TypeError):
        pass

    return None


def build_metadata(host, method, protocol, target, headers):
    if host not in HOSTS:
        raise ValueError("Host hors perimetre")

    path, query_count = normalize_target(target)

    method = str(method).upper()

    if not re.fullmatch(r"[A-Z]{1,20}", method):
        method = "UNKNOWN"

    protocol = str(protocol)

    if protocol not in {
        "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/3"
    }:
        protocol = "UNKNOWN"

    return {
        "request_id": uuid.uuid4().hex,
        "ts": int(time.time()),
        "host": host,
        "method": method,
        "protocol": protocol,
        "path_preview": path,
        "query_count": query_count,
        "header_count": min(len(headers), 256),
        "content_type": normalize_content_type(
            headers.get("Content-Type")
        ),
        "content_length": normalize_length(
            headers.get("Content-Length")
        ),
        "redacted": 1
    }


def capture_enabled():
    with sqlite3.connect(
        f"file:{DATABASE}?mode=ro",
        uri=True,
        timeout=1
    ) as db:

        row = db.execute(
            "SELECT value FROM metadata "
            "WHERE key='capture_enabled'"
        ).fetchone()

        return bool(row and row[0] == "1")


def self_test():
    import json

    result = build_metadata(
        "valmis.example",
        "POST",
        "HTTP/1.1",
        "/index.php?token=SECRET_TEST",
        {
            "Content-Type":
                "application/json; charset=utf-8",
            "Content-Length": "128",
            "Cookie": "SECRET_COOKIE",
            "Authorization": "SECRET_AUTH"
        }
    )

    encoded = json.dumps(result)

    assert "SECRET_TEST" not in encoded
    assert "SECRET_COOKIE" not in encoded
    assert "SECRET_AUTH" not in encoded

    assert result["path_preview"] == "/index.php"
    assert result["query_count"] == 1
    assert result["content_length"] == 128
    assert result["content_type"] == "application/json"

    print("Masquage des secrets : OK")
    print("Normalisation des metadonnees : OK")

    path, count = normalize_target(
        "/private-secret-resource"
    )

    assert path == "/private-secret-resource"
    assert count == 0

    print("Conservation des chemins inconnus : OK")

    assert normalize_length("-1") is None
    assert normalize_length("invalid") is None

    print("Validation des longueurs : OK")

    assert normalize_content_type(
        "multipart/form-data; boundary=SECRET"
    ) == "multipart/form-data"

    print("Masquage des parametres MIME : OK")

    print("Capture active :", capture_enabled())
    print("Self-tests : OK")


if __name__ == "__main__":
    self_test()
