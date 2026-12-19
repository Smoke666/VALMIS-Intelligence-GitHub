#!/usr/bin/env python3

import json
import re
from urllib.parse import urlsplit

MAX_TARGET = 8192

KNOWN_PATHS = {
    "/",
    "/index.php",
    "/robots.txt",
    "/sitemap.xml",
    "/parcours",
    "/competences",
    "/formation",
    "/contact",
    "/cyber-lab",
    "/projets",
    "/veille",
    "/veille/",
    "/admin/login.php",
    "/admin/connexion",
    "/admin/connexion/",
    "/admin/index.php"
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS http_inspection (
    event_id INTEGER PRIMARY KEY,
    path_preview TEXT NOT NULL,
    query_present INTEGER NOT NULL,
    query_count INTEGER NOT NULL,
    encoded_request INTEGER NOT NULL,
    target_length INTEGER NOT NULL,
    indicators TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    redacted INTEGER NOT NULL,
    FOREIGN KEY(event_id) REFERENCES http_events(id)
);

CREATE INDEX IF NOT EXISTS inspection_risk
ON http_inspection(risk_score);
"""


def inspect(target, method="GET", status=200):
    target = str(target)
    length = len(target)

    indicators = []
    score = 0

    result = {
        "path_preview": "/[redacted]",
        "query_present": 0,
        "query_count": 0,
        "encoded_request": 0,
        "target_length": length,
        "indicators": [],
        "risk_score": 0,
        "redacted": 1
    }

    def flag(name, weight):
        if name not in indicators:
            indicators.append(name)
            return weight
        return 0

    if length > MAX_TARGET:
        score += flag("oversized_target", 20)

    sample = target[:MAX_TARGET]

    if re.search(r"%[0-9a-fA-F]{2}", sample):
        result["encoded_request"] = 1

    try:
        parts = urlsplit(sample)

        path = parts.path

        if path in KNOWN_PATHS:
            result["path_preview"] = path
            result["redacted"] = int(bool(parts.query))
        else:
            result["path_preview"] = "/[unknown-resource]"

        if parts.query:
            result["query_present"] = 1
            result["query_count"] = min(
                parts.query.count("&") + 1,
                256
            )

        if result["query_count"] > 30:
            score += flag("many_parameters", 10)

        if len(path) > 1024:
            score += flag("long_path", 10)

        if parts.scheme or parts.netloc:
            score += flag("absolute_target", 10)

    except ValueError:
        score += flag("invalid_target", 20)

    if method not in {
        "GET", "HEAD", "POST", "OPTIONS"
    }:
        score += flag("unusual_method", 10)

    if status == 403:
        score += flag("access_denied", 5)

    elif status == 429:
        score += flag("rate_limited", 10)

    elif status == 404:
        score += flag("resource_missing", 2)

    elif status >= 500:
        score += flag("server_error", 5)

    result["indicators"] = indicators
    result["risk_score"] = min(score, 100)

    return result


def self_test():
    normal = inspect("/robots.txt")

    assert normal["path_preview"] == "/robots.txt"
    assert normal["risk_score"] == 0

    query = inspect(
        "/index.php?token=PRIVATE_TEST_VALUE"
    )

    assert query["query_present"] == 1
    assert query["query_count"] == 1
    assert query["redacted"] == 1
    assert "PRIVATE_TEST_VALUE" not in json.dumps(query)

    unknown = inspect("/private-test-value")

    assert "private-test-value" not in json.dumps(unknown)

    encoded = inspect("/index.php?q=hello%20world")

    assert encoded["encoded_request"] == 1

    denied = inspect("/", "GET", 403)

    assert "access_denied" in denied["indicators"]

    limited = inspect("/", "GET", 429)

    assert "rate_limited" in limited["indicators"]

    long_target = inspect("/" + "a" * 9000)

    assert "oversized_target" in long_target["indicators"]

    assert long_target["target_length"] == 9001

    print("Normalisation : OK")
    print("Masquage des valeurs GET : OK")
    print("Masquage des chemins inconnus : OK")
    print("Detection encodage : OK")
    print("Classification HTTP : OK")
    print("Limitation des tailles : OK")
    print("Self-tests : OK")


if __name__ == "__main__":
    self_test()
