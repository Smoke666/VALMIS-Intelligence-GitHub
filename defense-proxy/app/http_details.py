import json
import re
from urllib.parse import urlsplit, parse_qsl, quote

from http_telemetry import normalize_target

SAFE_HEADERS = {
    "accept",
    "accept-language",
    "accept-encoding",
    "content-type",
    "content-length",
    "connection",
    "cache-control",
    "pragma",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "upgrade-insecure-requests",
    "dnt",
    "sec-gpc"
}

MASKED_HEADERS = {
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token"
}

SAFE_QUERY_VALUES = {
    "page": re.compile(r"[0-9]{1,6}"),
    "limit": re.compile(r"[0-9]{1,4}"),
    "lang": re.compile(r"(fr|en)"),
    "sort": re.compile(r"(asc|desc)")
}


def clean(value, limit=1024):
    return "".join(
        char for char in str(value)
        if char.isprintable()
    )[:limit]


def query_details(query):
    result = []

    for key, value in parse_qsl(
        query[:8192],
        keep_blank_values=True,
        max_num_fields=256
    ):
        name = clean(key, 64)

        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name):
            name = "[REDACTED-NAME]"

        rule = SAFE_QUERY_VALUES.get(name.lower())

        result.append([
            name,
            value if rule and rule.fullmatch(value)
            else "[REDACTED]"
        ])

    return result


def header_details(headers):
    result = []

    for name, value in list(headers.items())[:128]:
        lower = name.lower()

        if lower in MASKED_HEADERS:
            result.append([name, "[REDACTED]"])

        elif lower in SAFE_HEADERS:
            if lower == "content-type":
                value = value.split(";", 1)[0]

            result.append([name, clean(value, 512)])

        elif lower == "user-agent":
            # Ne conserver que les familles logicielles reconnues.
            families = re.findall(
                r"(?:Mozilla|Firefox|Chrome|Chromium|Safari|"
                r"Edg|curl|Wget|Googlebot|bingbot)"
                r"/[0-9.]{1,24}",
                value,
                flags=re.IGNORECASE
            )

            result.append([
                "User-Agent",
                " ".join(families) or "[UNCLASSIFIED]"
            ])

        elif lower in {"referer", "origin"}:
            try:
                parts = urlsplit(value)

                if parts.scheme in {"http", "https"} and parts.hostname:
                    result.append([
                        name,
                        parts.scheme + "://" + parts.hostname
                    ])
            except ValueError:
                pass

    return result


def build_details(request, decision, status):
    parts = urlsplit(request.rel_url.raw_path_qs[:8192])

    path, _ = normalize_target(parts.path)

    try:
        query = query_details(parts.query)
    except ValueError:
        query = [["[QUERY-LIMIT]", "[REDACTED]"]]

    if decision == "ban":
        origin = "defense-proxy"
    elif status in {502, 503}:
        origin = "proxy-or-backend"
    elif decision in {"allow", "watch"}:
        origin = "backend-or-proxy"
    else:
        origin = "undetermined"

    return {
        "encoded_path": quote(path, safe="/[]-._~"),
        "query_details": json.dumps(query, ensure_ascii=True),
        "header_details": json.dumps(
            header_details(request.headers),
            ensure_ascii=True
        ),
        "body_details": json.dumps({
            "captured": False,
            "content_length": request.content_length,
            "reason": "raw-body-not-retained"
        }),
        "response_origin": origin
    }


def self_test():
    headers = {
        "Cookie": "SECRET_COOKIE",
        "Authorization": "SECRET_AUTH",
        "X-Api-Key": "SECRET_KEY",
        "Accept": "text/html",
        "User-Agent": "Mozilla/5.0 Firefox/163.0"
    }

    result = json.dumps(header_details(headers))

    for secret in (
        "SECRET_COOKIE",
        "SECRET_AUTH",
        "SECRET_KEY"
    ):
        assert secret not in result

    query = query_details(
        "lang=fr&page=2&token=SECRET_TOKEN"
    )

    assert ["lang", "fr"] in query
    assert ["page", "2"] in query
    assert ["token", "[REDACTED]"] in query

    print("Protection des cookies : OK")
    print("Protection des identifiants : OK")
    print("Parametres publics autorises : OK")
    print("Tests HTTP Details : OK")


if __name__ == "__main__":
    self_test()
