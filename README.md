# VALMIS Intelligence
Self-hosted HTTP security dashboard. Original PHP/JS/CSS and SQLite schemas, with a portable snapshot collector and synthetic demo. Advanced original modules are sanitized reference text, not runnable or enabled. No automated enforcement.

## Local demo
Requires Python 3 and PHP 8.4 with PDO SQLite. Run `python3 examples/demo.py`, then set `VALMIS_PASSWORD` to a unique password of at least 16 characters in your shell and run `php -S 127.0.0.1:8080 -t public`. Open http://127.0.0.1:8080/admin/intelligence.php and authenticate as admin. Basic authentication is for loopback only; use TLS and hardened hosting for remote access. Docker alternative: copy `.env.example` to `.env`, set password, ensure runtime files are readable by container UID 33, then `docker compose up --build`. Never publish the runtime directory.

## Collector
`engine/collector.py` accepts the original semicolon-delimited WebStation log format, not generic combined logs. Set `VALMIS_LOGDIR`, `VALMIS_STATE`, and `VALMIS_PORTALS` (JSON mapping portal identifiers to hostnames). It replaces the snapshot database; use a separate test directory first. The incremental and rotation code is retained for review; deployment integration is not validated. GeoIP reference requires local licensed MMDB data and adaptation. No external lookup is enabled.

## Status
Source distribution candidate, not production-ready. Advanced modules and deployment integration are not validated. GeoJSON redistribution provenance and project license must be confirmed before public release. See docs/review.md. DB-IP attribution retained.
