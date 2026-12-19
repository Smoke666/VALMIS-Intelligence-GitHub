# VALMIS Intelligence & Threat Map

[Français](README.fr.md)

**2.0.0-rc.2 — source review candidate**

Distributed network intelligence and threat visualization: ASUS firewall syslog, privilege-separated reader, incremental SQLite collection, local GeoIP, public aggregate export and experimental private export. The original portable HTTP demo remains unchanged. New Hive sources are reference-only.

```mermaid
flowchart TD
 A[ASUS firewall] --> B[rsyslog]
 B --> C[Privileged read-only socket]
 C --> D[Unprivileged collector / SQLite / GeoIP]
 D --> E[Public aggregate export]
 D -.-> F[Experimental private export]
 E --> G[HTTP distribution]
 G -. Missing pull worker .-> H[Hive gated public API]
 F -.-> I[Private HTTPS service]
```

See [integration review](docs/integration-review.md) and [changelog](CHANGELOG.md).

## Demonstration

Explore the VALMIS Intelligence dashboard through a short preview of global HTTP traffic visualization. The platform combines network intelligence, HTTP monitoring and manually managed IP policies through the Defense Proxy.

![VALMIS Intelligence 2.0 — global traffic visualization](docs/media/valmis-demo-preview.gif)

[Open the full-size preview](docs/media/valmis-demo-preview.png)

*Preview recorded on a deployed VALMIS instance; this does not demonstrate a validated standalone installation.*

## Original portable demo
Self-hosted HTTP security dashboard. Original PHP/JS/CSS and SQLite schemas, with a portable snapshot collector and synthetic demo. Advanced original modules are sanitized reference text, not runnable or enabled. No automated enforcement.

## Local demo
Requires Python 3 and PHP 8.4 with PDO SQLite. Run `python3 examples/demo.py`, then set `VALMIS_PASSWORD` to a unique password of at least 16 characters in your shell and run `php -S 127.0.0.1:8080 -t public`. Open http://127.0.0.1:8080/admin/intelligence.php and authenticate as admin. Basic authentication is for loopback only; use TLS and hardened hosting for remote access. Docker alternative: copy `.env.example` to `.env`, set password, ensure runtime files are readable by container UID 33, then `docker compose up --build`. Never publish the runtime directory.

## Collector
`engine/collector.py` accepts the original semicolon-delimited WebStation log format, not generic combined logs. Set `VALMIS_LOGDIR`, `VALMIS_STATE`, and `VALMIS_PORTALS` (JSON mapping portal identifiers to hostnames). It replaces the snapshot database; use a separate test directory first. The incremental and rotation code is retained for review; deployment integration is not validated. GeoIP reference requires local licensed MMDB data and adaptation. No external lookup is enabled.

## Status
Source distribution candidate, not production-ready. Advanced modules and deployment integration are not validated. GeoJSON redistribution provenance and project license must be confirmed before public release. See docs/review.md. DB-IP attribution retained.


## Updated source review
Defense Proxy, deployed Hive intelligence/policy, privacy and pull worker, Nginx examples and network SQLite schema are included. See [release review](docs/release-review.md). Not production-ready.
