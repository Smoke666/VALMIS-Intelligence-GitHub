# Deployment references — do not install as-is

Systemd and rsyslog files are sanitized examples using RFC 5737 documentation addresses. Replace with authorized local values only after review. No installation or service activation is provided. Private export and HTTP service are not validated. Provision users, permissions, socket, SQLite schema, GeoIP wrapper, licensed MMDB data, Java dependencies and TLS/token material locally. Never commit credentials or runtime data.
