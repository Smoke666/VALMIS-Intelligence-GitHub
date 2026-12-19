# Integration review / Revue d’intégration

## Scope
Three archives: initial repository, 16 Hive files, 25 Wazuh host files. Both export manifests verified. Wazuh SOC sender and Equinoxe are outside this update. The original demo is preserved; newer Hive sources are isolated under `reference/hive` because their dependencies and schema differ.

## Missing / Manquants
- Current Hive bootstrap, navigation, security session helper, network-tools JS and pull-threatmap.py.
- Current policy engine and privacy retention implementation; no claim that these are updated.
- Network SQLite initialization/schema, geoip-lookup wrapper, Java dependency and licensed MMDB data, full configuration.
- End-to-end public cutover and private export validation. Private HTTP and timer were reported disabled; do not activate from this package.
- Third-party GeoJSON provenance and project licensing remain unresolved from original review.

## Sanitization
Production IPv4 addresses replaced by TEST-NET-1 examples; production web domain, personal contact and NAS paths replaced. Service account names and generic Linux paths retained for technical context. No runtime database, private keys, token files or logs imported. Pattern review is not a guarantee of absence of secrets. External map resources in legacy pages require review for local-only deployment.

## Validation
Syntax checks and synthetic normalizer tests only; no live services, network requests, browser tests, Java compilation or end-to-end deployment. Original demo not revalidated. Review before public push.
