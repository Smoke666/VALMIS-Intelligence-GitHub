#!/bin/bash
set -euo pipefail
umask 077

exec /bin/python3 \
    /volume1/hive-web-maintenance/intelligence/service/service_manager.py \
    ensure
