#!/bin/sh
set -eu

ENGINE="/volume1/valmis-private/maintenance/privacy-retention"

python3 "$ENGINE/retention.py"
python3 "$ENGINE/publish.py"
