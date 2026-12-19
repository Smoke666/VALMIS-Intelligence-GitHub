#!/bin/bash
set -euo pipefail
umask 077

STATE="/volume1/hive-web-private/intelligence/policy"

RULE="/usr/local/etc/nginx/conf.d/SITE-ID/user.conf.valmis-ip-policy"

BACKUP=$(mktemp -d /volume1/hive-web-private/backups/emergency-stop-XXXXXXXX)

exec 9>"$STATE/engine.lock"
flock -x 9

printf '%s\n' "$(date -u +%FT%TZ)" \
    > "$STATE/emergency-stop"

chmod 600 "$STATE/emergency-stop"

if [ -f "$RULE" ]; then
    mv "$RULE" "$BACKUP/rule.original"
fi

if ! nginx -t; then
    if [ -f "$BACKUP/rule.original" ]; then
        cp -a "$BACKUP/rule.original" "$RULE"
    fi

    echo "ERREUR : configuration Nginx invalide."
    echo "Verrou persistant conserve."
    exit 1
fi

if ! nginx -s reload; then
    echo "ERREUR : rechargement Nginx non confirme."
    echo "Verrou persistant conserve."
    exit 1
fi

echo "Filtrage IP VALMIS desactive."
echo "Verrou persistant actif."
echo "Base des politiques conservee."
echo "Sauvegarde : $BACKUP"
