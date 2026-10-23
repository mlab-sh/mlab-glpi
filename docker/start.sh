#!/bin/bash
# Runs after the GLPI entrypoint (database installed / upgraded).
set -e -u -o pipefail
cd /var/www/glpi

# Absolute URLs in mails, tickets and the agent configuration
bin/console config:set url_base "https://${GLPI_DOMAIN}" --no-interaction --quiet
# Native inventory: glpi-agent posts to https://<domain>/
bin/console config:set --context=inventory enabled_inventory 1 --no-interaction --quiet

# Install is idempotent (missing tables only, config kept): --force doubles as the upgrade path
bin/console plugin:install --force --no-interaction mlabvuln
bin/console plugin:activate --no-interaction mlabvuln

exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
