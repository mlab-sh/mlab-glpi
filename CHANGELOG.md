# Changelog

## Unreleased

- `mlabvuln.xml`: listing for the GLPI plugin catalogue. The release archive now contains the licence and the README.

## 1.0.1

### Plugin
- mlab.sh (optional, with an organization API key), see the README for permissions and plan limits:
  - new "mlab.sh" tab on tickets: checks the URLs, emails, IPs, hashes and domains of the ticket, result as a
    private follow-up;
  - the same tab declares the ticket as a security incident, with the linked items;
  - the same tab analyses attachments: files on mlab.sh (private report by default), `.eml` emails read in GLPI;
  - declared incidents are followed: phase, notification deadlines and conclusion come back to the ticket;
  - new `monitoring` task: opens tickets for the vulnerabilities found by mlab.sh monitoring. Off by default.
- CVE tickets: a follow-up says when the CVE is on no computer any more, or when it comes back. The ticket can be
  marked as solved automatically (setting, off by default).
- A notice in the plugin settings when a new version is released (one request a day to GitHub, can be turned off).
- Usage stats: requests to vuln.mlab.sh carry an `X-Mlab-Client` header (random installation id, GLPI
  version, server OS, scan trigger, fleet size as a range). On by default; turn it off in the plugin
  settings or with `MLAB_TELEMETRY=0`. Details in the README, "Usage stats".
- Far fewer API requests: Linux packages are scanned 100 per request (`/api/v2/scan`) and EPSS / KEV are
  refreshed 500 per request (`/api/v2/enrich`), instead of one request each. Identical packages are asked once.
- What failed is asked again after 6 hours: CVE records no longer every hour, versions no longer after a full
  rescan interval. A failed product search is not repeated for each version of the product.
- Package scans are sent without the API token, so they are not stored in the account's scan history.

### Deployment
- GLPI 11.0.9 to 11.0.14 and Caddy 2.10.2 to 2.11.9 (security fixes).

## 0.2.0

### Plugin
- Ubuntu: LTS releases are now queried as `Ubuntu:22.04:LTS`. Since vuln.mlab.sh switched to local
  matching (2.4.0), `Ubuntu:22.04` returned nothing, so Ubuntu servers looked clean. Fixed on the
  next rescan of each version (24 h by default, or "Rescan everything").
- vuln.mlab.sh `/api/v1` routes answer HTTP 200 even on failure (`{"error": ...}`). Those responses
  are now treated as an outage (previous results kept) instead of an empty result; only
  `CVE not found` means "unknown CVE".
- CVE without a KEV due date: no more PHP warning.

### Deployment
- Production stack: dedicated image (plugin built in, installed and upgraded on startup),
  Caddy in front (Let's Encrypt HTTPS, HSTS), secrets in `.env`, MariaDB not exposed,
  `Secure` cookies, automatic restart, healthcheck.
- GitHub CI: lint, tests, image build, release archive on `v*` tags.
- README rewritten as an installation and operations guide, with screenshots.

## 0.1.0
- First release.
