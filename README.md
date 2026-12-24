# mlab-glpi

GLPI 11 plugin `mlabvuln`: matches the software inventoried by glpi-agent against
[vuln.mlab.sh](https://vuln.mlab.sh) to show the CVEs affecting your fleet, prioritise them
(KEV > EPSS > CVSS) and automatically open tickets for actively exploited vulnerabilities.

- Per computer: "To update" with the target version, then the CVE details.
- Fleet-wide: every CVE in the fleet, sorted by priority, filterable, exportable.
- Tickets: one ticket per KEV CVE, affected computers linked, CISA due date as resolution date.
- Dashboard: "mlab vuln" cards.

![Vulnerabilities tab of a computer: software to update and their CVEs](demo/machine.png)

![Every CVE in the fleet, sorted by priority](demo/vulnerabilities.png)

![One ticket per actively exploited CVE (CISA KEV)](demo/tickets.png)

Contents: [Installation](#1-installation) · [First steps](#2-first-steps-after-installation) ·
[Deploying agents](#3-deploying-glpi-agent-across-the-fleet) · [Usage](#4-usage) ·
[Operations](#5-operations) · [Troubleshooting](#6-troubleshooting) · [How it works](#7-how-it-works) ·
[Development](#8-development)

---

## 1. Installation

Two options: **A**, a new server with the provided Docker stack (GLPI + MariaDB + HTTPS);
**B**, add the plugin to an existing GLPI 11.

### Option A: full Docker stack

**Requirements**

- A Linux server with Docker Engine 24+ and the Compose plugin (`docker compose version`).
- A DNS name (e.g. `glpi.example.com`) pointing to this server.
- Ports **80** and **443** reachable from the Internet (or at least from Let's Encrypt and your
  endpoints): Caddy obtains and renews the HTTPS certificate on its own.
- 2 vCPU, 4 GB RAM, 20 GB disk for a fleet of a few thousand computers.

**Step 1: get the project**

```bash
git clone https://github.com/mlab-sh/mlab-glpi.git /opt/mlab-glpi
```

```bash
cd /opt/mlab-glpi
```

**Step 2: configure**

```bash
cp .env.example .env
```

Edit `.env`: set `GLPI_DOMAIN`, then two passwords generated with `openssl rand -base64 32`
for `DB_PASSWORD` and `DB_ROOT_PASSWORD`. Protect the file:

```bash
chmod 600 .env
```

**Step 3: start**

```bash
docker compose up -d --build
```

The first start installs the GLPI database (1 to 2 minutes). Follow progress with:

```bash
docker compose logs -f glpi
```

It is ready once `supervisord started` shows up. On every start, the container:

- installs or upgrades GLPI (`database:install` / `database:update`);
- sets the public URL (`url_base = https://GLPI_DOMAIN`);
- enables native inventory (so glpi-agent submissions are accepted);
- installs or upgrades the plugin and enables it;
- runs Apache and the GLPI cron (every 60 s, which triggers the `scan` task).

What the stack does for security: only Caddy is exposed (80 redirects to 443, HSTS), MariaDB
is only reachable from the Docker network, session cookies are `Secure` / `HttpOnly` /
`SameSite=Strict`, and there are no hard-coded passwords (startup fails if `.env` is incomplete).

Go to [section 2](#2-first-steps-after-installation).

### Option B: existing GLPI 11

1. Download `mlabvuln-<version>.tar.gz` from the
   [releases](https://github.com/mlab-sh/mlab-glpi/releases).
2. Extract it into GLPI's `plugins/` directory, owned by the web server user:

   ```bash
   tar -xzf mlabvuln-*.tar.gz -C /var/www/glpi/plugins
   ```

   ```bash
   chown -R www-data:www-data /var/www/glpi/plugins/mlabvuln
   ```

3. Install and enable it, either from the UI (**Setup > Plugins > mlab vuln > Install, then Enable**)
   or from the command line:

   ```bash
   sudo -u www-data php /var/www/glpi/bin/console plugin:install mlabvuln
   ```

   ```bash
   sudo -u www-data php /var/www/glpi/bin/console plugin:activate mlabvuln
   ```

4. Make sure native inventory is enabled (**Administration > Inventory > Enable inventory**).
5. Make sure the GLPI cron runs in CLI mode (the `scan` task is external). `www-data` crontab:

   ```
   * * * * * /usr/bin/php /var/www/glpi/front/cron.php
   ```

The server needs outbound HTTPS access to `https://vuln.mlab.sh`, and optionally to `https://mlab.sh` and
`https://api.github.com` (new version notice). Proxy: **Setup >
General > System > Proxy**, used by the plugin.

---

## 2. First steps after installation

1. Open `https://GLPI_DOMAIN` and log in with `glpi` / `glpi`.
2. **Secure it right away**: GLPI shows a banner listing the default accounts.
   Change the `glpi` password (**Administration > Users > glpi**), and disable or delete
   `tech`, `normal` and `post-only`. Ideally, create your own super-admin account and disable `glpi`.
3. **Configure the plugin**: **Setup > Plugins > mlab vuln**.

![Plugin settings: API token, scan frequencies, automatic tickets](demo/settings.png)

| Setting | Default | Purpose |
|---|---|---|
| API token | none | Personal token generated at https://vuln.mlab.sh/me/tokens. Optional: package scans are always sent without it (see [How it works](#7-how-it-works)). Stored encrypted with the GLPI key. |
| Rescan a version every | 24 h | How often an already scanned version is checked again. |
| CVE cache per CPE product | 7 days | CVE list of a Windows / macOS product (Chrome: about 7,000 CVEs). |
| Refresh EPSS / KEV | 3 days | Updates scores and the "actively exploited" status. |
| Automatic tickets | KEV only | `Disabled`, `KEV only` or `KEV + EPSS ≥ threshold`. |
| EPSS threshold | 0.5 | Used by the `KEV + EPSS` mode. |
| Mark tickets as solved | off | Solves the ticket when its CVE is no longer on any computer, or when its mlab.sh incident is closed. Off: a private follow-up only. |
| mlab.sh API key | none | Optional, turns on the [mlab.sh features](#mlabsh-tickets-incidents-monitoring). Not the same as the vuln.mlab.sh token. Stored encrypted with the GLPI key. |
| Tickets for mlab.sh monitoring | Disabled | `Disabled`, `KEV only`, `KEV + critical` or `KEV + critical + high`. |
| Look for new versions | on | Asks GitHub once a day and shows a notice in the plugin settings, see [Upgrade](#upgrade). |
| Usage stats | on | Sends basic usage stats to vuln.mlab.sh, see [Usage stats](#usage-stats). |

Tickets are created in the entity of the affected computers: set up your business rules
(**Administration > Rules > Business rules for tickets**) to assign them to the right group.

---

## 3. Deploying glpi-agent across the fleet

The plugin only reads the inventory: no agent, nothing to scan. Download the latest glpi-agent
from https://github.com/glpi-project/glpi-agent/releases. The server address is simply
`https://GLPI_DOMAIN/`.

**Windows** (silent, as a service, immediate inventory; deployable through GPO or any software
distribution tool):

```powershell
msiexec /i GLPI-Agent-x64.msi /quiet SERVER="https://glpi.example.com/" RUNNOW=1
```

**Debian / Ubuntu / Rocky / AlmaLinux / other Linux** (official Perl installer):

```bash
sudo perl glpi-agent-linux-installer.pl --install --server="https://glpi.example.com/" --runnow
```

**macOS**: `.pkg` package from the releases, then set `server = https://glpi.example.com/`
in `/Applications/GLPI-Agent/etc/agent.cfg`.

Check: the computer shows up in **Assets > Computers** a few seconds after the inventory.
The agent then sends its inventory again on its own (once a day by default).

---

## 4. Usage

The `scan` task runs every hour (**Setup > Automatic actions > scan**) and processes
2,000 software versions per run. To avoid waiting after deploying the agents:
**Setup > Plugins > mlab vuln > Scan now**, or from the command line (option A):

```bash
docker compose exec glpi php front/cron.php --force scan
```

Where to look:

- **Assets > Computers > a computer > Vulnerabilities tab**: "To update" (target version per software), then the CVE details.
- **Assets > Software > a software > Vulnerabilities tab**.
- **Tools > Vulnerabilities**: every CVE in the fleet, sorted by priority, filterable and exportable; CVE page with the exposed computers.
- **Assistance > Tickets**: one ticket per KEV CVE, affected computers linked, CISA due date as resolution date.
- **When a CVE is fixed**: the ticket gets a private follow-up once the CVE is on no computer any more and the versions
  installed since have been scanned. Another one is added, and the ticket reopened, if it comes back.
- **Dashboard**: edit mode, add a card from the "mlab vuln" group.

![Automatic ticket for a KEV CVE: scores, affected software, fixed version, linked computers](demo/ticket.png)

**Adding a Windows / macOS application**: **Setup > Plugins > mlab vuln > Manage CPE rules**.
A rule maps a software name (regex on the name and, optionally, the publisher) to a CPE
`vendor:product` as shown on the vuln.mlab.sh CVE page. 18 rules are provided:
Chrome, Firefox, Thunderbird, Edge, 7-Zip, Notepad++, VLC, Acrobat Reader, WinRAR, PuTTY, WinSCP,
FileZilla, KeePass, Wireshark, OpenVPN, TeamViewer, AnyDesk, LibreOffice.

### mlab.sh: tickets, incidents, monitoring

Create an API key in the [mlab.sh organization settings](https://mlab.sh/orga/settings#api-keys), paste it in
the plugin settings, save, then click **Test the mlab.sh key**: it lists what the key and the plan allow.

| Feature | Key permission | mlab.sh plan |
|---|---|---|
| Check the indicators of a ticket | `scan.batch` | All. Reads what mlab.sh already knows, spends no quota. |
| Look up unknown IPs (box to tick) | `scan.lookup` | All. Spends one IP lookup of the organization per IP, 10 at most per click. |
| Analyse an attachment | `scan.file` | All. Spends one file scan per file mlab.sh does not know yet, 5 files at most per click. Free: 10 MiB, public reports only. Paid: 95 MiB, private reports. |
| Email attachment (`.eml`) | `scan.batch` | All. Spends no quota. |
| Declare an incident | `cases.write` | All. Open incidents at once: 1 (Free), 5 (Pro), 25 (Team), unlimited (Enterprise). |
| Follow an incident | `cases.read` | All. |
| Monitoring to tickets | `monitoring.read` | Team and Enterprise. |

- **A ticket > mlab.sh tab > Check**: finds URLs, email addresses, public IPs, hashes and domains in the ticket
  and its follow-ups. The result is added as a private follow-up.
  "Not checked" means mlab.sh has nothing on the value yet, not that it is safe.
- **A ticket > mlab.sh tab > Analyse the attachments**: a ticked file is sent to mlab.sh and its report is added as a
  private follow-up a few minutes later (`files` task, every 5 min). Images are not listed. An email (`.eml`) is read in GLPI:
  sender, SPF / DKIM / DMARC results, links and hashes of its attachments. Outlook `.msg` files are sent like any other file.
- **A ticket > mlab.sh tab > Declare an incident**: opens the incident on mlab.sh with its type, severity and the items
  linked to the ticket. One incident per ticket. An exercise does not count towards the plan limit.
  The `incidents` task (every hour) then brings the phase, the notification deadlines and the conclusion back to the ticket,
  and adds a line to the incident timeline when the ticket is solved or reopened. It stops once the incident is closed.
- **Monitoring**: the `monitoring` task (every 6 h) opens one ticket in the root entity per vulnerability found on the domains and
  IPs monitored by mlab.sh, 20 at most per run, most urgent first. A closed ticket is not opened again.

**What is sent to mlab.sh**: for a check, only the ticked indicators, never the text of the ticket. Addresses of GLPI
users are left unticked. For an incident, what the form shows: title, summary, flags and names of the ticked items,
plus the opening date of the ticket. Then, when the ticket is solved or reopened, its number and that status.
For an attachment, its hash first, then the file under a neutral name (`glpi-<id>.<extension>`) if mlab.sh does not know it.
Reports are asked private; with the Free plan nothing is analysed unless you tick "public report". For an `.eml`, only its
links, addresses (without those of GLPI users) and hashes. Nothing is sent without a click, except by the tasks above.

The tab is shown to users of the standard interface who can add follow-ups and see private ones. Declaring an incident also
needs the right to update the ticket.

---

## 5. Operations

Every command in this section applies to option A and runs from `/opt/mlab-glpi`.

### Backup

Schedule it nightly (host cron), then copy the files off the server:

```bash
docker compose exec -T db sh -c 'mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction glpi' | gzip > glpi-db-$(date +%F).sql.gz
```

```bash
docker run --rm -v mlab-glpi_glpi:/data:ro -v "$PWD":/backup alpine tar -czf /backup/glpi-files-$(date +%F).tar.gz -C /data .
```

The second archive contains `config/glpicrypt.key`: **without this key, the passwords and the API
token stored in the database cannot be decrypted**. Keep it with the SQL backup, somewhere safe.

### Restore

```bash
gunzip -c glpi-db-YYYY-MM-DD.sql.gz | docker compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" glpi'
```

```bash
docker run --rm -v mlab-glpi_glpi:/data -v "$PWD":/backup alpine tar -xzf /backup/glpi-files-YYYY-MM-DD.tar.gz -C /data
```

Then `docker compose restart glpi`.

### Upgrade

Nothing is upgraded automatically. When a new version is released, a notice appears in **Setup > Plugins > mlab vuln**:
the `release` task asks `api.github.com` once a day, without sending anything about your installation. It can be turned
off in the settings.

Take a backup, then:

```bash
git pull
```

```bash
docker compose up -d --build
```

The container upgrades the GLPI database and the plugin on startup. To change the GLPI version,
edit the `FROM` line of the `Dockerfile` (read the GLPI release notes first).
Option B: replace the `plugins/mlabvuln` directory with the new archive, then run
`bin/console plugin:install --force mlabvuln` and `bin/console plugin:activate mlabvuln`.

### Logs

```bash
docker compose logs --tail 200 glpi
```

History of every run of the task (versions scanned, errors, tickets created):
**Setup > Automatic actions > scan > Logs**.

### Uninstalling the plugin

**Setup > Plugins > mlab vuln > Uninstall** drops its tables and configuration.
Tickets already created stay in GLPI.

---

## 6. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `docker compose up`: "GLPI_DOMAIN missing" | `.env` missing or incomplete | Section 1, step 2. |
| No HTTPS certificate | DNS not propagated yet, or ports 80/443 closed | `docker compose logs caddy`. |
| No computers in the inventory | agent misconfigured, or inventory disabled | `glpi-agent --force` on an endpoint, read its output. |
| Empty Vulnerabilities tab | not scanned yet | Scan now (section 4). |
| Scans failing with `HTTP 401/403` | API token invalid or expired | Generate a new one, or tick "remove". |
| Scans failing with `HTTP 429` | another tool scans from the same IP address | Nothing to do: retried after 6 hours. |
| Scans failing with `cURL error` | no outbound access to vuln.mlab.sh | Firewall or proxy (option B: GLPI proxy). |
| mlab.sh: key refused | key deleted or expired (90 days by default) | Create a new one. The last monitoring result is shown in the plugin settings. |
| mlab.sh: "part of the Team and Enterprise plans", "holds N open incident(s)" | plan limit | Close an incident, disable monitoring, or change plan. |
| mlab.sh: quota used up | IP lookups of the last 24 h | Wait for the time shown. Checks without IP lookups still work. |
| A Windows application is never found | no CPE rule matches its name | Add a rule (section 4). |

An API error (outage, exhausted quota) keeps the previous results for the affected version:
an outage is never shown as "no vulnerabilities". The version is retried after 6 hours.

---

## 7. How it works

| Inventoried software | Method | Endpoint |
|---|---|---|
| Linux packages (Debian, Ubuntu, Alpine, Rocky, AlmaLinux) | Computer OS to OSV ecosystem, exact package + version lookup, 100 per request | `POST /api/v2/scan` |
| Windows / macOS applications | CPE rule (name / publisher regex to `vendor:product`), product CVEs filtered locally on NVD version ranges | `GET /api/v1/cve?q=` |
| EPSS / KEV refresh | known CVEs, every N days, 500 per request | `POST /api/v2/enrich` |
| Full CVE record (CVSS, description, KEV due date) | new CVEs, CVEs entering KEV, then about once a month | `GET /api/v1/cve/{id}` |

One scan per software **version**, not per computer: a package installed on 1,000 servers is asked once.
Batches are sent one at a time, 10 s apart (server limit); other calls run in parallel (8 concurrent).
429 responses are honoured (`Retry-After`), and what failed is asked again after 6 hours.

Package scans never carry the API token: with one, vuln.mlab.sh would store each scan and its vulnerable
packages in the scan history of the account.

### Usage stats

Every API request carries `User-Agent: mlab-glpi/<version>`. By default, requests to vuln.mlab.sh
also carry one `X-Mlab-Client` header. It adds no extra request and is never sent to another host:

```
X-Mlab-Client: v=1; iid=5b0c0f0e-6a0e-4c55-9a53-0f3f0c1d2e3f; host=glpi/11.0.14; os=linux; trigger=cron; fleet=51-500
```

| Field | Content |
|---|---|
| `v` | Version of the header format. |
| `iid` | Random installation id, created on the first scan and stored in the plugin configuration. Not derived from the server, a user or an account. |
| `host` | GLPI version. |
| `os` | Operating system of the GLPI server: `linux`, `windows` or `darwin`. |
| `trigger` | `cron` (scheduled task) or `manual` ("Scan now" button). |
| `fleet` | Number of computers as a range: `1-50`, `51-500`, `501-5000` or `5000+`. Never the exact number. |

Names of computers, users, entities or organizations are never sent. These stats are not anonymous:
vuln.mlab.sh also logs the IP address of the caller, and an API token belongs to an account.

To turn them off, either is enough:

- untick the usage stats box in **Setup > Plugins > mlab vuln**;
- set `MLAB_TELEMETRY=0` (or `false`, `off`, `no`) in the environment. Option A: in `.env`, then
  `docker compose up -d`. Option B: for both the web server (PHP-FPM: `env[MLAB_TELEMETRY] = 0` in
  the pool) and the cron (`MLAB_TELEMETRY=0` at the top of the crontab).

The `X-Mlab-Client` header is then not sent and no id is created. The `User-Agent` stays.

### Benchmarks (load fleet: 5,000 computers, 3,000 software, 272k installations)

| Operation | Time |
|---|---|
| Vulnerabilities tab of a computer (4,196 CVEs) | 60 to 80 ms |
| Tab badge | 5 ms |
| CVE page with 2,503 exposed computers | 71 ms |
| Dashboard (4 cards) | < 50 ms |
| Cold scan of the 20 CPE products (incl. 6,600 Chrome CVEs) | 6 s |
| OSV scan | 100 versions every 10 s |
| Full CVE records | about 50 CVEs/s |
| Tickets: 68,821 computer links, first run / next runs | 0.7 s / 0.35 s |

### Known limitations

- Debian / Ubuntu: OSV indexes **source** packages, the agent reports **binary** packages
  (`openssh-server`, `libssl3`…): those whose name differs are not found.
- Windows / macOS: coverage = CPE rules (18 provided, extensible from the UI). The Windows OS itself is not covered yet.
- The plugin UI is in French only.

---

## 8. Development

Local test stack: the same stack, with `GLPI_DOMAIN=localhost` in `.env`
(Caddy then serves a certificate from its internal CA, to accept in the browser). After changing
the plugin: `docker compose up -d --build`.

```bash
python3 seed/seed.py https://localhost
```

pushes 7 demo inventories (3 Windows endpoints, Debian 12, Ubuntu 22.04, Rocky 9 and Alpine 3.18
servers). **Never against a production instance.**

Tests (no GLPI needed):

```bash
docker run --rm -v "$PWD/plugin/mlabvuln":/p -w /p --entrypoint php glpi/glpi:11.0.14 tests/check.php
```

**Releasing**: bump `PLUGIN_MLABVULN_VERSION` in `plugin/mlabvuln/setup.php` and
`CHANGELOG.md`, add the version to `mlabvuln.xml` (GLPI plugin catalogue), commit, then push a `vX.Y.Z` tag: CI checks, tests and publishes
`mlabvuln-X.Y.Z.tar.gz` to the GitHub releases.

MIT license.
