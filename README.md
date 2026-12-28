# Kitelon

[![CI](https://img.shields.io/github/actions/workflow/status/jonsjava/kitelon/ci.yml?branch=main&label=CI)](https://github.com/jonsjava/kitelon/actions/workflows/ci.yml)
[![vet](https://img.shields.io/github/actions/workflow/status/jonsjava/kitelon/vet.yml?branch=main&label=vet)](https://github.com/jonsjava/kitelon/actions/workflows/vet.yml)
[![malware scan](https://img.shields.io/github/actions/workflow/status/jonsjava/kitelon/malware-scan.yml?branch=main&label=malware)](https://github.com/jonsjava/kitelon/actions/workflows/malware-scan.yml)
[![Version](https://img.shields.io/github/v/tag/jonsjava/kitelon?label=version)](https://github.com/jonsjava/kitelon/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/jonsjava/kitelon)](https://hub.docker.com/r/jonsjava/kitelon)

Kitelon is a security automation platform for **authorized**
reconnaissance, vulnerability scanning, and reporting in lab and engagement
contexts. It orchestrates engine-integrated security tools through a CLI-first
workflow with workspace-based loot management.

## Why Kitelon

Kitelon is an **independent** open-source project (MIT). It is **not**
affiliated with, endorsed by, or derived from the [Sn1per](https://github.com/1N3/Sn1per)
product or its authors.

The public Sn1per **community edition** on GitHub is **updated infrequently**
and is **not the main development line**. Recent commits are largely
documentation and marketing; the **last GitHub release (v9.2) was in July
2023**. Ongoing work is centered on **Sn1per Professional**, a commercial
product. That is a poor fit for students, home labs, and teams who need
multi-tool scan automation to learn defensive security or to exercise
**systems they own or are authorized to test**, without buying a platform
license.

Kitelon targets that gap with a **new** stack: Python pipelines, a PostgreSQL
job queue, background workers, cron schedules, and a local Web UI. Scan modes
and workspace loot follow the same **orchestrator** pattern many operators
already know from tools in this category; the source here is Kitelon-authored,
not a Sn1per fork or rebrand.

> **Authorized use only.** Kitelon is for educational purposes and permitted
> security testing. Scan only systems you own or are explicitly authorized to
> assess. See [docs/LEGAL.md](docs/LEGAL.md) and [NOTICE.md](NOTICE.md).

## Free and open source, for good

- **Kitelon will never go closed source.** It is MIT licensed, and it stays open.
- **There will never be a paid version.** No Pro or Enterprise edition, no license
  keys, and no features held back for paying users. What's in this repository is
  all of Kitelon.

## How it was built

I'm a **DevOps engineer**. I built Kitelon with **heavy assistance from AI
coding tools** (implementation, documentation, and Web UI). This is a **hobby
project**, not a day job or commercial product. My background is DevOps,
infrastructure, and tool orchestration, not front-end development; I used AI
help so a working local Web UI and docs could ship in spare time without
overstating the scope of the effort.

## Install

### Linux (Kali / Ubuntu / Debian / Parrot / Pop!_OS)

```bash
cd /path/to/kitelon
sudo bash install.sh
```

Install location: `/usr/share/kitelon`

CLI command: `kitelon` (one-off scans and scripting)

Interactive console: `kitelon-cli` (workspaces, jobs, schedules, DB — see [Interactive CLI](#interactive-cli-kitelon-cli) below)

### Docker

Published images: [`jonsjava/kitelon`](https://hub.docker.com/r/jonsjava/kitelon) on Docker Hub (built on version tags).

```bash
docker pull jonsjava/kitelon:latest
docker run -it --rm --cap-add=NET_RAW --cap-add=NET_ADMIN jonsjava/kitelon:latest help
```

Full stack (PostgreSQL + Web UI + job worker):

```bash
cp docker/env.example .env   # set POSTGRES_PASSWORD
docker compose build         # first build runs install.sh (~30+ min)
docker compose up -d
# → http://127.0.0.1:8080
```

Single container (CLI / one-off scan):

```bash
docker build -t kitelon:local .
docker run -it --rm --cap-add=NET_RAW --cap-add=NET_ADMIN kitelon:local help
docker compose run --rm --profile scan kitelon-scan -- -t example.com -w demo
```

Slim dev image (API/worker only, no offensive tool install):

```bash
docker build -f docker/Dockerfile.dev -t kitelon:dev .
```

See [docker/env.example](docker/env.example) for compose variables. Loot and logs persist in Docker volumes (`kitelon_loot`, `kitelon_logs`).

## Quick start

```bash
# Default scan
sudo kitelon -t example.com

# Stealth + OSINT + recon
sudo kitelon -t example.com -m stealth -o -re

# Workspace scan
sudo kitelon -t example.com -w myproject

# List workspaces
sudo kitelon --list
```

## Interactive CLI (`kitelon-cli`)

The bash `kitelon` driver is for one-off scans and scripting. **`kitelon-cli` is the
full operator console** for everything else: same PostgreSQL job queue and scan engine
as the Web UI, in a persistent REPL with chaining, session state, and tab completion.

```bash
sudo kitelon-cli
sudo kitelon-cli -c 'db test && workspace list'
sudo kitelon-cli --no-intro -c 'use lab && scan -t scanme.nmap.org -m normal -o -re -pr osint-deep'
```

**Session.** `use <workspace>` sets the default workspace for `scan`, `jobs`, and
`schedule` (prompt shows `kitelon[alias]>`). `context` prints the active workspace
and last enqueued job id.

**Command chains.** Separate statements with `;` (always continue) or `&&` (stop on
failure), e.g. `workspace create demo && use demo && scan -t example.com`.

| Area | What you can do |
|------|-----------------|
| **Scan** | All engine modes (`-m`), flags (`-o`, `-re`, `-rr`, `-fp`, `-ts`, `-fu`, `-p`), presets (`-pr osint-deep`), foreground run (`--sync`), or queue + block (`--wait`) |
| **Workspace** | `list`, `create`, `update`, `delete`, `rename-host`; `show` hosts, findings, SSL (testssl summaries, open HTML), services, tech stack, URLs, scan runs |
| **Jobs** | `list`, `show`, `create`, `update`, `delete`, `retry`, `wait` (including `wait --last` after a scan) |
| **Schedules** | Cron-based recurring scans (`schedule create` with the same scan flags as `scan`) |
| **Database** | `migrate`, `test`, `import`, `prune-workspaces`, `fix-loot-layout` |

**Help.** `help` or `help scan` for modes and options; append `help` to any command
(`workspace show help`, `jobs wait help`) for context-specific usage.

**Tab completion.** Double-tab lists flags with helper text; `-t`, `-w`, `-m`, `-pr`,
and `-p` suggest values with descriptions (recent targets, workspaces, modes,
presets, common ports).

Queued scans need `kitelon_worker` running; `--sync` runs in the foreground and
imports loot when finished (no worker required). Full reference: [docs/CLI.md](docs/CLI.md).

**Not sure which scan to run?** `sudo kitelon guide` asks what you want to find out, shows exactly what will run, and starts nothing until you agree. The web UI's Jobs page has the same goals. `kitelon explain nuclei` says what a tool finds and misses. See [docs/GUIDE.md](docs/GUIDE.md).

**Plugins:** Kitelon integrates external scanners as **plugins** with optional **addons** and content **packs**. See [docs/GLOSSARY.md](docs/GLOSSARY.md), [docs/PLUGINS.md](docs/PLUGINS.md), [docs/MODULARITY.md](docs/MODULARITY.md).

## Scan modes

| Mode | Description |
|------|-------------|
| `normal` | Default: DNS, port scan (naabu → nmap), service plugins, web scans on every HTTP(S) port found |
| `stealth` | Lightweight, WAF/IPS-aware enumeration |
| `web` | Web app scan on ports 80 + 443 |
| `web-deep` | Deep HTTP/HTTPS scan (optional ZAP) |
| `web-http` / `web-https` | Web stack on a single port (set `-p`) |
| `discover` | CIDR walk; scan each live host |
| `recon` | Subdomain enumeration, dnsrecon, archived URLs (gau) |
| `osint` | WHOIS, theHarvester, optional Shodan/Censys/metagoofil |
| `allports` | All TCP ports, then web on every HTTP(S) port found |
| `ports-only` | Full port scan without follow-on modules |
| `ports-quick` | Light port scan only |
| `port` | Single-port scan (set `-p`) |
| `vuln` | Vulnerability templates on web ports |
| `batch-ports` / `batch-web` / `batch-webdeep` / `batch-vuln` | Same as above, from `-f` target file |
| `batch-ports-fast` | Fast multi-target port scan from file |
| `full-audit` | OSINT, recon, web-deep, and vuln modules |

Run `sudo kitelon --help` for the full command reference.

## Configuration

- Template: `examples/kitelon.conf` (reference only: document all options; not copied by install)
- Local override: `kitelon.conf` in the installer directory (gitignored; used by install if present)
- Installed config: `/usr/share/kitelon/kitelon.conf`
- Runtime config: `/root/.kitelon.conf` (symlinked from install dir on Linux)
- DB password: `/root/.kitelon_db.conf` (chmod 600)
- API keys: `/root/.kitelon_api_keys.conf`
- Presets: `conf/` directory

**Scan depth.** `SCAN_DEPTH=quick|standard|deep` (default `standard`) sets how hard scans dig: the web brute-force wordlist (SecLists common.txt, raft-medium-directories, or raft-large-directories plus API endpoints), naabu's port range (top 1000 or all TCP), katana crawl depth, ffuf recursion, and top-50 UDP in deep. Presets: `stealth` = quick, `normal` = standard, `web` = deep (`-pr web`). The installer downloads the wordlists from a pinned SecLists commit and checks their sha256; it stops if that fails (set `KITELON_SKIP_WORDLISTS=1` for offline installs). Details: [docs/TOOLS.md](docs/TOOLS.md#scan-depth-scan_depth).

During install, if `kitelon.conf` exists in the installer directory it is used; otherwise the installer prompts for settings and creates one. See `examples/kitelon.conf` for a documented reference of all options. OSINT API keys (`SHODAN_API_KEY`, `CENSYS_*`) and recon limits (`GAU_MAX_URLS`, `SHODAN_MAX_RESULTS`, etc.) are configurable; preset `osint-deep` raises caps for lab use. PostgreSQL credentials are written to `/root/.kitelon.conf` and `/root/.kitelon_db.conf` when provided.

## Loot and workspaces

Scan output is stored under `/usr/share/kitelon/loot/workspace/<alias>/`.

## Updates

`kitelon -u` updates Kitelon from GitHub
([jonsjava/kitelon](https://github.com/jonsjava/kitelon), branch `main`):

```bash
sudo kitelon -u                  # show what would change, ask, then install
sudo kitelon -u -y               # don't ask
sudo kitelon -u --force          # reinstall even if up to date (or to downgrade)
sudo kitelon -u --force-stop     # install.sh flags are passed through
```

It keeps a clone in `/var/lib/kitelon/src`, fetches the branch into it, and
compares its `VERSION` and commit with what's installed. A new commit counts
as an update even without a version bump, and an older version is never
installed without `--force`. It then runs that clone's `install.sh force`,
with your `kitelon.conf` carried over. The install directory doesn't need to
be a git checkout. Nothing auto-updates; Kitelon only updates when you run this.

To follow another repository or branch, set these in `kitelon.conf` (or the
environment): `KITELON_UPDATE_REPO`, `KITELON_UPDATE_BRANCH`, and
`KITELON_SRC_DIR` for the clone's location.

### Safe upgrades (running scans aren't lost)

`sudo bash install.sh force` and `kitelon -u` now drain the job queue before
touching any files:

1. Pauses the queue. Queued jobs wait as `held`; running scans keep going.
2. Waits until no scan job or direct scan (`kitelon -t`, `kitelon-cli scan --sync`) is running.
3. Stops the worker units, installs, runs migrations.
4. Restarts the workers and resumes the queue, even if the install fails.

If the queue was already paused before the upgrade, it stays paused afterwards.
If the database migrations can't run, the queue also stays paused: workers won't
run jobs on an out-of-date schema. Fix the database, then run
`sudo kitelon db migrate && sudo kitelon upgrade resume`.

```bash
sudo bash install.sh force                        # wait as long as it takes
sudo bash install.sh force --drain-timeout 3600   # give up (nothing changed) after an hour
sudo bash install.sh force --force-stop           # stop running scans: queued ones are requeued and
                                                  # resume; direct CLI scans are stopped (re-run with -rr)
sudo bash install.sh force --no-drain             # old behavior: replace files in place
```

You can also control the queue by hand:

```bash
sudo kitelon upgrade status       # pause state, held jobs, running scans
sudo kitelon upgrade pause        # stop new work from starting
sudo kitelon upgrade drain        # pause + wait for running scans to finish
sudo kitelon upgrade resume
sudo kitelon upgrade stop-local   # stop direct scans on this host (not worker jobs)
```

The pause flag lives in PostgreSQL when the database is enabled, otherwise in
`/var/lib/kitelon/paused` (`KITELON_PAUSE_FILE`). Direct scans (`kitelon -t`,
`kitelon-cli scan --sync`) refuse to start while paused.

Running jobs heartbeat every 30s (`WORKER_HEARTBEAT_SEC`). When a worker is
stopped (upgrade, `systemctl restart`, reboot), it stops its running scans and
requeues them; they resume with `-rr` and skip their finished steps. A
shutdown doesn't count against a job's 3 attempts. A job whose worker
crashed is requeued by `recover` (at worker startup and every 5 minutes) once
its heartbeat is 10 minutes old (`WORKER_STALE_MINUTES`), or after 2 minutes
if it ran on the same host and its process is gone; after 3 such attempts
it's marked failed. A manual retry of a job starts a fresh scan.

**Docker:** recreating a container stops what's running in it, so drain first:

```bash
docker compose exec kitelon-worker kitelon upgrade drain
docker compose build && docker compose up -d
docker compose exec kitelon-worker kitelon upgrade resume
```

## Engine

The scan engine includes:

- **naabu** port discovery across all TCP ports, then **nmap** `-sV -sC` on just the open ones
- **httpx** for HTTP probing (set `HTTPX=1` in config) and finding web servers on any open port
- **ffuf** content discovery with auto-calibration and stack-aware extensions; **katana** crawling with JavaScript parsing
- **gowitness** for screenshots (needs Chrome or Chromium; the Docker image has it)
- **enum4linux-ng** and **smbmap** for SMB enumeration
- **nuclei v3** with templates under `/usr/share/kitelon/plugins/nuclei-templates/`
- **Resume scans** with `-rr` to skip steps that already produced loot

```bash
sudo kitelon -t example.com -w myscope -rr
```

Re-run `sudo bash install.sh force` after upgrading to pick up new tools. See [docs/TOOLS.md](docs/TOOLS.md) for upstream sources, versions, and CLI flags used by Kitelon.

## Data and reports

PostgreSQL (`kitelon` database) holds hosts, findings, jobs, schedules, and optional artifact blobs. Loot files stay on disk under `loot/workspace/<alias>/` during scans; the worker imports them when `LOOT_DB=1`.

- HTML workspace report at `kitelon-report.html`
- Subset PDF/HTML for selected hosts (Web UI checkboxes or `?hosts=` query params)
- CSV host table at `reports/host-table-report.csv`
- SSL/TLS via testssl.sh (`TESTSSL=1` or `--testssl`); reports in the Web UI. The `full-audit` mode runs testssl on every discovered HTTPS host, not just the apex target.
- All reports (scan, pentest workbook, SSL/TLS index and per-host) packed into one ZIP as PDF + HTML (PDF-only: `--pdf-only` / `--no-html` / `?html=false`): **Reports (ZIP)** on the workspace page, `GET /api/v1/workspaces/<alias>/reports.zip`, `sudo kitelon -w <alias> --reports-zip`, `kitelon-cli -c 'workspace reports <alias>'`, or `python3 bin/kitelon_report_bundle.py --loot-dir <dir> --workspace <alias>`
- Rebuild: `sudo kitelon -w <alias> --reimport`
- Active scan check: `sudo kitelon --is-running`; stop with `sudo kitelon --stop`

```bash
# Toggle in /root/.kitelon.conf
LOOT_DB="1"       # import loot into PostgreSQL
LOOT_REPORT="1"   # generate HTML + CSV reports
DB_ENABLED="1"    # PostgreSQL + schedules
LOOT_ARTIFACTS_DB="1"   # archive reports and loot files in PostgreSQL
LOOT_FS_MIRROR="1"      # also write artifacts to loot/ (set 0 for DB-only reports)
LOOT_FS_PRUNE="0"         # delete FS copies after DB archive (requires LOOT_FS_MIRROR=0)
```

### Workspace portability

Export or import a full workspace (hosts, findings, stats, archived artifacts):

```bash
sudo kitelon workspaces export myscope -o /tmp/myscope.zip
sudo kitelon --import-zip /tmp/myscope.zip --replace
sudo kitelon -w myscope --export
```

Web UI: **Export ZIP** on the workspace page; **Import workspace ZIP** on the home page.

### PostgreSQL setup

```bash
# 1. Create DB (once)
psql -U postgres -h 127.0.0.1 -c "CREATE DATABASE kitelon;"

# 2. Store password (never commit this file)
sudo cp /usr/share/kitelon/conf/kitelon_db.conf.example /root/.kitelon_db.conf
sudo chmod 600 /root/.kitelon_db.conf
# edit DB_PASSWORD=...

# 3. Migrate schema + start worker
sudo kitelon db test
sudo kitelon db migrate
sudo kitelon db migrate-artifacts
sudo systemctl enable --now kitelon-worker kitelon-worker-cron.timer
```

The default worker runs **two pools in one process**: a scan pool (one scan at a time) and a post-process pool (import + HTML/PDF reports, default 2 concurrent workers). Long scans no longer block report generation for other workspaces.

Optional split systemd units (disable `kitelon-worker` first):

```bash
sudo systemctl disable --now kitelon-worker
sudo systemctl enable --now kitelon-worker-scan kitelon-worker-post
```

Tune post-process concurrency via `WORKER_POST_CONCURRENCY` in `kitelon-worker.service` or `kitelon-worker-post.service`.

```bash
sudo kitelon db migrate-loot
```

### Web UI + job queue

```bash
sudo kitelon --web
# → http://127.0.0.1:8080

sudo kitelon jobs list
sudo kitelon jobs enqueue -t example.com -w myscope -m normal

# Recurring scan (requires -t, -w, DB_ENABLED=1)
sudo kitelon -t example.com -w myscope -s "0 2 * * *"
```

API key: set `WEB_API_KEY` in `/root/.kitelon_api_keys.conf` (sent as `X-API-Key`). If the file is empty, `kitelon --web` generates a key on first start.

**REST CRUD** (all JSON API routes require `X-API-Key`):

| Resource | Create | Read | Update | Delete |
|----------|--------|------|--------|--------|
| Workspaces | `POST /api/v1/workspaces` `{alias}` | `GET /api/v1/workspaces`, `GET .../{alias}` | `PATCH .../{alias}` `{alias}` | `DELETE .../{alias}?delete_loot=true` |
| Jobs | `POST /api/v1/jobs` | `GET /api/v1/jobs`, `GET .../{id}` | `PATCH .../{id}` pending only | `DELETE .../{id}?kill=true` if running |

CLI equivalents: `kitelon workspaces list|show|create|update|delete` and `kitelon jobs list|show|create|update|delete|retry`. The interactive console **`kitelon-cli`** exposes the same queue and enriched workspace views with chaining, session workspace, tab completion, and context help — see [docs/CLI.md](docs/CLI.md).

**Schedules:** `GET/POST /api/v1/schedules`, `GET/PATCH/DELETE /api/v1/schedules/{id}`: Web UI at `/schedules.html`.

**Reports:** `GET /api/v1/workspaces/{alias}/report.pdf` (scan report), `.../ssl-report.pdf`, `.../pentest-report.html`, and `GET /api/v1/workspaces/{alias}/reports.zip` which returns every report (scan, pentest workbook, SSL/TLS index and per-host) as PDF + HTML in one ZIP (`?force=true` to re-render PDFs, `?html=false` for PDFs only).

**Scanner imports:** `POST /api/v1/workspaces/{alias}/import/nessus` and `.../import/burp` (multipart file upload).

**Scan config:** `GET /api/v1/scan-config`: pass `options` when creating jobs or schedules (`resume`, `osint`, `recon`, `fullportscan`, `port`).

**Connection errors:** if migrate fails with `password authentication failed`, the password in `/root/.kitelon_db.conf` does not match the PostgreSQL user (default `DB_USER=postgres` in `/root/.kitelon.conf`). Fix credentials, then run `sudo kitelon db test` before migrate.

Optional PDF export (installed by `install.sh` as `pdfkit` + `wkhtmltopdf`):

```bash
# Single scan report -> PDF
python3 /usr/share/kitelon/bin/report.py --loot-dir /usr/share/kitelon/loot/workspace/myscope

# All reports (scan + pentest + SSL/TLS) -> PDF + HTML -> one ZIP (add --pdf-only / --no-html for PDFs only)
sudo kitelon -w myscope --reports-zip
kitelon-cli -c 'workspace reports myscope'
python3 /usr/share/kitelon/bin/kitelon_report_bundle.py --loot-dir /usr/share/kitelon/loot/workspace/myscope --workspace myscope
```

## Hooks

Optional post-scan hook: `/usr/share/kitelon/hooks/post-loot.sh`

## License

MIT: see [LICENSE.md](LICENSE.md). Use for **authorized security testing and education only**: [docs/LEGAL.md](docs/LEGAL.md).
