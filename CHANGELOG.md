# Changelog

All notable changes to Kitelon are documented here.

## [1.0.1] - 2026-12-28

### Added
- Screenshots work in the Docker image, which now includes Google Chrome (about 520 MB). The browser runs as an unprivileged user. Elsewhere, the installer adds Chromium where the distribution packages it; on Ubuntu and Pop!_OS, install Chrome or Chromium yourself. A page can load content from other sites, so a screenshot may contact servers outside your scope; set `ENABLE_GOWITNESS="0"` to turn screenshots off.
- The Docker image starts through `tini`, which clears up finished processes that Chrome leaves behind.

## [1.0.0] - 2026-12-28

### Added
- The README now promises that Kitelon will never go closed source and never have a paid version.

### Security
- `OUT_OF_SCOPE` now applies to every scan. Before, scans from the queue, web UI, API, schedules and `kitelon-cli` only honoured it for `discover`, and hosts found by recon were never checked. A scan whose target is out of scope fails with a message and sends nothing. `batch-*` skips the matching targets, and recon drops matching hosts before any later tool sees them. A job's own options can't switch it off.
- `OUT_OF_SCOPE` ignores upper and lower case.
- `OUT_OF_SCOPE` entries in the install directory's `kitelon.conf` and in `/root/.kitelon.conf` are combined. Before, an empty `OUT_OF_SCOPE=()` in the second silently cancelled the first.
- The `kitelon` script no longer uses a shared file in `/tmp` for the scope check, where two scans started together could affect each other.

### Fixed
- ZAP results are imported. `web-deep` and `full-audit` ran a sample script that never saved its results, so ZAP findings never appeared. Kitelon now drives ZAP itself: set `ZAP_ADDRESS` (and `ZAP_API_KEY`) to turn it on. **If you already run ZAP for Kitelon, you need to set `ZAP_ADDRESS`.** ZAP stays on the scanned site, and the `zapv2` package is no longer needed.
- Metasploit checks work in the Docker image. They all crashed there, because msfconsole runs as its own user and couldn't read the scripts Kitelon wrote. A crashed check is now recorded as failed; before, it counted as covered.
- An open Redis found by Metasploit is reported as a high-severity finding.
- When nuclei gives up on a server that keeps failing to answer, the log says so and the step counts as failed. Before, it looked like a clean result.
- Security headers are checked on HTTPS sites with a self-signed or expired certificate.
- The log says why a screenshot failed. gowitness needs Chrome or Chromium, which the Docker image doesn't include.
- Reports list paths found by ffuf, use `https://` for TLS sites on unusual ports, name TLS findings that were only a value (such as "T"), and no longer count a scanned range as a host.
- testssl runs that finished were often recorded as failed, because testssl uses small exit codes for minor oddities.
- webtech recognised nothing, or crashed, for up to 30 days after its database download failed. It now falls back to its bundled database.

## [0.8.2] - 2026-12-28

### Security
- PDF export no longer lets `<meta>` tags in a report's HTML set wkhtmltopdf options (CVE-2025-26240 in `pdfkit`, which has no fixed release).

### CI
- The `vet` check never looked any package up in the known malicious packages database, because the lookup needs exact versions and ours are mostly unpinned. It now resolves exact versions first, and fails if the lookups break. SafeDep has no record of many recent versions; the log lists those. This replaces SafeDep's GitHub Action with our own step. Packages that only `install.sh` installs still aren't checked.

## [0.8.1] - 2026-12-28

### Fixed
- SSL/TLS findings were added again every time reports were generated, so counts kept growing. Each report run now replaces them. To clear existing duplicates, re-import the workspace (`kitelon -w WORKSPACE --reimport`).
- Downloading a workspace PDF before its report existed said "queued job #N", but no job was queued.
- `kitelon workspaces update ALIAS --rename NEW` renamed the workspace and then crashed. It also accepts `--json` now.
- Renaming a host left its services, technologies, web endpoints and URLs under the old name.
- testssl severities outside the usual list (such as `warned`) were stored as UNKNOWN.
- `kitelon-cli`: Tab after `workspace show` offers workspace names, then what to show.

### CI
- Tests run against a real PostgreSQL, the REST API, the console and every scan mode (with stand-ins for the external tools). CI fails below 85% line coverage of `bin/`. `bin/zap-scan.py`, a third-party sample, isn't counted.

## [0.8.0] - 2026-12-28

### Pick a scan by goal
- `kitelon guide` asks what you want to find out (what's on my network, is my website vulnerable, are my certificates okay, and so on), shows the tools, how intrusive the scan is and the exact command, and starts nothing until you say yes. It accepts pasted URLs. The same command in `kitelon-cli` queues the scan.
- The web UI's Jobs and Schedules forms ask the same questions first and show the plan before queueing. Modes and options are still there under "Choose the scan mode myself".
- `kitelon explain [TOOL]` says what a tool finds, what it misses, how to read its results and whether it's switched on.
- `kitelon guide next -w WORKSPACE` sums up the latest scan: what to look at first, which tools didn't run properly, and what to try next. Scans started with `kitelon` show it when they end.
- New [docs/GUIDE.md](docs/GUIDE.md), generated from the same data. New presets: `inventory`, `tls` and `gentle`. API: `goals` in `GET /api/v1/scan-config`, and `POST /api/v1/scan-plan`.

### Fixed
- `discover` never scanned a range: the `/24` was dropped, so `10.0.0.0/24` scanned only `10.0.0.0`. It now runs an nmap host sweep (ping, ARP and common ports) over the whole range and scans each host that answers, up to `MAX_HOSTS`. Hosts that ignore all of those are skipped; scan them by address. Addresses matching `OUT_OF_SCOPE` are left out. **If you have `discover` schedules, they will now scan the whole range and take much longer.**

### Scan runs
- Each scan now keeps its own record under `loot/workspace/<alias>/runs/<scan_id>/`: `run.json` (target, mode, queue job id, start/finish, status `running`/`completed`/`failed`/`interrupted`), `findings.jsonl` (only this run's findings, each stamped with `scan_id`), and `coverage.jsonl` (which host, port and tool the run covered, and whether the tool actually ran: `ok`, `failed`, `skipped`, `unknown`). This is the groundwork for a findings lifecycle (first/last seen, fixed, reopened) and diffs between scans. See [docs/PIPELINES.md](docs/PIPELINES.md#scan-runs-and-coverage).
- `--resume` continues the run it resumes instead of starting a new one: a requeued queue job finds the run with its job id; a manual `-rr` continues the workspace's latest run for the same target and mode. `batch-*` and `discover` sub-scans share their parent's run (and job id).
- A scan stopped with SIGTERM (worker shutdown, upgrade drain) or Ctrl-C is recorded as `interrupted`.
- The importer writes one `scan_runs` row per run, with new `status`, `job_id`, `coverage_json` and `findings_count` columns (migration `007_scan_run_records`; run `sudo kitelon db migrate`, which the installer does). `scan_runs` are listed newest first by start time. Older loot without `runs/` still imports from `manifest.json`.
- Run records are archived with the workspace's other loot (`runs/*/*`), so they're included in workspace export ZIPs.
- The HTTP header check now reports an unreachable URL as not run instead of "no findings".

### Python 3.13
- Python 3.13 is supported: CI runs lint and tests on 3.12 and 3.13, and the slim dev image (`docker/Dockerfile.dev`) uses 3.13. The main image stays on Ubuntu 24.04's Python 3.12.
- `install.sh` installs `setuptools<82` when `pkg_resources` is missing. The `shodan` command and dirsearch need it, and setuptools 82 removed it.

### Broken tools fixed
- webtech never worked in the Docker image: it crashed because `~/.local/share` didn't exist. Kitelon now creates it. Its results are also parsed now; the parser expected a different JSON layout, so detected technologies were never imported or used to pick ffuf extensions.
- theHarvester: pip installed a 0.0.1 stub with no `theHarvester` command. `install.sh` now installs release 4.11.1 from GitHub in its own virtualenv (Python 3.12+).
- metagoofil: replaced the 2015 Python 2 version with the maintained Python 3 fork (`opsdisk/metagoofil` v1.5.1) in its own virtualenv. Existing clones are switched over. Found URLs are saved to `urls.txt` and `summary.json`. Google often blocks its searches, so an empty result doesn't mean the site has no files; the scan log says so.
- A theHarvester or metagoofil timeout is logged instead of ending the scan.
- dirsearch and theHarvester were skipped as "not found" after a full install: the last install step took execute permission off every plugin. `bin/permissions.sh` now keeps it on the plugins that `/usr/local/bin` links to.

## [0.7.1] - 2026-12-19

### Install / Docker
- Go 1.27.3 -> 1.27.5 (`KITELON_GO_VERSION` and the pinned tarball sha256s in `install.sh`). Fixes six HIGH Go stdlib CVEs (CVE-2026-97044, -97047, -97048, -97049, -97050, -97053) that Trivy found in the image's Go toolchain, which blocked publishing the 0.7.0 image. 0.7.0 was tagged but its image was never pushed; use 0.7.1.

## [0.7.0] - 2026-12-19

### Scan depth
- New `SCAN_DEPTH=quick|standard|deep` (default `standard`) in `kitelon.conf` and presets (`stealth` = quick, `normal` = standard, `web` = deep). It picks the web brute-force wordlist, naabu's port range, katana depth, ffuf recursion, and UDP scanning.
- Wordlists: quick = SecLists `common.txt` (~4.7k), standard = `raft-medium-directories` (~30k), deep = `raft-large-directories` + `api/api-endpoints` (~62k). Previously every scan used an 8-entry list unless the installer's download happened to work.
- `install.sh` downloads the wordlists from a pinned SecLists commit, checks each sha256, and stops the install if a download or check fails (`KITELON_SKIP_WORDLISTS=1` skips this for offline installs). The repo's `wordlists/web-brute-common.txt` is now the real SecLists `common.txt`. SecLists attribution added to `NOTICE.md`.

### Port discovery
- naabu is on by default (`ENABLE_NAABU=1`) and scans all TCP ports (top 1000 for quick and `stealth` mode); nmap `-sV -sC` then scans only the ports naabu found instead of a blind `-p 1-10000`. Without naabu, or if it finds nothing, nmap scans its old range.
- Deep adds an nmap top-50 UDP scan (`artifacts/nmap/<host>-udp.xml`, `udp_ports` in `artifacts/ports/<host>.json`).
- `-rr` resume skips naabu, nmap and the UDP scan when they already finished, and reuses naabu's ports if nmap was interrupted.
- Fix: stealth and `discover` passed nmap `-F` together with `-p`, which nmap rejects; `-F` is now only used without an explicit port list.

### Web
- `normal`, `stealth` and `allports` run the web stack on every HTTP(S) service, not only ports 80 and 443. Ports and schemes come from nmap service names (`http`, `https`, `ssl/http`, `http-proxy`, …) plus an httpx sweep of the open ports. `full-audit` runs SSL/TLS checks on every https port of discovered hosts.
- The web stack uses the right scheme per port (e.g. https on 8443) and runs testssl/tlsx on every https port. `web-https -p 8443` now uses https.
- ffuf is on by default (`ENABLE_FFUF=1`), with `-ac` auto-calibration plus a soft-404 filter (a status/words/lines shape seen on 50+ non-redirect paths, such as a bot-challenge page, is dropped from the results), extensions chosen from the detected stack (webtech/httpx), and recursion depth 1 in deep. When ffuf is enabled and installed, dirsearch/gobuster no longer run on the same port.
- katana: depth 3 (2 in quick), `-jc` JavaScript crawling, `-kf all` known files, scoped to the scanned host (`-fs fqdn`). Still off by default (`ENABLE_KATANA`).
- Fix: the engine ran pip's `httpx` client (which installs `/usr/local/bin/httpx` over the ProjectDiscovery link) instead of ProjectDiscovery httpx, so HTTP probes found nothing. Tools are now looked up in Kitelon's Go bin directory (`KITELON_GOBIN`, default `/usr/local/share/kitelon-go/bin`) first, and `install.sh` relinks the Go tools after the pip installs.
- Fix: katana was called with `-json`, which katana 1.x rejects; it now uses `-jsonl` and logs a failed run.

### SSL/TLS
- Fix: testssl.sh produced nothing in the Docker image because the image had no `hexdump` (testssl exited 244 with "You need to install hexdump"). `install.sh` now installs it: `bsdextrautils` on Debian/Ubuntu (`bsdmainutils` on older releases) and `util-linux` on RPM, Arch and SUSE. It warns if hexdump is still missing.
- A failed testssl run is now logged with its exit code and the last lines of its stderr, instead of failing silently. The output directory is created before testssl runs.

### CI
- CI runs `ruff check` (ruff pinned to 0.17.8 in `requirements-dev.txt`) before pytest, and the existing lint errors are fixed. Rules that would break Python 3.10 hosts (e.g. Ubuntu 22.04) are disabled in `pyproject.toml`.

## [0.6.0] - 2026-11-06

### Upgrades
- `kitelon -u` now updates from GitHub (`jonsjava/kitelon`, branch `main`) instead of requiring the install directory to be a git checkout with a remote. It keeps a clone in `/var/lib/kitelon/src` (outside the install directory, so fetching never touches running code), compares `VERSION` and commit with the install, asks, and runs the clone's `install.sh force` with your `kitelon.conf` carried over. A new commit without a version bump is still an update; an older version needs `--force`. New flags: `-y`, `--force`; `install.sh` flags pass through. Settings: `KITELON_UPDATE_REPO`, `KITELON_UPDATE_BRANCH`, `KITELON_SRC_DIR` (`bin/kitelon_update.sh`). Installs record their commit in `SOURCE_COMMIT`.
- `install.sh force` and `kitelon -u` drain the job queue before replacing files: it pauses the queue, waits for running scans (worker jobs and direct CLI scans) to finish, stops the worker units, installs, then restarts them and resumes the queue, including when the install fails. New flags: `--drain-timeout SEC` (abort with nothing changed), `--force-stop` (interrupt running scans; they're requeued and resume), `--no-drain` (previous behavior).
- An upgrade leaves a queue that was already paused (e.g. by `kitelon upgrade pause`) paused, and keeps the queue paused if database migrations didn't run.
- `--force-stop` also stops a running `kitelon-worker-cron.service` tick (its scan is requeued) and direct CLI scans (re-run them with `-rr`). `--drain-timeout` must be a number of seconds.
- New `kitelon upgrade status|pause|resume|drain|is-paused|stop-local` command and `upgrade status|pause|resume` in kitelon-cli (`bin/kitelon_upgrade.py`).
- Queue pause is stored in PostgreSQL when the database is enabled, otherwise in `/var/lib/kitelon/paused` (`KITELON_PAUSE_FILE`). While paused, queued and newly enqueued jobs get the new `held` status, so no worker (including pre-0.6.0 workers) claims them. Direct scans (`kitelon -t` and `kitelon-cli scan --sync`) refuse to start, and running ones hold up the drain. Pausing waits for in-flight enqueues so none slips in as `pending`.
- `kitelon upgrade` exits 64 on bad arguments (previously argparse's 2, which callers read as "drain timed out"). An interrupted drain only resumes a pause it made.

### Jobs
- Interrupted jobs are requeued instead of failed: `recover` requeues a running job whose heartbeat is older than `WORKER_STALE_MINUTES` (default 10), or, for a job claimed on the same host, whose process has exited (after a 2-minute grace). A job that is still heartbeating is never touched, however long it runs, so `recover` no longer kills healthy long scans after 180 minutes (`WORKER_STUCK_MINUTES` is gone). Scan jobs come back resuming (`-rr`) and skip finished steps. A job is marked failed after 3 attempts.
- `recover` never signals a PID it can't verify as this job's process on this host (`jobs.worker_host` plus the process command line), so it can't kill an unrelated process that reuses the number, e.g. from the Docker recover sidecar.
- Each run owns its job: result, heartbeat and requeue writes only apply to the run that claimed it. If `recover` requeues a job while its old run is still going (e.g. after a long database outage), the old run is stopped on its next heartbeat and its result is discarded, so a scan never runs twice at once.
- The resume flag is stored separately from a job's scan arguments, so a manual retry starts a fresh scan, and jobs created with `options` resume correctly.
- Migrations `005_job_resilience` (`jobs.heartbeat_at`, `jobs.attempts`, `kitelon_settings` table) and `006_job_owner` (`jobs.worker_host`). Run `sudo kitelon db migrate` (the installer does this). Workers wait, without running jobs, until migrations are applied.
- `held` jobs can be edited, retried and cancelled like `pending` ones, including Edit in the web UI. The API returns a new job's real status (`held` while paused) instead of always `pending`.

### Worker
- Workers write a per-job heartbeat every 30s while a job runs (`WORKER_HEARTBEAT_SEC`).
- On SIGTERM/SIGINT the worker (including a `run-once` cron tick) stops claiming jobs, stops the running jobs' processes, and requeues them instead of marking them failed; this doesn't use up one of the job's attempts. It waits up to `WORKER_SHUTDOWN_GRACE_SEC` (default 60) before forcing them. The systemd units set `TimeoutStopSec=90` and the Docker worker gets `stop_grace_period: 90s` to allow for this.
- The worker runs `recover` once at startup, so jobs orphaned by a crash or reboot are requeued right away.
- The worker doesn't claim jobs while the queue is paused, even if some are still `pending`.

## [0.5.2] - 2026-11-04

### Reports
- The all-reports ZIP now includes the HTML version of every report alongside its PDF (`kitelon-report.html`/`.pdf`, `pentest-report.*`, `ssl-report.*`, `ssl-<host>-<port>.*`). Opt out with `--pdf-only` (bash), `--no-html` (kitelon-cli and `bin/kitelon_report_bundle.py`), or `?html=false` (API).
- If PDF rendering is unavailable (no `pdfkit`/`wkhtmltopdf`), the ZIP still exports with the HTML versions and a `MISSING-PDFS.txt` listing what couldn't be rendered, instead of failing.
- Web UI button renamed to **Reports (ZIP)**.

## [0.5.1] - 2026-11-03

### CI / Docker
- Fix `docker-publish` failing with "no space left on device" during the image build. `docker-publish` and `docker-weekly` now free ~25-30 GB of preinstalled runner toolchains (.NET, Android, GHC, CodeQL, ...) before building.
- `docker-publish`: add `workflow_dispatch` for manual runs. The image tag is the optional `version` input, else `v` + `VERSION`; tag pushes still use the tag name.
- Dockerfile: clear Go module/build caches, pip/apt caches and `/tmp` in the `install.sh` layer so they are not shipped in the image.

## [0.5.0] - 2026-11-03

### Reports
- All-reports PDF bundle: render the scan report, pentest workbook, SSL/TLS index, and each per-host SSL/TLS report to PDF and pack them into one ZIP. Available from every surface: **Reports PDF (ZIP)** button on the workspace page, `GET /api/v1/workspaces/<alias>/reports.zip`, `kitelon -w <alias> --reports-zip [--output PATH]` (bash), `workspace reports <alias> [-o OUT] [--force]` (kitelon-cli), and `bin/kitelon_report_bundle.py`. Reports that are unavailable (e.g. no SSL data) are skipped; a missing PDF toolchain returns 503.

### Scanning
- `full-audit` now runs an SSL/TLS (testssl + tlsx) check on every recon-discovered host with port 443 open, not just the apex target. Added a reusable `ssl_stack` pipeline step.

### Install / Docker
- Bump Go toolchain to 1.27.3 (pinned tarball SHA256 updated) for CVE-2026-111943, CVE-2026-78667, CVE-2026-78669, and CVE-2026-97031 in Go stdlib.

### CI
- `vet`: run the vet-action step only on push / pull_request. The action throws "Unsupported event type: workflow_dispatch" (manual docker-weekly runs failed) and does nothing on schedule.
- `docker-weekly`: build with `no-cache: true` (still writes the GHA cache). Every layer was restored from cache, so the weekly refresh never re-ran `apt-get full-upgrade` or `install.sh` and kept shipping stale packages (e.g. certifi 2026.7.22, GHSA-6q48-6c7w-9gw2), failing the Trivy scan.

## [0.4.0] - 2026-09-07

### Web UI
- Sleek dark theme refresh (evolved custom CSS; no JS framework bundler).
- Workspaces home: summary strip, collapsible create/import panel, severity donut charts (ring = findings by severity, center = risk score), 30s incremental stat refresh.
- Jobs page: incremental table updates on poll (status pills, no full tbody rebuild); running-row pulse animation.
- Shared header nav via `KitelonUI.renderNav()` across all pages.
- Chart.js doughnut helper in `web/static/charts.js`.
- Fix Web UI API key loading: always source `/root/.kitelon_api_keys.conf`; unset empty `WEB_API_KEY` before startup.

## [0.3.9] - 2026-09-06

### Install / Docker
- Reorder `install.sh`: loot workspace layout and theHarvester pip run after `python3`/`pip` are installed.
- Kali-only apt for `theharvester`; Ubuntu uses pip. Skip `enum4linux-ng` apt unless the package exists (Kali or `apt-cache show`).
- PEP 668: drop pip self-upgrade on Debian/Ubuntu; use `--ignore-installed` for dirsearch and enum4linux-ng requirements.
- Skip `systemctl daemon-reload` when `KITELON_DOCKER=1` or running inside Docker.
- Pin Go 1.27.0 tarball SHA256 for linux/darwin amd64 and arm64 (fallback to go.dev JSON for other arches).
- Upgrade-safe plugin/git installs: fetch+reset fallback, wrapper helpers that replace dangling symlinks (testssl.sh, enum4linux-ng).
- Go tools install to `$GOPATH/bin` and symlink into PATH (fixes re-install when `/usr/local/bin` already has symlinks).
- Upgrade pip `cryptography` to >=50.0.0 (and `pyOpenSSL` with it) after plugin requirements so Trivy no longer fails publish on CVE-2026-69247, CVE-2026-69249, and GHSA-537c-gmf6-5ccf.
- Fix stale `*.dist-info` prune regex so leftover pip METADATA dirs are actually removed.

### CI
- Document `main` branch protection: PRs required; `test`, `vet`, and `clamav` must pass before merge.

## [0.3.8] - 2026-09-06

### Docker / CI
- Publish `jonsjava/kitelon` to Docker Hub on `v*` tags after `test`, `vet`, and `clamav` succeed (reusable jobs; image build does not start until they pass).
- Weekly rebuild workflow: Sunday 06:00 UTC `apt full-upgrade`, Trivy scan, push `latest` and `weekly-YYYY-MM-DD`.
- Trivy HIGH/CRITICAL gate with intended-finding filters: path-scoped `.trivyignore.yaml` (Metasploit / Go-module test secrets), `security/trivy-intended.rego` (`linux-libc-dev`, pdfkit, dirsearch crates, scanner modules), and `trivy.yaml` skip-files for pinned Go binaries.
- ClamAV workflow chowns `/var/lib/clamav` after cache restore so `freshclam` can write temp files.
- GitHub Actions on Node 24 runtimes (`checkout@v5`, `cache@v5`, `setup-python@v6`, Docker actions `@v4`/`@v7`, `vet-action@v1.1.12`).

### Docker image
- Dedicated `kitelon` Metasploit DB user; `install.sh` bootstraps that user in containers so cached layers and older tags initialize `msfdb` correctly.

## [0.3.7] - 2026-09-06

### CI
- GitHub Actions `test` (pytest), `vet` (SafeDep), and `clamav` (ClamAV) workflows with README badges.
- Docker Hub publish workflow on version tags (Trivy scan before push).

## [0.3.6] - 2026-09-06

### Modularity (plugin / addon / pack)
- Plugin registry: `conf/plugins/registry.json`, `bin/kitelon_engine/plugin_registry.py`
- Pack loader: `conf/packs/`, `bin/kitelon_engine/pack_loader.py`
- Metasploit default scanner **pack**: `conf/packs/metasploit/scanners.json`
- Recon pipeline driven by registry + `pipeline_hooks/recon.py` (respects per-plugin `ENABLE_*` flags)
- Docs: `GLOSSARY.md`, `MODULARITY.md`, `PLUGINS.md`; updated `TOOLS.md`, `PIPELINES.md`, `DEVELOPMENT.md`, `README.md`

### Storage
- Artifact retrieval validates stored size against `LOOT_ARTIFACT_MAX_BYTES`
- `store_file_from_disk` canonicalizes paths before computing relative paths

### Workspace
- Workspace alias normalization applies Unicode NFC before slash/space folding

### Tests
- `test_pack_loader.py`, `test_plugin_registry.py`, `test_recon_hooks.py`

## [0.3.5] - 2026-09-04

### OSINT / recon
- Engine hooks: **dnsrecon**, **gau**, optional **metagoofil**, **Shodan**, **Censys** (upstream tools only)
- Conservative defaults in `kitelon.conf`; raise limits via config or `--preset osint-deep`
- Presets: `osint-conservative`, `osint-deep`
- Loot artifacts under `artifacts/recon/`: `dnsrecon.json`, `gau-urls.txt`, `shodan.json`, `censys.json`, `metagoofil/`

### Install
- `install.sh`: dnsrecon (apt), metagoofil git plugin, gau (Go), `shodan` + `censys` pip packages

### CLI
- `kitelon` bash driver: forward `-o`, `-re`, and `--preset` to the engine
- `kitelon-cli`: scan flags use short forms (`-o`, `-re`, `-pr`, …); descriptive tab completion for targets, modes, presets, workspaces, and ports; expanded help and README coverage

## [0.3.4] - 2026-09-01

Initial public release (0.3.4).

### Platform
- CLI `kitelon` / `kitelon-cli`, Python package `kitelon_engine`, install path `/usr/share/kitelon`
- Env `KITELON_*`, systemd `kitelon-worker*`, PostgreSQL database `kitelon`
- `VERSION` file as the single source for the CLI and API version string
- Authorized-use policy: [docs/LEGAL.md](docs/LEGAL.md), acknowledgement prompt, `bin/kitelon_ui.sh`, `bin/kitelon_authorization.sh`

### Scan engine
- Python pipelines in `bin/kitelon_engine/` invoked by `bin/kitelon_scan.py`
- Workspace is required. Queue, worker, and engine reject scans without one; loot is written under `loot/workspace/<alias>/`
- Loot layout: `manifest.json`, `findings.jsonl`, `artifacts/`
- Presets under `conf/presets/`; `ENABLE_*` tool toggles in config
- Engine tools include nmap, httpx, nuclei, ffuf, webtech, gowitness, naabu, dnsx, katana, tlsx, nikto, wafw00f, Metasploit auxiliary modules, testssl.sh

### Data, jobs, and UI
- PostgreSQL for hosts, findings, artifacts, job queue, and schedules
- JSON API and Web UI (`127.0.0.1:8080`): workspaces, jobs, schedules, reports, ZIP export/import
- Split or combined workers (`kitelon-worker`, `kitelon-worker-scan`, `kitelon-worker-post`)
- Rotating logs under `/var/log/kitelon`
- Docker stack: `Dockerfile`, `docker-compose.yml`, `docker/entrypoint.sh`

### Operator notes
- README documents project motivation and independence from Sn1per
- `kitelon workspaces create <alias>` and `kitelon jobs list --limit` treat extra args as command arguments, not scan flags
- `ensure_workspace` creates the loot layout so new workspaces are not pruned on list
- `GET /api/v1/workspaces` syncs from disk without deleting workspace rows
- API requires `WEB_API_KEY` on all binds (generated on first start if missing); job scan args are allowlisted
- Workspace loot paths are rebuilt from the alias and confined under `loot/workspace/`
- Local tests: `PYTHONPATH=bin pytest tests/`
