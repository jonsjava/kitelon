# Kitelon scan pipelines

The scan engine lives in `bin/kitelon_engine/` and runs through `bin/kitelon_scan.py` or `kitelon -t TARGET -w WORKSPACE`. Each **mode** maps to a handler in the pipeline registry (`bin/kitelon_engine/pipelines/registry.py`).

## Loot layout

```
loot/workspace/<alias>/
  manifest.json       # scan metadata + completed steps (resume)
  findings.jsonl      # findings from the latest scan (kept for existing readers)
  scan.log
  runs/
    latest.json         # pointer to the latest run (used by --resume)
    <scan_id>/
      run.json          # target, mode, job id, start/finish, status
      findings.jsonl    # findings emitted by this run only
      coverage.jsonl    # which host/port/tool this run covered, and how it went
  artifacts/
    nmap/<host>.xml
    ports/<host>.json
    web/<host>/...
    ssl/<host>-<port>.json
    recon/...
    tools/ffuf/...
    tools/katana/...
    tools/naabu/...
    screenshots/...
  reports/              # generated HTML/CSV/PDF
```

## Scan modes

| Mode | Handler | Behaviour |
|------|---------|-----------|
| `normal` | `simple.normal` | Optional recon/OSINT, port discovery (naabu → nmap), web on every HTTP(S) port |
| `stealth` | `simple.stealth` | Reduced threads, lighter port scan, single web port |
| `web` | `simple.web` | HTTP/HTTPS web stack only |
| `web-deep` | `webscan.run` | Web stack + optional ZAP |
| `web-http` / `web-https` | `simple.web_http` / `simple.web_https` | Single-port web stack |
| `recon` | `simple.recon` | Subdomain enum + light port scan |
| `osint` | `osint.run` | WHOIS + theHarvester |
| `discover` | `discover.run` | CIDR discovery (nmap host sweep: ping, ARP, common ports), then normal subset per live host |
| `allports` | `simple.allports` | naabu all ports → nmap (or nmap `-p-`), then web on every HTTP(S) port |
| `ports-only` | `simple.ports_only` | Full port scan, no follow-on plugins |
| `ports-quick` | `simple.ports_quick` | Light port scan only |
| `port` | `simple.port` | Single-port nmap |
| `vuln` | `simple.vuln` | httpx + nuclei on 80/443 |
| `batch-ports` | `batch.batch_ports` | All-port scan from `-f` target file |
| `batch-web` | `batch.batch_web` | Web scan from target file |
| `batch-webdeep` | `batch.batch_webdeep` | Deep web scan from target file |
| `batch-vuln` | `batch.batch_vuln` | Vuln scan from target file |
| `batch-ports-fast` | `batch_fast.run` | Fast multi-target port scan from file |
| `full-audit` | `full_audit.run` | OSINT + recon + web-deep + vuln, plus an SSL/TLS (testssl + tlsx) sweep over every discovered host with 443 open, not just the apex |

## Options

| Flag | Effect |
|------|--------|
| `-rr` / `--resume` | Skip steps recorded in `manifest.json` or with existing artifacts |
| `-o` / `--osint` | Run OSINT plugins during `normal` |
| `-re` / `--recon` | Run recon plugins during `normal` |
| `-fp` / `--full-port` | Full port scan during `normal` |
| `ENABLE_VULNERS` / `ENABLE_OS_DETECT` | nmap `vulners.nse` CVE findings and `-O` OS fingerprint (default on; off in stealth) |
| `--testssl` | Force testssl on HTTPS |
| `--ffuf` | Enable ffuf path discovery (also `ENABLE_FFUF=1`) |
| `--preset` | Load overrides from `conf/presets/<name>.conf` |
| `-p` / `--port` | Limit to one port (`port`, `web-http`, `web-https`) |
| `-f` / `--target-file` | Target list for `batch-*` modes |

## Findings

Findings are written to `findings.jsonl` as JSON lines:

```json
{"severity":"high","name":"...","hostname":"example.com","url":"https://example.com/","evidence":"...","source":"nuclei","source_file":"findings.jsonl"}
```

`kitelon_loot.py` imports these into PostgreSQL on post-scan `loot_process` jobs.

Tool wrappers get their writer from `ctx.finding_writer()`. It appends each finding to
the workspace `findings.jsonl` and to the current run's `runs/<scan_id>/findings.jsonl`,
stamped with `scan_id`.

## Scan runs and coverage

Every scan gets a run record under `runs/<scan_id>/` (see the loot layout above).
`run.json` holds the target, mode, queue job id, start and finish times, and a status:
`running`, `completed`, `failed`, or `interrupted` (SIGTERM / Ctrl-C).

`--resume` continues a run instead of starting a new one: a queue job resumes the
latest run with its own job id, and a manual `-rr` resumes the workspace's latest run
if it has the same target and mode. `batch-*` and `discover` sub-scans share their
parent's run.

`coverage.jsonl` has one line per tool step:
`{"host", "port", "source", "status", "step", "at"}`. `source` is the same value the
tool puts on its findings (`nuclei`, `nikto`, `header_check`, `nmap-vulners`, ...).
`status` is:

| Status | Meaning |
|--------|---------|
| `ok` | The tool ran to completion |
| `failed` | The tool is missing or exited with an error |
| `skipped` | Skipped on resume because its output already existed |
| `unknown` | Ran, but its result can't tell success from "not run" |

Only `ok` coverage means the run looked: a finding that an `ok` step didn't reproduce
can be treated as fixed, but a missing or failed tool never fixes anything. When you
add a step, pass `host=`, `source=` and `port=` to `_run_step` (or call
`runs.record_coverage` yourself), and return `True`/`False` from the wrapper so the
status is accurate.

The importer writes one `scan_runs` row per run, with its status, job id,
coverage and findings count (migration `007_scan_run_records`). Loot from before per-run
records falls back to `manifest.json`.

## Passive checks

HTTP security header analysis is in `bin/kitelon_engine/checks/headers.py` (HSTS, CSP, cookies, CORS, X-Frame-Options).

## Plugin registry

Integrated tools are **plugins** ([GLOSSARY.md](GLOSSARY.md)). Enablement is declared in [`conf/plugins/registry.json`](../conf/plugins/registry.json) and loaded by [`plugin_registry.py`](../bin/kitelon_engine/plugin_registry.py).

| Pipeline | Hook module | Status |
|----------|-------------|--------|
| `recon` | [`pipeline_hooks/recon.py`](../bin/kitelon_engine/pipeline_hooks/recon.py) | Registry-driven |
| `osint` | `pipelines/osint.py` | Inline (registry documented) |
| `web` / `port` | `pipelines/steps.py` | Inline (registry documented) |

Content **packs** (e.g. Metasploit scanners) load from [`conf/packs/`](../conf/packs/) via [`pack_loader.py`](../bin/kitelon_engine/pack_loader.py). See [MODULARITY.md](MODULARITY.md).

## Plugin wrappers

Subprocess wrappers live in `bin/kitelon_engine/tools/`:

| Wrapper | Config toggle | Notes |
|---------|---------------|-------|
| nmap, httpx, nuclei, subfinder, testssl, wafw00f | `ENABLE_*` | Core web/port pipeline |
| gobuster/dirsearch | `ENABLE_DIRSEARCH`, `ENABLE_GOBUSTER` | Path brute |
| ffuf | `ENABLE_FFUF` / `--ffuf` | JSON hits → `discovered_urls` |
| webtech | `ENABLE_WEBTECH` | Web tech fingerprint |
| gowitness | `ENABLE_GOWITNESS` | Screenshots |
| nikto | `ENABLE_NIKTO` | Web vuln scan |
| naabu, dnsx, katana, tlsx | `ENABLE_NAABU`, etc. | Optional PD toolchain |
| enum4linux-ng, smbmap, ssh-audit | SMB/SSH passes | When ports 445/22 open |
| ZAP | `web-deep` mode | JSON → `findings.jsonl` |

Presets: `conf/presets/{normal,stealth,web}.conf`. See [DEVELOPMENT.md](DEVELOPMENT.md) for local pytest.

Full plugin inventory: [PLUGINS.md](PLUGINS.md).
