# kitelon-cli

Interactive console for workspaces, jobs, schedules, and scans. Uses the same PostgreSQL queue as the Web UI and `kitelon` bash driver.

## Launch

```bash
sudo kitelon-cli
sudo kitelon-cli -c 'db test'
sudo kitelon-cli --no-intro -c 'jobs list --limit 5'
```

Chain with `;` (always continue) or `&&` (continue on success):

```text
kitelon> workspace create demo && use demo && scan -t scanme.nmap.org -m normal
kitelon[demo]> scan -t example.com -m normal -o -re -pr osint-deep
kitelon[demo]> scan -t example.com && jobs wait --last
```

## Not sure what to run?

`guide` asks what you want to find out, shows what the scan will run, and queues it only when you say yes. `guide next` sums up the workspace's latest scan. `explain <tool>` says what a tool finds and misses. All goals: [GUIDE.md](GUIDE.md).

```text
kitelon> guide
kitelon> guide website -t www.example.com -l quick
kitelon[demo]> guide next
kitelon> explain nuclei
```

## Session

```text
use <workspace>          # default -w for scan/jobs/schedule
context                  # show workspace + last job id
```

## Commands (summary)

| Command | Purpose |
|---------|---------|
| `scan -t TARGET [-w WS] [-m MODE] [opts] [--sync] [--wait]` | Queue or run scan (`--sync` = foreground) |
| `guide [GOAL] [-t TARGET] [-l LEVEL] [-p PORT]` | Pick a scan by goal; `guide next` after one |
| `explain [TOOL]` | What a tool finds, misses and needs |
| `workspace list\|show\|create\|update\|delete\|rename-host` | Workspace CRUD |
| `workspace reports <ALIAS> [-o OUT] [--force] [--no-html]` | Pack all reports (scan, pentest, SSL/TLS) into one ZIP as PDF + HTML |
| `upgrade status\|pause\|resume` | Job-queue pause state; pause/resume around an upgrade (bash: `kitelon upgrade drain` waits for running scans) |
| `workspace show ssl [HOST] [--open]` | testssl summaries / open HTML report |
| `workspace show services\|tech\|urls\|scan-runs` | Enriched DB views after loot import |
| `jobs list\|show\|create\|update\|delete\|retry\|wait` | Job queue |
| `schedule list\|show\|create\|delete` | Cron schedules (5-field syntax) |
| `db migrate\|test\|import\|prune-workspaces\|fix-loot-layout` | DB maintenance |

Scan options: `-rr`, `-o`, `-re`, `-fp`, `-pr`, `-ts`, `-fu`, `-p`. With `-o` / `-re`, the engine runs dnsrecon, gau, Shodan/Censys (when API keys are set), and related modules. Run `help scan` in the REPL for modes and preset details.

Tab completion (double-tab) shows helper text for flags and descriptions for `-t`, `-w`, `-m`, `-pr`, and `-p` values when run in an interactive TTY.

Append `help` to any command for usage, e.g. `workspace show help`, `jobs wait help`.

## Logging

Rotating logs under `LOG_DIR` (default `/var/log/kitelon`): `cli.log`, `api.log`, `worker.log`, `engine.log`, `core.log`. Set `LOG_*` in `kitelon.conf`.

History file: `~/.local/share/kitelon/cli_history` (`KITELON_CLI_HISTORY` to override).

## Requirements

- Run as **root** (same as `kitelon`)
- PostgreSQL + migrations applied
- `kitelon_worker` running for queued scans (not needed for `--sync`)

Wrapper: `/usr/local/bin/kitelon-cli` (installed by `install.sh`; do not symlink the `.py` directly).

If the wrapper breaks after a bad overwrite, rerun `sudo bash install.sh force` from the repo.
