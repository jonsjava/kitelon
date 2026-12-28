# Kitelon tool sources

Reference for every external tool Kitelon installs or invokes.  
Install path defaults: `/usr/share/kitelon/plugins`, Go binaries in `~/go/bin` → `/usr/local/bin`.

**Legend:** **Plugin** = integrated tool ([GLOSSARY.md](GLOSSARY.md), [PLUGINS.md](PLUGINS.md)); **Engine** = wrapper in `bin/kitelon_engine/tools/`; **Report** = post-scan import or PDF/HTML only.

Registry manifest: [`conf/plugins/registry.json`](../conf/plugins/registry.json). Content packs: [`conf/packs/`](../conf/packs/).

---

## System packages (apt / dnf / pacman / brew)

| Tool | Source | Kitelon install | Notes |
|------|--------|-----------------|-------|
| nmap | https://nmap.org | apt/dnf/pacman/brew | **Engine**: port discovery, service scan, `vulners.nse` |
| nikto | https://github.com/sullo/nikto | apt (Debian) / optional (RHEL) | **Engine** `ENABLE_NIKTO` |
| whois | distro | apt/dnf/pacman/brew | **Engine** OSINT (`--osint` / `-o`) |
| theHarvester | https://github.com/laramies/theHarvester | Kali: apt; else pinned release (**4.11.1**) in `$PLUGINS_DIR/venvs/theHarvester` | **Engine** OSINT; needs Python 3.12+ |
| dnsrecon | https://github.com/darkoperator/dnsrecon | apt optional | **Engine** `ENABLE_DNSRECON` |
| wkhtmltopdf | https://wkhtmltopdf.org | apt/brew | **Report**: `report.py` / pdfkit |
| metasploit | https://github.com/rapid7/metasploit-framework | omnibus installer / brew / pacman | **Engine** `ENABLE_METASPLOIT`: auxiliary scanners via `msfconsole` |
| enum4linux-ng | https://github.com/cddmp/enum4linux-ng | apt optional; else git+pip | **Engine** `ENABLE_ENUM4LINUX` (port 445) |
| gobuster | https://github.com/OJ/gobuster | **go install** (preferred) or apt fallback | **Engine** `ENABLE_GOBUSTER`: dir brute-force fallback |

---

## Go tools (`go install` @latest)

Go **1.27.0** is installed from [go.dev](https://go.dev/doc/install) into `/usr/local/go`.

| Tool | Repository | Engine flag |
|------|------------|-------------|
| nuclei | https://github.com/projectdiscovery/nuclei | `ENABLE_NUCLEI` |
| gowitness | https://github.com/sensepost/gowitness | `ENABLE_GOWITNESS` |
| httpx | https://github.com/projectdiscovery/httpx | `ENABLE_HTTPX` |
| subfinder | https://github.com/projectdiscovery/subfinder | `ENABLE_SUBFINDER` |
| ffuf | https://github.com/ffuf/ffuf | `ENABLE_FFUF` |
| naabu | https://github.com/projectdiscovery/naabu | `ENABLE_NAABU` |
| dnsx | https://github.com/projectdiscovery/dnsx | `ENABLE_DNSX` |
| katana | https://github.com/projectdiscovery/katana | `ENABLE_KATANA` |
| tlsx | https://github.com/projectdiscovery/tlsx | `ENABLE_TLSX` |
| gobuster | https://github.com/OJ/gobuster | `ENABLE_GOBUSTER` |
| gau | https://github.com/lc/gau | `ENABLE_GAU` |

### OSINT / recon limits (0.3.5)

Configurable in `kitelon.conf`: `SHODAN_MAX_RESULTS`, `CENSYS_MAX_RESULTS`, `CENSYS_MODE`, `GAU_MAX_URLS`, `GAU_PROVIDERS`, `METAGOOFILE_LIMIT`, `DNSRECON_AXFR`, and related timeouts. Preset `osint-deep` raises caps; stock defaults stay conservative.

### Metasploit auxiliary scanners (addon pack)

After nmap, Kitelon imports the host into the MSF workspace DB and runs **auxiliary/scanner** MSF modules matched to open ports. Findings land in `findings.jsonl` and artifacts under `tools/metasploit/<host>/`.

Default scanner set: [`conf/packs/metasploit/scanners.json`](../conf/packs/metasploit/scanners.json) (loaded by pack loader). Edit the pack to add/remove scanners without changing Python.

| Config key | Default | Meaning |
|------------|---------|---------|
| `ENABLE_METASPLOIT` | `1` | Run Metasploit plugin (skipped in `stealth` mode) |
| `MSF_MODULE_TIMEOUT` | `420` | Seconds per MSF module |
| `MSF_MAX_MODULES` | `12` | Cap MSF modules per host |

---

## Python pip (core)

| Package | Use |
|---------|-----|
| webtech | **Engine** `ENABLE_WEBTECH`: primary web tech fingerprint |
| wafw00f | **Engine** `ENABLE_WAFW00F` (installed from git clone + pip) |
| smbmap | **Engine** `ENABLE_SMBMAP` |
| fastapi / uvicorn / psycopg / croniter / cmd2 | Kitelon API, DB, CLI, worker |
| pdfkit | PDF report export (with wkhtmltopdf) |
| dnspython, requests, tldextract, colorama, urllib3 | Engine / loot helpers |
| shodan | **Engine** `ENABLE_SHODAN` + `SHODAN_API_KEY` |
| censys | **Engine** `ENABLE_CENSYS` + `CENSYS_APP_ID` / `CENSYS_API_SECRET` |

---

## Git clones (`$PLUGINS_DIR`)

Vendored upstream repos for plugins (not content packs):

| Directory | Repository | Notes |
|-----------|------------|-------|
| testssl.sh | https://github.com/drwetter/testssl.sh | **Engine** `ENABLE_TESTSSL`; wrapper at `/usr/local/bin/testssl.sh` |
| wafw00f | https://github.com/EnableSecurity/wafw00f | pip install from clone |
| dirsearch | https://github.com/maurosoria/dirsearch (**v0.4.3**) | **Engine** `ENABLE_DIRSEARCH` |
| metagoofil | https://github.com/opsdisk/metagoofil (**v1.5.1**) | **Engine** `ENABLE_METAGOOFILE` (opt-in); runs from `$PLUGINS_DIR/venvs/metagoofil` |
| ssh-audit | https://github.com/jtesta/ssh-audit | **Engine** `ENABLE_SSH_AUDIT` (port 22) |
| enum4linux-ng | https://github.com/cddmp/enum4linux-ng | apt or git fallback: see above |
| nuclei-templates | updated by `nuclei -update-templates` during install | Nuclei **pack** (`NUCLEI_TEMPLATES`); move under `conf/packs/` in a future release |

---

## Downloads

| Asset | URL | Purpose |
|-------|-----|---------|
| vulners.nse | https://github.com/vulnersCom/nmap-vulners | Nmap CVE script (`ENABLE_VULNERS`) |
| web-brute-common.txt | SecLists `Discovery/Web-Content/common.txt` (~4.7k) | `SCAN_DEPTH=quick` wordlist; also shipped in the repo as the offline fallback |
| web-brute-medium.txt | SecLists `Discovery/Web-Content/raft-medium-directories.txt` (~30k) | `SCAN_DEPTH=standard` wordlist |
| web-brute-large.txt | SecLists `Discovery/Web-Content/raft-large-directories.txt` (~62k) | source for the deep list |
| web-api-endpoints.txt | SecLists `Discovery/Web-Content/api/api-endpoints.txt` | source for the deep list |
| web-brute-deep.txt | built by `install.sh`: raft-large + API endpoints, de-duplicated | `SCAN_DEPTH=deep` wordlist |

SecLists files come from one pinned commit (`KITELON_SECLISTS_COMMIT` in `install.sh`) and each is checked against a sha256 in `install.sh`. A failed download or checksum mismatch stops the install. For an offline install, set `KITELON_SKIP_WORDLISTS=1`; scans then use the repo's `web-brute-common.txt` for every depth.

---

## Scan depth (`SCAN_DEPTH`)

`SCAN_DEPTH=quick|standard|deep` in `kitelon.conf` (default `standard`; presets: `stealth` = quick, `normal` = standard, `web` = deep).

| | quick | standard | deep |
|---|---|---|---|
| Brute-force wordlist | common.txt | raft-medium-directories | raft-large-directories + API endpoints |
| naabu ports | top 1000 | all TCP | all TCP |
| nmap UDP | no | no | top 50 (`-sU -sV --version-light`) |
| ffuf recursion | no | no | depth 1 |
| ffuf timeout per port | 30 min | 1 h | 3 h |
| katana depth | 2 | 3 | 3 |

If a tier's list is not installed the engine logs it and falls back (deep → large → medium → common).

## How the engine calls the scanners

| Step | Arguments / behavior |
|------|----------------------|
| Port discovery | `naabu -host H -p -` (or `-top-ports 1000` for quick and `stealth` mode), then `nmap -Pn -sV -sC -p <ports naabu found>` (+ `-O`, `vulners` when enabled). Without naabu, or if it finds nothing, nmap scans `1-10000` itself (`-p-` with `-fp`). Deep adds `nmap -sU --top-ports 50` to `artifacts/nmap/<host>-udp.xml`; open UDP ports are listed as `udp_ports` in `artifacts/ports/<host>.json`. |
| Web ports | Every open TCP port nmap names as a web service (`http`, `https`, `ssl/http`, `http-proxy`, `http-alt`, …; `tunnel="ssl"` means https) plus every port an `httpx -ports` sweep of the open ports answers on (`artifacts/web/<host>/httpx-ports.json`). httpx's scheme wins. testssl/tlsx run on every https port, not only 443. |
| ffuf | `-ac` auto-calibration, then Kitelon drops any non-redirect status/words/lines shape seen on 50+ paths (soft 404s and bot-challenge pages that `-ac` misses; recorded as `kitelon_soft404` in the JSON), `-mc 200,204,301,302,307,401,403`, `-e` extensions from the detected stack (webtech + httpx tech: PHP/WordPress/… → `.php`, ASP.NET/IIS → `.aspx,.asp,.ashx`, Java/Tomcat/… → `.jsp,.do,.action`, ColdFusion → `.cfm`, Perl/CGI → `.pl,.cgi`), `-recursion -recursion-depth 1` in deep. When ffuf is enabled and installed, dirsearch/gobuster do not run on that port; otherwise they run with the same tier wordlist. |
| katana | `-d 3` (`2` for quick), `-jc` (JavaScript parsing), `-kf all` (robots.txt, sitemap.xml), `-fs fqdn` (stay on the scanned host). |

---

## Optional / external (not installed by default)

| Tool | Notes |
|------|-------|
| OWASP ZAP | Used by `web-deep` and `full-audit` when `ZAP_ADDRESS` is set. See below. |

### OWASP ZAP

Kitelon talks to a ZAP daemon you run yourself:

```bash
zap.sh -daemon -host 127.0.0.1 -port 8090 -config api.key=CHANGE_ME
```

Then set `ZAP_ADDRESS="http://127.0.0.1:8090"` in `kitelon.conf` and `ZAP_API_KEY="CHANGE_ME"` in `/root/.kitelon_api_keys.conf`. For ports 80 and 443, Kitelon spiders the site and runs ZAP's **active scan, which sends real attack requests**, limited to the scanned host. Alerts are saved to `artifacts/tools/zap/<host>-<port>.json` and imported as findings.

---

## Install notes

| Item | Detail |
|------|--------|
| wafw00f | apt package removed when present; EnableSecurity git + pip is canonical |
| testssl.sh | git clone + bash wrapper; repo script must not be overwritten |
| gobuster | `go install …/gobuster/v3@latest`; apt v3.0.1 tarball is too old for `dir` subcommand |
| dirsearch | pinned to git tag **v0.4.3** (v0.5.x has breaking CLI changes) |
| gowitness | v3 CLI: `gowitness scan single --write-none`. Needs Chrome or Chromium (in the Docker image). A page can load content from other sites, so a screenshot may contact servers outside `OUT_OF_SCOPE`; `ENABLE_GOWITNESS="0"` turns it off |

Re-run `sudo bash install.sh force` after upgrading to refresh git/pip/go tools.
