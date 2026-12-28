"""Goals and tool descriptions behind `kitelon guide`, `kitelon explain`, the web form and docs/GUIDE.md.

Edit this file, then run `python3 bin/kitelon_guide.py markdown > docs/GUIDE.md`.
tests/test_guide.py checks it against the scan engine.
"""

from __future__ import annotations

from typing import Any

INTENSITY = {
    "passive": "Passive: asks third-party services; sends nothing to the target",
    "light": "Light: port checks or a few ordinary requests; may show up in logs",
    "moderate": "Moderate: many requests; monitoring will likely notice",
    "heavy": "Heavy: thousands of requests and attack-like tests; can slow down fragile systems",
}

_PORT = ("naabu", "nmap", "metasploit", "enum4linux", "smbmap", "ssh-audit")
_WEB = (
    "httpx", "webtech", "gowitness", "wafw00f", "headers", "nuclei",
    "katana", "testssl", "tlsx", "nikto", "ffuf", "dirsearch",
)
_RECON = ("subfinder", "dnsx", "dnsrecon", "gau")
_OSINT = ("whois", "theharvester", "metagoofil", "shodan", "censys")

# Tools each mode can run, before the configuration switches any off.
MODE_TOOLS: dict[str, tuple[str, ...]] = {
    "normal": _PORT + _WEB,
    "stealth": tuple(t for t in _PORT if t != "metasploit") + _WEB,
    "discover": _PORT + _WEB,
    "web": _WEB,
    "web-http": tuple(t for t in _WEB if t not in ("testssl", "tlsx")),
    "web-https": _WEB,
    "web-deep": (*_WEB, "zap"),
    "vuln": ("httpx", "nuclei"),
    "recon": _RECON + _PORT,
    "osint": _OSINT,
    "allports": _PORT + _WEB,
    "ports-only": _PORT,
    "ports-quick": _PORT,
    "port": ("nmap",),
    "full-audit": (*_OSINT, *_RECON, *_PORT, *_WEB, "zap"),
}

# target: what kind of target the goal takes (cidr, host or domain).
# port_mode: the level can check one port; see kitelon_guide.build_plan.
GOALS: list[dict[str, Any]] = [
    {
        "id": "network",
        "title": "What's exposed on my network?",
        "about": "Finds live hosts in an address range, then lists their open ports, services and web pages.",
        "target": "cidr",
        "example": "192.168.1.0/24",
        "levels": [
            {"id": "standard", "label": "Inventory only", "mode": "discover",
             "options": {"preset": "inventory"}, "intensity": "moderate"},
            {"id": "deep", "label": "Inventory plus vulnerability checks", "mode": "discover",
             "options": {}, "intensity": "heavy"},
        ],
        "note": "Hosts that ignore ping and the usual ports can be missed. Each host it finds gets a full port scan, "
                "so a large range can take hours.",
    },
    {
        "id": "server",
        "title": "What's running on this server?",
        "about": "Lists open ports, the software behind them and the web pages they serve.",
        "target": "host",
        "example": "192.168.1.10",
        "levels": [
            {"id": "quick", "label": "Common ports only", "mode": "ports-quick",
             "options": {"preset": "inventory"}, "intensity": "light"},
            {"id": "standard", "label": "All ports and services", "mode": "normal",
             "options": {"preset": "inventory"}, "intensity": "moderate"},
            {"id": "deep", "label": "All ports plus vulnerability checks", "mode": "allports",
             "options": {}, "intensity": "heavy"},
        ],
    },
    {
        "id": "website",
        "title": "Is my website vulnerable?",
        "about": "Checks a site for known vulnerabilities, weak settings and forgotten pages.",
        "target": "host",
        "example": "www.example.com",
        "levels": [
            {"id": "quick", "label": "Known vulnerabilities only (ports 80 and 443)", "mode": "vuln",
             "options": {}, "intensity": "moderate"},
            {"id": "standard", "label": "Vulnerabilities, settings, TLS and hidden pages", "mode": "web",
             "port_mode": True, "options": {}, "intensity": "heavy"},
            {"id": "deep", "label": "The same, with larger wordlists", "mode": "web",
             "port_mode": True,
             "options": {"preset": "web"}, "intensity": "heavy"},
        ],
        "note": "It scans what a visitor can see. It doesn't log in, so pages behind a login aren't tested.",
    },
    {
        "id": "tls",
        "title": "Are my certificates and TLS settings okay?",
        "about": "Checks certificates, protocol versions, ciphers and known TLS weaknesses.",
        "target": "host",
        "example": "www.example.com",
        "levels": [
            {"id": "standard", "label": "TLS check", "mode": "web-https",
             "port_mode": True, "options": {"preset": "tls"}, "intensity": "moderate"},
        ],
    },
    {
        "id": "footprint",
        "title": "What can strangers find out about my domain?",
        "about": "Collects registration details, email addresses, hosts and leaked documents from public sources.",
        "target": "domain",
        "example": "example.com",
        "levels": [
            {"id": "standard", "label": "Public sources only", "mode": "osint",
             "options": {"preset": "osint-conservative"}, "intensity": "passive"},
            {"id": "deep", "label": "More results, and download public documents", "mode": "osint",
             "options": {"preset": "osint-deep"}, "intensity": "light"},
        ],
    },
    {
        "id": "subdomains",
        "title": "What subdomains and forgotten hosts do I have?",
        "about": "Finds subdomains from public records, then checks which ones are up and what they run.",
        "target": "domain",
        "example": "example.com",
        "levels": [
            {"id": "standard", "label": "Find and list", "mode": "recon",
             "options": {"preset": "inventory"}, "intensity": "moderate"},
        ],
        "note": "It port-scans every subdomain it finds. Some may belong to a hosting provider, so check "
                "that you're allowed to scan them.",
    },
    {
        "id": "gentle",
        "title": "Look, but be gentle",
        "about": "Checks common ports and makes a few ordinary web requests. For fragile or production systems.",
        "target": "host",
        "example": "www.example.com",
        "levels": [
            {"id": "standard", "label": "Gentle look", "mode": "stealth",
             "options": {"preset": "gentle"}, "intensity": "light"},
        ],
        "note": "Gentle isn't invisible: a port scan can still show up in logs.",
    },
    {
        "id": "everything",
        "title": "Check everything",
        "about": "Public information, subdomains, ports, web and vulnerability checks in one long scan.",
        "target": "domain",
        "example": "example.com",
        "levels": [
            {"id": "standard", "label": "Full audit", "mode": "full-audit",
             "options": {}, "intensity": "heavy"},
        ],
        "note": "This can take many hours. Start with a narrower goal if you know what you're after.",
    },
]

# setting: the kitelon.conf switch. keys: config options that must be set for it to run.
TOOLS: dict[str, dict[str, Any]] = {
    "nmap": {
        "label": "Nmap", "finds": "Open ports, the software and version behind each one, and the operating system.",
        "misses": "Services hidden by a firewall. Version-based CVE matches can be wrong when a distro backports fixes.",
        "settings": ["ENABLE_VULNERS", "ENABLE_OS_DETECT"],
        "read": "Treat a CVE matched from a version number as a lead to check, not proof.",
    },
    "naabu": {
        "label": "Naabu", "finds": "Open TCP ports, fast. Nmap then looks closely at only those.",
        "misses": "UDP ports, and ports on hosts that rate-limit or drop probes.",
        "option": "enable_naabu", "settings": ["ENABLE_NAABU", "SCAN_DEPTH"],
        "read": "If it finds nothing, Kitelon falls back to Nmap's own port range.",
    },
    "metasploit": {
        "label": "Metasploit", "finds": "Service details and some known weaknesses, using auxiliary scanner modules only.",
        "misses": "Anything without a matching scanner module. Kitelon doesn't run exploits.",
        "option": "enable_metasploit", "settings": ["ENABLE_METASPLOIT", "MSF_MAX_MODULES", "MSF_MODULE_TIMEOUT"],
        "read": "It can be slow. Turn it off for a quick look.",
    },
    "enum4linux": {
        "label": "enum4linux-ng", "finds": "Windows and Samba details: users, groups, shares and policies. Runs if port 445 is open.",
        "misses": "Details that need a login.",
        "option": "enable_enum4linux", "settings": ["ENABLE_ENUM4LINUX"],
        "read": "User or share lists without a login mean anonymous access is on.",
    },
    "smbmap": {
        "label": "SMBMap", "finds": "File shares and whether they can be read or written. Runs if port 445 is open.",
        "misses": "Shares that need a login.",
        "option": "enable_smbmap", "settings": ["ENABLE_SMBMAP"],
        "read": "Fix writable shares first.",
    },
    "ssh-audit": {
        "label": "ssh-audit", "finds": "Weak SSH algorithms and outdated SSH servers. Runs if port 22 is open.",
        "misses": "Weak passwords, and SSH on other ports.",
        "option": "enable_ssh_audit", "settings": ["ENABLE_SSH_AUDIT"],
        "read": "Most fixes are a few lines in sshd_config.",
    },
    "httpx": {
        "label": "httpx", "finds": "Which web addresses answer, with page title, status and technology.",
        "misses": "Sites that only answer to a specific hostname.",
        "option": "enable_httpx", "settings": ["ENABLE_HTTPX"],
        "read": "Later web checks rely on it. Leave it on.",
    },
    "webtech": {
        "label": "webtech", "finds": "The site's software, such as WordPress, PHP or jQuery, often with versions.",
        "misses": "Software that hides its fingerprints.",
        "option": "enable_webtech", "settings": ["ENABLE_WEBTECH"],
        "read": "Also decides which file extensions ffuf tries.",
    },
    "gowitness": {
        "label": "gowitness", "finds": "A screenshot of each live page.",
        "misses": "Pages behind a login. Needs Chrome or Chromium, which the Docker image doesn't include.",
        "option": "enable_gowitness", "settings": ["ENABLE_GOWITNESS"],
        "read": "A quick way to spot admin panels and default pages.",
    },
    "wafw00f": {
        "label": "wafw00f", "finds": "Whether a web application firewall sits in front of the site.",
        "misses": "Firewalls it has no signature for.",
        "option": "enable_wafw00f", "settings": ["ENABLE_WAFW00F"],
        "read": "If there's a firewall, a clean scan may only mean the firewall blocked it.",
    },
    "headers": {
        "label": "Header check", "finds": "Missing security headers, unsafe cookies and overly open CORS.",
        "misses": "Problems in the pages themselves. It looks at one page per port.",
        "settings": [],
        "read": "Usually low severity and quick to fix in the web server's settings.",
    },
    "nuclei": {
        "label": "Nuclei", "finds": "Known vulnerabilities, exposed files and bad settings, using thousands of templates.",
        "misses": "Flaws unique to your application, and anything behind a login.",
        "option": "enable_nuclei", "settings": ["ENABLE_NUCLEI", "NUCLEI_TEMPLATES", "THREADS"],
        "read": "Start with critical and high. Many info results are just observations.",
    },
    "katana": {
        "label": "Katana", "finds": "Links and endpoints, by crawling the site and reading its JavaScript.",
        "misses": "Pages nothing links to; ffuf looks for those.",
        "option": "enable_katana", "settings": ["ENABLE_KATANA", "SCAN_DEPTH"],
        "read": "Off by default. Turn it on for large or JavaScript-heavy sites.",
    },
    "testssl": {
        "label": "testssl.sh", "finds": "Certificate problems, old protocols, weak ciphers and known TLS flaws.",
        "misses": "Anything outside TLS.",
        "option": "enable_testssl", "settings": ["ENABLE_TESTSSL"],
        "read": "Look at expired certificates and TLS 1.0 or 1.1 first. It has its own report.",
    },
    "tlsx": {
        "label": "tlsx", "finds": "Basic certificate details, quickly.",
        "misses": "Cipher and protocol weaknesses; testssl.sh covers those.",
        "option": "enable_tlsx", "settings": ["ENABLE_TLSX"],
        "read": "The names in a certificate can reveal other hosts.",
    },
    "nikto": {
        "label": "Nikto", "finds": "Outdated server software, default files and risky settings.",
        "misses": "Modern application flaws. It also reports many false positives.",
        "option": "enable_nikto", "settings": ["ENABLE_NIKTO"],
        "read": "Off by default because it's slow and noisy, and Nuclei covers most of it.",
    },
    "ffuf": {
        "label": "ffuf", "finds": "Pages and folders that aren't linked anywhere, by trying names from a wordlist.",
        "misses": "Names that aren't in the wordlist.",
        "option": "enable_ffuf", "settings": ["ENABLE_FFUF", "SCAN_DEPTH", "WORDLIST_DIR"],
        "read": "Look for backups, admin pages and config files. A 403 means the server refused access.",
    },
    "dirsearch": {
        "label": "dirsearch / gobuster", "finds": "The same as ffuf. Used only when ffuf is off or missing.",
        "misses": "Names that aren't in the wordlist.",
        "option": "enable_dirsearch", "settings": ["ENABLE_DIRSEARCH", "ENABLE_GOBUSTER"],
        "read": "Read it the same way as ffuf's results.",
    },
    "zap": {
        "label": "OWASP ZAP", "finds": "Web application flaws such as cross-site scripting and injection. Used by web-deep and full-audit.",
        "misses": "Pages behind a login.",
        "settings": ["ZAP_ADDRESS", "ZAP_API_KEY"], "keys": ("zap_address",), "external": "needs a running ZAP, which Kitelon doesn't install",
        "read": "Check high and medium alerts by hand; ZAP reports what looks wrong, not proof. If ZAP isn't set up, "
                "this step is reported as not run and the rest of the scan carries on.",
    },
    "subfinder": {
        "label": "Subfinder", "finds": "Subdomains, from public sources.",
        "misses": "Names that never appeared in public records.",
        "option": "enable_subfinder", "settings": ["ENABLE_SUBFINDER"],
        "read": "Old test and staging names are often the weak spot.",
    },
    "dnsx": {
        "label": "dnsx", "finds": "Which discovered names still resolve.",
        "misses": "Names nobody has found yet.",
        "option": "enable_dnsx", "settings": ["ENABLE_DNSX"],
        "read": "Only names that resolve go on to be scanned.",
    },
    "dnsrecon": {
        "label": "dnsrecon", "finds": "DNS records and, if enabled, open zone transfers.",
        "misses": "Private or internal DNS zones.",
        "option": "enable_dnsrecon", "settings": ["ENABLE_DNSRECON", "DNSRECON_AXFR"],
        "read": "A successful zone transfer exposes your whole DNS zone. Fix it.",
    },
    "gau": {
        "label": "gau", "finds": "Old web addresses for the domain, from web archives.",
        "misses": "Pages no archive ever saved. Many results no longer exist.",
        "option": "enable_gau", "settings": ["ENABLE_GAU", "GAU_MAX_URLS", "GAU_PROVIDERS"],
        "read": "Look for old scripts, backups and secrets in query strings.",
    },
    "whois": {
        "label": "WHOIS", "finds": "Who registered the domain, where, and when it expires.",
        "misses": "Owner details hidden by a privacy service.",
        "settings": [], "read": "Check the expiry date and whether contact details are exposed.",
    },
    "theharvester": {
        "label": "theHarvester", "finds": "Email addresses, hosts and names from public sources.",
        "misses": "Sources that need an API key you haven't set up in theHarvester.",
        "settings": [], "read": "Exposed email addresses are what phishing starts with.",
    },
    "metagoofil": {
        "label": "metagoofil", "finds": "Public documents such as PDFs, which can hold names and software versions.",
        "misses": "Often everything: Google commonly blocks its searches.",
        "option": "enable_metagoofil",
        "settings": ["ENABLE_METAGOOFILE", "METAGOOFILE_LIMIT", "METAGOOFILE_TYPES"],
        "read": "An empty result doesn't mean there are no documents.",
    },
    "shodan": {
        "label": "Shodan", "finds": "What Shodan has already recorded about your domain's hosts and ports.",
        "misses": "Anything Shodan hasn't scanned lately. Results can be out of date.",
        "option": "enable_shodan", "keys": ["shodan_api_key"],
        "settings": ["ENABLE_SHODAN", "SHODAN_API_KEY", "SHODAN_MAX_RESULTS"],
        "read": "This is what an attacker can see without touching you.",
    },
    "censys": {
        "label": "Censys", "finds": "What Censys has recorded about your hosts and certificates.",
        "misses": "Anything Censys hasn't scanned lately.",
        "option": "enable_censys", "keys": ["censys_app_id", "censys_api_secret"],
        "settings": ["ENABLE_CENSYS", "CENSYS_APP_ID", "CENSYS_API_SECRET", "CENSYS_MODE"],
        "read": "Compare it with Shodan. Each sees things the other misses.",
    },
}
