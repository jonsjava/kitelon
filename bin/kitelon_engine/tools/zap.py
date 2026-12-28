"""OWASP ZAP: drive a running ZAP daemon over its API and import the alerts."""

import contextlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import hostname_from_url

POLL_SECONDS = 5
SCAN_TIMEOUT = 7200


class ZapError(RuntimeError):
    pass


class ZapClient:
    def __init__(self, address: str, api_key: str = "") -> None:
        self.address = address.rstrip("/")
        self.api_key = api_key

    def call(self, path: str, **params: str) -> dict:
        """GET /JSON/<component>/<view|action>/<name>/ and return the decoded reply."""
        url = f"{self.address}/JSON/{path}/"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.api_key})
        # ZAP is reached directly, never through an http_proxy meant for other tools.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=120) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode("utf-8", errors="replace").strip()
            raise ZapError(f"{path}: HTTP {exc.code} {detail}") from exc
        except (OSError, ValueError) as exc:
            raise ZapError(f"{path}: {exc}") from exc

    def wait(self, component: str, scan_id: str, deadline: float) -> None:
        while int(self.call(f"{component}/view/status", scanId=scan_id)["status"]) < 100:
            if time.monotonic() > deadline:
                self.call(f"{component}/action/stop", scanId=scan_id)
                raise ZapError(f"{component} did not finish in time")
            time.sleep(POLL_SECONDS)


def run_zap(ctx: ScanContext, url: str, output: Path) -> bool:
    """Spider and actively scan ``url``, then save its alerts as JSON."""
    address = str(ctx.options.get("zap_address") or "").strip()
    if not address:
        ctx.log("ZAP not configured (ZAP_ADDRESS), skip")
        return False
    client = ZapClient(address, str(ctx.options.get("zap_api_key") or ""))
    deadline = time.monotonic() + SCAN_TIMEOUT
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        version = client.call("core/view/version")["version"]
        ctx.log(f"running ZAP {version} on {url}")
        # A context limits the spider and the scan to this site, whatever it links to.
        name = f"kitelon-{ctx.scan_id}-{output.stem}"
        client.call("context/action/newContext", contextName=name)
        try:
            site = re.escape(url.rstrip("/"))
            client.call("context/action/includeInContext", contextName=name, regex=f"{site}([/?#].*)?")
            client.call("core/action/accessUrl", url=url, followRedirects="false")
            scan = client.call("spider/action/scan", url=url, recurse="true", contextName=name)["scan"]
            client.wait("spider", scan, deadline)
            scan = client.call("ascan/action/scan", url=url, recurse="true", inScopeOnly="true")["scan"]
            client.wait("ascan", scan, deadline)
            while int(client.call("pscan/view/recordsToScan")["recordsToScan"]) > 0:
                if time.monotonic() > deadline:
                    raise ZapError("passive scan did not finish in time")
                time.sleep(POLL_SECONDS)
            alerts = client.call("alert/view/alerts", baseurl=url)["alerts"]
        finally:
            with contextlib.suppress(ZapError):
                client.call("context/action/removeContext", contextName=name)
    except (ZapError, KeyError, ValueError) as exc:
        ctx.log(f"ZAP failed on {url}: {exc}")
        return False
    output.write_text(json.dumps({"alerts": alerts}, indent=2), encoding="utf-8")
    ctx.log(f"ZAP found {len(alerts)} alerts on {url}")
    return True


def import_zap_json(ctx: ScanContext, path: Path, *, default_host: str | None = None) -> int:
    if not path.is_file():
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return 0

    alerts = data.get("site", [])
    if isinstance(alerts, list) and alerts and isinstance(alerts[0], dict):
        site_alerts = alerts[0].get("alerts", [])
    else:
        site_alerts = data.get("alerts", [])

    writer = ctx.finding_writer()
    count = 0
    seen = set()
    for alert in site_alerts:
        if not isinstance(alert, dict) or alert.get("confidence") == "False Positive":
            continue
        # ZAP repeats an alert for every parameter it tried on a page.
        key = (alert.get("alert") or alert.get("name"), alert.get("url"))
        if key in seen:
            continue
        seen.add(key)
        name = str(alert.get("alert") or alert.get("name") or "ZAP alert").strip()
        risk = str(alert.get("risk") or alert.get("riskdesc") or "info").lower()
        severity = "info"
        for level in ("critical", "high", "medium", "low"):
            if level in risk:
                severity = level
                break
        host = hostname_from_url(str(alert.get("host") or alert.get("url") or default_host or ctx.target), ctx.target)
        evidence = str(alert.get("desc") or alert.get("description") or "")[:2000]
        writer.emit_kv(
            severity=severity,
            name=name[:200],
            hostname=host,
            url=str(alert.get("url") or host),
            evidence=evidence,
            source="zap",
            source_file=path.name,
        )
        count += 1
    return count
