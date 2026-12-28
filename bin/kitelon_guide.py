#!/usr/bin/env python3
"""Pick a scan by goal (`kitelon guide`) and look up tools (`kitelon explain`)."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shlex
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_BIN_DIR = Path(__file__).resolve().parent
if str(_BIN_DIR) not in sys.path:
    sys.path.insert(0, str(_BIN_DIR))

from kitelon_guide_data import GOALS, INTENSITY, MODE_TOOLS, TOOLS

GOALS_BY_ID = {goal["id"]: goal for goal in GOALS}

_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?", re.IGNORECASE)
_TARGET_PROMPT = {
    "cidr": "Address range to scan",
    "host": "Host name or IP address",
    "domain": "Domain name",
}
# full-audit switches these on whatever the configuration says.
_FULL_AUDIT_FORCED = ("enable_nuclei", "enable_testssl", "enable_dirsearch")
# Names used in coverage records that differ from the tool ids here.
_SOURCE_TOOL = {
    "header_check": "headers",
    "enum4linux-ng": "enum4linux",
    "dirbrute": "dirsearch",
    "nmap-vulners": "nmap",
    "nmap-udp": "nmap",
}

Ask = Callable[[str], str]
Out = Callable[[str], None]


class GuideError(ValueError):
    """A bad answer or argument; the message is meant for the user."""


# --- targets and plans ---


def _is_hostname(text: str) -> bool:
    labels = text.rstrip(".").split(".")
    return len(text) <= 253 and all(_LABEL.fullmatch(label) for label in labels)


def _as_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def parse_target(text: str, kind: str) -> tuple[str, int | None, str | None]:
    """Return (target, port, scheme) from what someone typed or pasted, URLs included."""
    raw = (text or "").strip()
    if not raw:
        raise GuideError("Enter a target.")

    if kind == "cidr":
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise GuideError(f"{raw} isn't an address range. Use a form like 192.168.1.0/24.") from None
        if network.num_addresses == 1:
            raise GuideError(f"{raw} is a single address. For one machine, use the 'server' goal: What's running on this server?")
        return str(network), None, None

    if "://" not in raw and re.fullmatch(r"[0-9a-fA-F.:]+/\d+", raw):
        raise GuideError(f"{raw} is an address range. For that, use the 'network' goal: What's exposed on my network?")
    if _as_ip(raw) and ":" in raw:
        raise GuideError("The guide doesn't support IPv6 addresses. Use a host name instead.")
    try:
        parts = urlsplit(raw if "://" in raw else f"//{raw}")
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        raise GuideError(f"{raw} isn't a valid address.") from None
    if parts.scheme not in ("", "http", "https"):
        raise GuideError(f"Use an http or https address, not {parts.scheme}.")

    is_ip = _as_ip(host) is not None
    looks_like_ip = re.fullmatch(r"[\d.]+", host) is not None
    if ":" in host or not _is_hostname(host) or (looks_like_ip and not is_ip):
        raise GuideError(f"{raw} isn't a valid host name or IP address.")
    if kind == "domain":
        if is_ip or "." not in host:
            raise GuideError(f"This goal needs a domain name like example.com, not {host}.")
        host = host.removeprefix("www.")
    return host, port, parts.scheme or None


def get_goal(goal_id: str) -> dict[str, Any]:
    if goal_id not in GOALS_BY_ID:
        raise GuideError(f"Unknown goal: {goal_id}. Choose from: {', '.join(GOALS_BY_ID)}.")
    return GOALS_BY_ID[goal_id]


def default_level(goal: dict[str, Any]) -> dict[str, Any]:
    levels = goal["levels"]
    return next((level for level in levels if level["id"] == "standard"), levels[0])


def get_level(goal: dict[str, Any], level_id: str | None) -> dict[str, Any]:
    if not level_id:
        return default_level(goal)
    for level in goal["levels"]:
        if level["id"] == level_id:
            return level
    choices = ", ".join(level["id"] for level in goal["levels"])
    raise GuideError(f"Unknown level: {level_id}. '{goal['id']}' has: {choices}.")


def suggest_workspace(target: str) -> str:
    name = re.sub(r"[^a-zA-Z0-9.-]+", "-", target).strip("-.")
    return name[:64] or "scan"


def load_settings(mode: str, preset: str | None) -> tuple[dict[str, Any], bool]:
    """Scan settings as the engine sees them; False when /root's copy can't be read."""
    from kitelon_engine.config import (
        _config_from_merged,
        _expand_conf_values,
        _parse_conf_file,
        load_config,
        load_preset,
    )
    from kitelon_engine.context import default_install_dir

    install = default_install_dir()
    complete = True
    try:
        config = load_config(install)
    except PermissionError:
        complete = False
        values = _parse_conf_file(install / "kitelon.conf")
        config = _config_from_merged(_expand_conf_values(values), install)
    if preset:
        config.update(load_preset(install, preset))
    if mode == "full-audit":
        config.update(dict.fromkeys(_FULL_AUDIT_FORCED, True))
    return config, complete


def planned_tools(mode: str, config: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Tools a scan will use, and those left out only because an API key is missing."""
    from kitelon_engine.tools.base import which

    use_ffuf = bool(config.get("enable_ffuf", True)) and bool(which("ffuf"))
    run: list[str] = []
    need_key: list[str] = []
    for tool_id in MODE_TOOLS.get(mode, ()):
        tool = TOOLS[tool_id]
        enabled = bool(config.get(tool["option"], True)) if "option" in tool else True
        if tool_id == "ffuf":
            enabled = use_ffuf
        elif tool_id == "dirsearch":
            enabled = not use_ffuf and (enabled or bool(config.get("enable_gobuster", True)))
        if not enabled:
            continue
        if any(not str(config.get(key) or "").strip() for key in tool.get("keys", ())):
            need_key.append(tool_id)
        else:
            run.append(tool_id)
    return run, need_key


def build_plan(
    goal_id: str,
    target: str,
    *,
    level: str | None = None,
    port: int | None = None,
    workspace: str | None = None,
) -> dict[str, Any]:
    """Turn a goal and a target into the exact scan Kitelon would run."""
    from kitelon_db import normalize_workspace_alias
    from kitelon_engine.web_targets import default_scheme

    goal = get_goal(goal_id)
    chosen = get_level(goal, level)
    host, url_port, scheme = parse_target(target, goal["target"])
    port = port if port is not None else url_port
    if port is not None and not 1 <= port <= 65535:
        raise GuideError("A port is a number from 1 to 65535.")

    mode, options, notes = chosen["mode"], dict(chosen["options"]), []
    if port is not None:
        if chosen.get("port_mode"):
            if mode == "web":
                mode = f"web-{scheme or default_scheme(port)}"
            options["port"] = port
        elif url_port is None or url_port not in (80, 443):
            raise GuideError(f"The '{goal_id}' goal at level '{chosen['id']}' can't check a single port.")
    try:
        alias = normalize_workspace_alias(workspace or suggest_workspace(host))
    except ValueError as exc:
        raise GuideError(f"Invalid workspace name: {exc}") from None

    config, complete = load_settings(mode, options.get("preset"))
    tools, need_key = planned_tools(mode, config)
    if goal.get("note"):
        notes.append(goal["note"])
    if need_key:
        labels = " and ".join(TOOLS[t]["label"] for t in need_key)
        notes.append(f"Skipping {labels}: no API key set. See `kitelon explain {need_key[0]}`.")
    if not complete:
        notes.append("Run with sudo to take your own settings in /root/.kitelon.conf into account.")

    args = ["-w", alias, "-t", host, "-m", mode]
    long_opts = [*args]
    short_opts = [*args]
    if options.get("preset"):
        long_opts += ["--preset", options["preset"]]
        short_opts += ["-pr", options["preset"]]
    if options.get("port"):
        long_opts += ["-p", str(options["port"])]
        short_opts += ["-p", str(options["port"])]
    return {
        "goal": goal_id,
        "title": goal["title"],
        "level": chosen["id"],
        "level_label": chosen["label"],
        "target": host,
        "workspace": alias,
        "mode": mode,
        "options": options,
        "intensity": chosen["intensity"],
        "intensity_label": INTENSITY[chosen["intensity"]],
        "tools": [{"id": t, "label": TOOLS[t]["label"], "finds": TOOLS[t]["finds"]} for t in tools],
        "notes": notes,
        "args": long_opts,
        "command": shlex.join(["sudo", "kitelon", *long_opts]),
        "console_command": shlex.join(["scan", *short_opts]),
    }


def goals_payload() -> list[dict[str, Any]]:
    """Goals for the web form."""
    return [
        {
            "id": g["id"],
            "title": g["title"],
            "about": g["about"],
            "example": g["example"],
            "target_label": _TARGET_PROMPT[g["target"]],
            "default_level": default_level(g)["id"],
            "levels": [
                {
                    "id": lv["id"],
                    "label": lv["label"],
                    "intensity": lv["intensity"],
                    "port": bool(lv.get("port_mode")),
                }
                for lv in g["levels"]
            ],
        }
        for g in GOALS
    ]


# --- text output ---


def format_goals() -> str:
    lines = ["What do you want to find out?", ""]
    width = max(len(g["id"]) for g in GOALS)
    lines += [f"  {i}. {g['id']:{width}}  {g['title']}" for i, g in enumerate(GOALS, 1)]
    return "\n".join(lines)


def format_plan(plan: dict[str, Any], *, console: bool = False) -> str:
    lines = [
        plan["title"],
        f"  Scan:       {plan['level_label']}",
        f"  Target:     {plan['target']}",
        f"  Workspace:  {plan['workspace']}",
        f"  Intensity:  {plan['intensity_label']}",
        "",
        "It will use:",
    ]
    width = max((len(t["label"]) for t in plan["tools"]), default=0)
    lines += [f"  {t['label']:{width}}  {t['finds']}" for t in plan["tools"]]
    if plan["notes"]:
        lines.append("")
        lines += [f"Note: {note}" for note in plan["notes"]]
    lines += ["", "Command:", f"  {plan['console_command' if console else 'command']}"]
    return "\n".join(lines)


def _is_on(tool: dict[str, Any], config: dict[str, Any]) -> str:
    missing_key = any(not str(config.get(key) or "").strip() for key in tool.get("keys", ()))
    if "external" in tool and (missing_key or not tool.get("keys")):
        return tool["external"]
    if missing_key:
        return "needs an API key"
    if "option" not in tool:
        return "always on"
    return "on" if config.get(tool["option"], True) else "off"


def modes_using(tool_id: str) -> list[str]:
    return [mode for mode, tools in MODE_TOOLS.items() if tool_id in tools]


def format_tool_list() -> str:
    width = max(len(t) for t in TOOLS)
    lines = ["Tools Kitelon runs (kitelon explain <tool> for details):", ""]
    lines += [f"  {tool_id:{width}}  {tool['finds']}" for tool_id, tool in TOOLS.items()]
    return "\n".join(lines)


def format_tool(name: str) -> str:
    key = name.strip().lower()
    tool_id = next(
        (t for t, tool in TOOLS.items() if key in (t, tool["label"].lower())),
        _SOURCE_TOOL.get(key, {"gobuster": "dirsearch", "testssl.sh": "testssl"}.get(key, "")),
    )
    if not tool_id:
        raise GuideError(f"Unknown tool: {name}. Run `kitelon explain` to list them.")
    tool = TOOLS[tool_id]
    config, complete = load_settings("", None)
    lines = [
        tool["label"],
        f"  Finds:     {tool['finds']}",
        f"  Misses:    {tool['misses']}",
        f"  Results:   {tool['read']}",
        f"  Status:    {_is_on(tool, config)}{'' if complete else ' (run with sudo to use your own settings)'}",
        f"  Settings:  {', '.join(tool['settings']) or 'none'}",
        f"  Modes:     {', '.join(modes_using(tool_id))}",
    ]
    if tool["settings"]:
        lines += ["", "Change settings in /root/.kitelon.conf; API keys go in /root/.kitelon_api_keys.conf."]
    return "\n".join(lines)


def format_next(loot_root: Path, workspace: str) -> str:
    """What the latest scan in a workspace found, and what to do about it."""
    from kitelon_engine.findings import parse_findings_jsonl
    from kitelon_engine.runs import RUN_FINDINGS, iter_runs, load_coverage

    runs = iter_runs(loot_root / "workspace" / workspace)
    if not runs:
        raise GuideError(f"No scans recorded in workspace {workspace} yet.")
    path, run = runs[-1]
    findings = parse_findings_jsonl(path / RUN_FINDINGS)
    coverage = load_coverage(path)
    counts = Counter(str(f.get("severity") or "info") for f in findings)
    order = ("critical", "high", "medium", "low", "info")
    summary = ", ".join(f"{counts[s]} {s}" for s in order if counts[s]) or "no findings"

    lines = [f"Last scan: {run.get('target')} ({run.get('mode')}, {run.get('status')}): {summary}"]
    urgent = [f for s in order[:2] for f in findings if f.get("severity") == s]
    if urgent:
        lines += ["", "Look at these first:"]
        lines += [f"  [{f['severity']}] {f.get('name')} on {f.get('hostname')}" for f in urgent[:5]]
        if len(urgent) > 5:
            lines.append(f"  and {len(urgent) - 5} more")

    failed = sorted({str(c["source"]) for c in coverage if c.get("status") == "failed"})
    if failed:
        lines += ["", f"These didn't run properly, so no result isn't good news: {', '.join(failed)}."]

    used = {str(c["source"]) for c in coverage if c.get("status") in ("ok", "skipped")}
    target, mode = str(run.get("target") or ""), run.get("mode")
    ideas = []
    if "httpx" in used and "nuclei" not in used:
        ideas.append(("website", "check the website for known vulnerabilities"))
    if "httpx" in used and "testssl" not in used:
        ideas.append(("tls", "check certificates and TLS settings"))
    if mode == "osint":
        ideas.append(("subdomains", "find the domain's subdomains"))
    for goal_id, what in ideas:
        try:
            parse_target(target, GOALS_BY_ID[goal_id]["target"])
        except GuideError:
            continue
        lines += ["", f"Next, you could {what}:", f"  sudo kitelon guide {goal_id} -t {target} -w {workspace}"]
    return "\n".join(lines)


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown() -> str:
    """docs/GUIDE.md."""
    out = [
        "# Which scan should I run?",
        "",
        "<!-- Generated by `python3 bin/kitelon_guide.py markdown`. Edit bin/kitelon_guide_data.py instead. -->",
        "",
        (
            "Pick the question you want answered. `sudo kitelon guide` asks the same questions, shows exactly "
            "what will run, and starts nothing until you say yes. The web UI's Jobs page has them too."
        ),
        "",
        "Only scan systems you own or have written permission to test. See [LEGAL.md](LEGAL.md).",
        "",
        "## Goals",
        "",
        "| Goal | Question |",
        "|------|----------|",
    ]
    out += [f"| [`{g['id']}`](#{g['id']}) | {_cell(g['title'])} |" for g in GOALS]
    out += ["", "**How intrusive is it?**", ""]
    out += [f"- {text}" for text in INTENSITY.values()]
    for goal in GOALS:
        out += ["", f"### {goal['id']}", "", f"**{goal['title']}** {goal['about']}", ""]
        out += ["| Level | What it does | Intensity | Command |", "|-------|--------------|-----------|---------|"]
        for level in goal["levels"]:
            workspace = suggest_workspace(goal["example"])
            command = f"sudo kitelon -w {workspace} -t {goal['example']} -m {level['mode']}"
            if level["options"].get("preset"):
                command += f" --preset {level['options']['preset']}"
            out.append(f"| {level['id']} | {_cell(level['label'])} | {level['intensity']} | `{command}` |")
        if goal.get("note"):
            out += ["", goal["note"]]
    out += [
        "",
        "## After the scan",
        "",
        (
            "`sudo kitelon guide next -w WORKSPACE` sums up the latest scan: what to look at first, which tools "
            "didn't run properly, and what to try next. A scan started with `sudo kitelon` shows this when it ends."
        ),
        "",
        "## Tools",
        "",
        "`sudo kitelon explain TOOL` shows this for one tool, plus whether it's switched on.",
        "",
        "| Tool | Finds | Misses | Reading the results |",
        "|------|-------|--------|---------------------|",
    ]
    out += [
        f"| `{tool_id}` | {_cell(t['finds'])} | {_cell(t['misses'])} | {_cell(t['read'])} |"
        for tool_id, t in TOOLS.items()
    ]
    return "\n".join(out) + "\n"


# --- interactive ---


def _choose(ask: Ask, out: Out, prompt: str, ids: list[str], default: str | None = None) -> str:
    suffix = f" [{ids.index(default) + 1}]" if default else ""
    while True:
        answer = ask(f"{prompt}{suffix}: ").strip().lower()
        if not answer and default:
            return default
        if answer in ids:
            return answer
        if answer.isdigit() and 1 <= int(answer) <= len(ids):
            return ids[int(answer) - 1]
        out(f"Enter a number from 1 to {len(ids)}.")


def wizard(
    ask: Ask,
    out: Out,
    *,
    goal: str | None = None,
    target: str | None = None,
    level: str | None = None,
    port: int | None = None,
    workspace: str | None = None,
) -> dict[str, Any]:
    """Ask for whatever wasn't given and return the plan. Starts nothing."""
    if not goal:
        out(format_goals())
        out("")
        goal = _choose(ask, out, "Goal", list(GOALS_BY_ID))
    chosen = get_goal(goal)
    given_level = get_level(chosen, level)
    if not target:
        out(f"\n{chosen['about']}")
        while not target:
            answer = ask(f"{_TARGET_PROMPT[chosen['target']]} (e.g. {chosen['example']}): ")
            try:
                parse_target(answer, chosen["target"])
                target = answer
            except GuideError as exc:
                out(str(exc))
    if not level and len(chosen["levels"]) > 1:
        out("\nHow far should it go?")
        for i, item in enumerate(chosen["levels"], 1):
            out(f"  {i}. {item['label']} ({item['intensity']})")
        level = _choose(ask, out, "Level", [lv["id"] for lv in chosen["levels"]], given_level["id"])
    return build_plan(goal, target, level=level, port=port, workspace=workspace)


def confirm(ask: Ask, question: str) -> bool:
    return ask(f"{question} [y/N]: ").strip().lower() in ("y", "yes")


def start_scan(plan: dict[str, Any]) -> int:
    """Replace this process with the scan."""
    from kitelon_engine.context import default_install_dir

    command = [str(default_install_dir() / "kitelon"), *plan["args"]]
    if os.geteuid() != 0:
        command.insert(0, "sudo")
    sys.stdout.flush()
    os.execvp(command[0], command)
    return 1  # only reached when execvp is replaced in tests


# --- command line ---


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kitelon", description="Pick a scan by goal, or look up a tool.")
    sub = parser.add_subparsers(dest="command", required=True)

    guide = sub.add_parser("guide", help="Pick a scan by goal", epilog=format_goals(),
                           formatter_class=argparse.RawDescriptionHelpFormatter)
    guide.add_argument("goal", nargs="?", choices=[*GOALS_BY_ID, "next"], metavar="GOAL",
                       help="A goal listed below, or 'next' for what to do after a scan")
    guide.add_argument("-t", dest="target", help="Host, domain, URL or address range")
    guide.add_argument("-w", dest="workspace", help="Workspace (default: named after the target)")
    guide.add_argument("-l", "--level", help="quick, standard or deep, where the goal has them")
    guide.add_argument("-p", dest="port", type=int, help="Check one port (website and tls goals)")

    explain = sub.add_parser("explain", help="What a tool finds and misses")
    explain.add_argument("tool", nargs="?")

    sub.add_parser("markdown", help="Print docs/GUIDE.md")
    return parser


def _guide(args: argparse.Namespace) -> int:
    if args.goal == "next":
        from kitelon_db import normalize_workspace_alias
        from kitelon_engine.context import default_install_dir

        if not args.workspace:
            raise GuideError("Add the workspace: kitelon guide next -w WORKSPACE")
        try:
            alias = normalize_workspace_alias(args.workspace)
            print(format_next(default_install_dir() / "loot", alias))
        except PermissionError:
            raise GuideError("Scan results are only readable as root. Run it with sudo.") from None
        return 0

    interactive = sys.stdin.isatty()
    if not interactive and not (args.goal and args.target):
        print(format_goals())
        print("\nSee the plan for one: kitelon guide GOAL -t TARGET")
        return 0
    if interactive:
        plan = wizard(input, print, goal=args.goal, target=args.target, level=args.level,
                      port=args.port, workspace=args.workspace)
    else:
        plan = build_plan(args.goal, args.target, level=args.level, port=args.port,
                          workspace=args.workspace)
    print(f"\n{format_plan(plan)}\n")
    if not interactive:
        return 0
    if not confirm(input, "Start this scan now? Only scan systems you're allowed to test."):
        print("Nothing started.")
        return 0
    return start_scan(plan)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "markdown":
            sys.stdout.write(render_markdown())
            return 0
        if args.command == "explain":
            print(format_tool(args.tool) if args.tool else format_tool_list())
            return 0
        return _guide(args)
    except GuideError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nNothing started.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
