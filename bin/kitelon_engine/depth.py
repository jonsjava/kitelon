"""Scan depth (SCAN_DEPTH=quick|standard|deep) and the wordlist tier it selects."""

from pathlib import Path
from typing import Any

DEPTHS = ("quick", "standard", "deep")
DEFAULT_DEPTH = "standard"

# Wordlist file names under WORDLIST_DIR. install.sh downloads the SecLists
# sources from a pinned commit (sha256-checked); web-brute-common.txt also
# ships in the repo so a checkout without network still has a usable list.
COMMON = "web-brute-common.txt"  # Discovery/Web-Content/common.txt
MEDIUM = "web-brute-medium.txt"  # Discovery/Web-Content/raft-medium-directories.txt
LARGE = "web-brute-large.txt"  # Discovery/Web-Content/raft-large-directories.txt
API = "web-api-endpoints.txt"  # Discovery/Web-Content/api/api-endpoints.txt
DEEP = "web-brute-deep.txt"  # LARGE + API, de-duplicated by install.sh

# Preferred list first, then fallbacks when a tier is not installed.
WORDLIST_TIERS: dict[str, tuple[str, ...]] = {
    "quick": (COMMON,),
    "standard": (MEDIUM, COMMON),
    "deep": (DEEP, LARGE, MEDIUM, COMMON),
}


def normalize_depth(value: Any) -> str:
    """Return a valid depth name; unknown or empty values fall back to standard."""
    text = str(value or "").strip().lower()
    return text if text in DEPTHS else DEFAULT_DEPTH


def scan_depth(options: dict[str, Any]) -> str:
    return normalize_depth(options.get("scan_depth"))


def wordlist_dir(options: dict[str, Any], install_dir: Path) -> Path:
    return Path(options.get("wordlist_dir") or install_dir / "wordlists")


def resolve_wordlist(directory: Path, depth: str) -> tuple[Path, bool]:
    """Wordlist for ``depth`` and whether it is the tier's preferred list.

    Falls back down the tier's chain to whichever list is installed; when none
    is, returns the common list path (callers skip brute force if it is missing).
    """
    candidates = WORDLIST_TIERS[normalize_depth(depth)]
    for index, name in enumerate(candidates):
        path = directory / name
        if path.is_file():
            return path, index == 0
    return directory / COMMON, False
