"""Startup integrity checks: has the code or the OpenSSL binary changed since ./scripts/install.sh ran?

The install script records the git commit and the OpenSSL binary's SHA-256 in data/install.json. At startup the app
compares them with what it is about to run, and warns (in the console, the dashboard and the audit log) when they
differ: a swapped OpenSSL binary runs with your rights, and code changed in place may not be code you reviewed.

    python -m quantumshield.integrity record     # run by ./scripts/install.sh
    python -m quantumshield.integrity check
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .config import ROOT, Settings, load_settings


def sha256_file(path: str | Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def resolve_binary(path: str | None) -> str | None:
    found = shutil.which(path or "openssl")
    return str(Path(found).resolve()) if found else None


def git_state(root: Path = ROOT) -> dict | None:
    """The checked-out commit and whether tracked files have uncommitted changes; None outside a git checkout."""
    if not (root / ".git").exists() or not shutil.which("git"):
        return None
    try:
        commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,
                                timeout=10).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return {"commit": commit or None, "dirty": bool(dirty)}


def _record_path(settings: Settings) -> Path:
    return settings.data_dir / "install.json"


def record(settings: Settings) -> dict:
    binary = resolve_binary(settings.openssl_path)
    git = git_state() or {}
    data = {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": git.get("commit"),
        "openssl_path": binary,
        "openssl_sha256": sha256_file(binary) if binary else None,
    }
    settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = _record_path(settings)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    return data


def check(settings: Settings, openssl_path: str | None = None) -> tuple[dict, list[str]]:
    """What is running now, and warnings where it differs from what was installed."""
    binary = resolve_binary(openssl_path or settings.openssl_path)
    git = git_state()
    facts = {
        "commit": (git or {}).get("commit"),
        "uncommitted_changes": (git or {}).get("dirty"),
        "openssl_path": binary,
        "openssl_sha256": sha256_file(binary) if binary else None,
        "openssl_changed": False,
    }
    warnings: list[str] = []
    try:
        installed = json.loads(_record_path(settings).read_text())
    except (OSError, ValueError):
        installed = None
    if installed is None:
        warnings.append("No install record: run ./scripts/install.sh so code and OpenSSL changes can be detected.")
        return facts, warnings
    if installed.get("openssl_path") and installed["openssl_path"] != binary:
        facts["openssl_changed"] = True
        warnings.append(f"The OpenSSL program changed since install ({installed['openssl_path']} → {binary}), so it "
                        "isn't run and scans are off. If you changed it, run ./scripts/install.sh again.")
    elif installed.get("openssl_sha256") and facts["openssl_sha256"] != installed["openssl_sha256"]:
        facts["openssl_changed"] = True
        warnings.append(f"The OpenSSL program at {binary} has changed since install (different SHA-256), so it isn't "
                        "run and scans are off. If you upgraded OpenSSL, run ./scripts/install.sh again; otherwise "
                        "investigate.")
    if git and installed.get("commit") and git["commit"] != installed["commit"]:
        warnings.append(f"The code is at commit {str(git['commit'])[:12]}, not the installed {installed['commit'][:12]}. "
                        "If you updated it, run ./scripts/install.sh again.")
    if git and git["dirty"]:
        warnings.append("Tracked files have uncommitted changes: the running code isn't exactly any commit.")
    return facts, warnings


def _main(argv: list[str]) -> int:
    settings = load_settings()
    if argv[:1] == ["record"]:
        data = record(settings)
        print(f"Recorded commit {str(data['commit'])[:12]} and OpenSSL {data['openssl_path']} "
              f"(sha256 {str(data['openssl_sha256'])[:16]}…) in {_record_path(settings)}")
        return 0
    if argv[:1] == ["check"]:
        facts, warnings = check(settings)
        print(json.dumps(facts, indent=2))
        for w in warnings:
            print(f"WARNING: {w}")
        return 1 if warnings else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
