"""Settings from the environment (a .env file in the project folder is read too)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]


def _int(value: str | None, default: int, low: int, high: int) -> int:
    try:
        return min(high, max(low, int(value))) if value else default
    except ValueError:
        return default


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("'\"")
    return values


@dataclass
class Settings:
    port: int = 5220
    data_dir: Path = ROOT / "data"
    static_dir: Path = ROOT / "frontend" / "dist"
    openssl_path: str | None = None
    handshake_timeout: float = 8.0
    max_parallel_scans: int = 2
    dev_origins: list[str] = field(default_factory=list)  # the Vite dev server, only when QS_DEV=1
    openai_api_key: str = field(default="", repr=False)
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-6.2-sol"
    openai_key_source: str = ""  # "keychain", "environment" or ".env"
    ai_blocked: str = ""  # why AI overviews are off despite a key (an AI address that isn't OpenAI's)
    ai_daily_limit: int = 50  # AI overviews per day (UTC); 0 = no limit
    ai_redact_hosts: bool = False  # leave the site's name out of what is sent to OpenAI
    retention_days: int = 90  # saved scans older than this are deleted; 0 = keep (up to 500 scans)
    warnings: list[str] = field(default_factory=list)

    @property
    def allowed_hosts(self) -> set[str]:
        return {f"localhost:{self.port}", f"127.0.0.1:{self.port}"}

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts} | set(self.dev_origins)


def _secret(value: str | None) -> str:
    """Placeholders copied from .env.example count as no key."""
    v = (value or "").strip()
    return "" if re.fullmatch(r"(?i)|sk-\.\.\.|your[-_ ]?key.*|changeme", v) else v


OPENAI_HOST = "api.openai.com"


def _keychain_lookup(account: str) -> str | None:
    from . import keystore
    return keystore.get(account)


def load_settings(env: dict[str, str] | None = None, env_file: Path = ROOT / ".env",
                  keychain: Callable[[str], str | None] | None = None) -> Settings:
    """Settings from the environment and .env. The OpenAI key comes from, in order: the real environment, the
    keychain, then .env. The keychain is read only for the real environment (or when a lookup is passed in)."""
    process_env = os.environ if env is None else env
    if keychain is None and env is None and process_env.get("QS_NO_KEYCHAIN") != "1":
        keychain = _keychain_lookup
    # Development mode (which also accepts requests from the Vite dev server's pages) comes only from the real
    # environment, as scripts/dev.sh sets it, never from .env, so it can't stay switched on by accident.
    # The same goes for sending AI requests anywhere other than OpenAI: a changed .env can't turn that on.
    dev = process_env.get("QS_DEV") == "1"
    allow_custom_ai = process_env.get("QS_ALLOW_CUSTOM_AI_URL") == "1"
    file_env = read_env_file(env_file)
    env = {**file_env, **process_env}
    warnings: list[str] = []

    key, source = _secret(process_env.get("OPENAI_API_KEY")), "environment"
    if not key and keychain:
        try:
            key, source = _secret(keychain("OPENAI_API_KEY")), "keychain"
        except Exception as e:  # noqa: BLE001 - a keychain problem must not stop the app
            warnings.append(f"The OpenAI key couldn't be read from the keychain: {e}")
            key = ""
        if key and _secret(file_env.get("OPENAI_API_KEY")):
            warnings.append("A copy of an OpenAI key is still in .env, where any program you run can read it. "
                            "Remove the OPENAI_API_KEY line (./scripts/set-key.sh offers to).")
    if not key:
        key, source = _secret(file_env.get("OPENAI_API_KEY")), ".env"
        if key:
            warnings.append("The OpenAI key is stored in .env, where any program you run can read it. "
                            "Move it to the keychain with ./scripts/set-key.sh.")
    if not key:
        source = ""

    base_url = (env.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").strip().rstrip("/")
    blocked = ""
    try:
        parts = urlsplit(base_url)
        scheme, host, port = parts.scheme, parts.hostname, parts.port
    except ValueError:
        scheme = host = port = None
        blocked = "AI overviews are off: OPENAI_BASE_URL isn't a valid address."
    if not blocked and not allow_custom_ai and not (scheme == "https" and host == OPENAI_HOST and port in (None, 443)):
        blocked = (f"AI overviews are off: OPENAI_BASE_URL points to {host or base_url!r}, not {OPENAI_HOST}. "
                   "Scan results and the API key are sent only to OpenAI unless QuantumShield is started with "
                   "QS_ALLOW_CUSTOM_AI_URL=1.")
    if blocked:
        warnings.append(blocked)

    return Settings(
        port=_int(env.get("PORT"), 5220, 1, 65535),
        data_dir=Path(env.get("DATA_DIR") or ROOT / "data").resolve(),
        openssl_path=env.get("OPENSSL_PATH") or None,
        handshake_timeout=float(_int(env.get("HANDSHAKE_TIMEOUT_SECONDS"), 8, 2, 30)),
        dev_origins=["http://localhost:5173", "http://127.0.0.1:5173"] if dev else [],
        openai_api_key=key,
        openai_base_url=base_url,
        openai_model=(env.get("OPENAI_MODEL") or "gpt-6.2-sol").strip(),
        openai_key_source=source,
        ai_blocked=blocked,
        ai_daily_limit=_int(env.get("AI_DAILY_LIMIT"), 50, 0, 10000),
        ai_redact_hosts=env.get("AI_REDACT_HOSTNAMES", "").strip().lower() in ("1", "true", "yes"),
        retention_days=_int(env.get("SCAN_RETENTION_DAYS"), 90, 0, 3650),
        warnings=warnings,
    )
