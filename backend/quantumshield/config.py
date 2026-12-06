"""Settings from the environment (a .env file in the project folder is read too)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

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

    @property
    def allowed_hosts(self) -> set[str]:
        return {f"localhost:{self.port}", f"127.0.0.1:{self.port}"}

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts} | set(self.dev_origins)


def load_settings(env: dict[str, str] | None = None, env_file: Path = ROOT / ".env") -> Settings:
    process_env = os.environ if env is None else env
    # Development mode (which also accepts requests from the Vite dev server's pages) comes only from the real
    # environment, as scripts/dev.sh sets it, never from .env, so it can't stay switched on by accident.
    dev = process_env.get("QS_DEV") == "1"
    env = {**read_env_file(env_file), **process_env}
    return Settings(
        port=_int(env.get("PORT"), 5220, 1, 65535),
        data_dir=Path(env.get("DATA_DIR") or ROOT / "data").resolve(),
        openssl_path=env.get("OPENSSL_PATH") or None,
        handshake_timeout=float(_int(env.get("HANDSHAKE_TIMEOUT_SECONDS"), 8, 2, 30)),
        dev_origins=["http://localhost:5173", "http://127.0.0.1:5173"] if dev else [],
    )
