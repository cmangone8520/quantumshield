"""Secrets kept in the operating system's keychain instead of plain files.

macOS: the login Keychain, through the `security` tool. Linux: the Secret Service (GNOME Keyring, KWallet), through
`secret-tool`. Secrets never appear on a command line, where other programs could read them: they are written
through standard input.

Command-line use (from the backend folder):
    python -m quantumshield.keystore set OPENAI_API_KEY      # reads the secret from standard input
    python -m quantumshield.keystore delete OPENAI_API_KEY
    python -m quantumshield.keystore status
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SERVICE = "quantumshield"
# Secrets are written through a command interpreter, so only characters that need no quoting are accepted.
# OpenAI keys and Fernet keys use only these.
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_\-=.]{8,512}$")
SAFE_ACCOUNT = re.compile(r"^[A-Z_]{3,40}$")


class KeystoreError(Exception):
    """The keychain exists but couldn't be read or written (for example, it is locked)."""


def backend(env: os._Environ | dict | None = None) -> str | None:
    """Which keychain is available: "macos", "secret-tool", or None (also when QS_NO_KEYCHAIN=1)."""
    env = os.environ if env is None else env
    if env.get("QS_NO_KEYCHAIN") == "1":
        return None
    if sys.platform == "darwin" and shutil.which("security"):
        return "macos"
    if shutil.which("secret-tool"):
        return "secret-tool"
    return None


def _run(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as e:
        raise KeystoreError(f"Couldn't run {args[0]}: {e}") from None


def get(account: str) -> str | None:
    """The secret, or None if there is none. Raises KeystoreError if the keychain can't be read."""
    if not SAFE_ACCOUNT.match(account):
        raise ValueError("bad account name")
    kind = backend()
    if kind == "macos":
        proc = _run(["security", "find-generic-password", "-s", SERVICE, "-a", account, "-w"])
        if proc.returncode == 44:  # errSecItemNotFound
            return None
        if proc.returncode != 0:
            raise KeystoreError(f"The Keychain couldn't be read ({proc.stderr.strip() or proc.returncode}). "
                                "Unlock it and restart QuantumShield.")
        return proc.stdout.strip() or None
    if kind == "secret-tool":
        proc = _run(["secret-tool", "lookup", "service", SERVICE, "account", account])
        if proc.returncode != 0:
            if proc.stderr.strip():
                raise KeystoreError(f"The Secret Service couldn't be read: {proc.stderr.strip()}")
            return None
        return proc.stdout.strip() or None
    return None


def put(account: str, value: str) -> None:
    """Stores (or replaces) a secret. Raises KeystoreError on failure."""
    if not SAFE_ACCOUNT.match(account):
        raise ValueError("bad account name")
    if not SAFE_VALUE.match(value):
        raise KeystoreError("That doesn't look like a valid key (letters, digits, - _ = . only).")
    kind = backend()
    if kind == "macos":
        # `security -i` reads commands from standard input, so the secret never appears in a process listing.
        proc = _run(["security", "-i"], stdin=f"add-generic-password -U -s {SERVICE} -a {account} "
                                              f"-l QuantumShield-{account} -w {value}\n")
    elif kind == "secret-tool":
        proc = _run(["secret-tool", "store", f"--label=QuantumShield {account}", "service", SERVICE,
                     "account", account], stdin=value)
    else:
        raise KeystoreError("No keychain is available on this computer.")
    if proc.returncode != 0 or get(account) != value:
        raise KeystoreError(f"The secret couldn't be stored ({proc.stderr.strip() or 'unknown error'}).")


def delete(account: str) -> bool:
    if not SAFE_ACCOUNT.match(account):
        raise ValueError("bad account name")
    kind = backend()
    if kind == "macos":
        return _run(["security", "delete-generic-password", "-s", SERVICE, "-a", account]).returncode == 0
    if kind == "secret-tool":
        return _run(["secret-tool", "clear", "service", SERVICE, "account", account]).returncode == 0
    return False


def data_key(data_dir: Path) -> tuple[bytes, str]:
    """The key that encrypts saved scans, and where it is kept ("keychain" or "file").

    The key lives in the keychain, away from the data it protects. Only where no keychain exists is it kept in
    data/data.key (readable only by you), which still protects copies of the database taken on their own.
    """
    from cryptography.fernet import Fernet

    if (data_dir / "data.key").is_file() or not backend():
        return file_key(data_dir), "file"
    existing = get("DATA_KEY")
    if existing:
        return existing.encode(), "keychain"
    new = Fernet.generate_key().decode()
    put("DATA_KEY", new)
    return new.encode(), "keychain"


def file_key(data_dir: Path) -> bytes:
    """The key in data/data.key (readable only by you), created if missing."""
    from cryptography.fernet import Fernet

    key_file = data_dir / "data.key"
    if key_file.is_file():
        return key_file.read_bytes().strip()
    key = Fernet.generate_key()
    fd = os.open(key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def _main(argv: list[str]) -> int:
    if len(argv) >= 1 and argv[0] == "status":
        print(f"Keychain: {backend() or 'none available'}")
        for account in ("OPENAI_API_KEY", "DATA_KEY"):
            try:
                print(f"{account}: {'stored' if get(account) else 'not stored'}")
            except KeystoreError as e:
                print(f"{account}: {e}")
        return 0
    if len(argv) == 2 and argv[0] == "set":
        value = sys.stdin.readline().strip()
        try:
            put(argv[1], value)
        except KeystoreError as e:
            print(e, file=sys.stderr)
            return 1
        print(f"Stored {argv[1]} in the {backend()} keychain.")
        return 0
    if len(argv) == 2 and argv[0] == "delete":
        print("Deleted." if delete(argv[1]) else "Nothing to delete.")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
