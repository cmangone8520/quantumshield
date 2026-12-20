"""Run QuantumShield: python -m quantumshield (from the backend folder)."""

import uvicorn

from .app import create_app
from .config import load_settings


def main() -> None:
    settings = load_settings()
    app = create_app(settings)
    print(f"QuantumShield running at http://localhost:{settings.port}  (Ctrl+C to stop)")
    print(f"OpenSSL {app.state.openssl_version}: post-quantum tests "
          f"{'available' if app.state.post_quantum else 'unavailable (needs OpenSSL 3.5+)'}")
    if settings.openai_api_key and not settings.ai_blocked:
        print(f"AI overviews: on (model {settings.openai_model}, key from {settings.openai_key_source}, "
              f"limit {settings.ai_daily_limit or 'none'} a day)")
    elif not settings.openai_api_key:
        print("AI overviews: off (store a key with ./scripts/set-key.sh to turn them on)")
    print(f"Audit log: {settings.data_dir / 'audit.log'}")
    for warning in app.state.warnings:
        print(f"WARNING: {warning}")
    # Listen on this computer only.
    uvicorn.run(app, host="127.0.0.1", port=settings.port, log_level="warning", server_header=False)


if __name__ == "__main__":
    main()
