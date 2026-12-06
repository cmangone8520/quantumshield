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
    # Listen on this computer only.
    uvicorn.run(app, host="127.0.0.1", port=settings.port, log_level="warning", server_header=False)


if __name__ == "__main__":
    main()
