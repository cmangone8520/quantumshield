# QuantumShield

QuantumShield analyzes the cryptographic security of public websites, including how ready they are for post-quantum cryptography. It runs on your own computer.

Enter a website. QuantumShield runs about 40 TLS handshakes against it and shows the results on a dashboard:
- **TLS versions:** which of TLS 1.0, 1.1, 1.2 and 1.3 the server accepts.
- **Cipher suites:** which ones are accepted, and the one negotiated.
- **Certificates:** signature algorithms, RSA key sizes and elliptic curves, across every certificate type the server offers (ECDSA, RSA, EdDSA and post-quantum ML-DSA) and the whole chain.
- **Key exchange:** support for hybrid post-quantum key exchange (`X25519MLKEM768` and others), pure ML-KEM, and classical groups.
- **Risk assessment:** a 0–100 score and an A–F grade, findings ranked by severity with recommendations, and an inventory of every quantum-vulnerable RSA, elliptic-curve and Diffie-Hellman dependency.
- **AI overview (optional):** an AI-written summary of how ready the site is for post-quantum computing, with a prioritised plan for preparing it. It uses OpenAI and needs a key; everything else works without one.
- **Exports:** an HTML report (print it to PDF), Markdown, or JSON with the full evidence.

Backend: Python with FastAPI. Dashboard: React with TypeScript (Vite). See [ARCHITECTURE.md](ARCHITECTURE.md) for how it works.

## Requirements

| Software | Version | Why |
|---|---|---|
| Python | 3.11 or later | Backend |
| Node.js | 20 or later (with npm) | Builds the dashboard |
| OpenSSL command-line tool | 3.5 or later | Runs the test handshakes. Only 3.5+ has ML-KEM, which the post-quantum tests need. On macOS: `brew install openssl@3`. |

The built-in `openssl` on macOS is LibreSSL, which can't run these tests. The install script finds a Homebrew OpenSSL and records it in `.env`. You can also set `OPENSSL_PATH` there yourself.

## Install and run

```bash
./scripts/install.sh   # Python environment, packages, dashboard build
./scripts/start.sh     # http://localhost:5220
```

Open http://localhost:5220, enter a website (for example `cloudflare.com` or `https://example.com:8443`), and choose **Scan**. A scan takes about 5–30 seconds.

### Manual installation

```bash
python3 -m venv .venv
.venv/bin/pip install --prefer-binary -r backend/requirements-dev.txt -c backend/constraints.txt
(cd frontend && npm ci && npm run build)
cd backend && ../.venv/bin/python -m quantumshield
```

`constraints.txt` pins the exact package versions the tests passed with. `--prefer-binary` matters on older Macs: without it, pip may try to compile `cryptography` from Rust source.

## AI overview (optional)

Add an OpenAI API key to `.env` and restart:

```bash
OPENAI_API_KEY=sk-...
# OPENAI_MODEL=gpt-6.2-sol   (the default)
```

Each report then has a **Generate AI overview** button. The overview covers:
- the site's post-quantum readiness, and its exposure to "harvest now, decrypt later"
- what's already protected
- the risk to certificates and signatures
- a step-by-step preparation plan, with priority, effort and who typically does each step

The overview is saved with the scan and included in exports, labelled as AI-generated. Check it against the rule-based findings, which don't depend on AI.

Only the scan's assessment is sent to OpenAI: the statuses, findings and certificate details the report already shows. The key stays on this computer's server, never reaches the browser, and is removed from error messages.

## Tests

```bash
./scripts/test.sh
```

- **Backend (pytest):** starts real local TLS servers with `openssl s_server`, using test certificates generated at run time. The servers are configured several ways:
  - modern hybrid post-quantum with dual ECDSA and RSA certificates
  - legacy TLS 1.0
  - an ML-DSA certificate
  - a server behind a proxy that drops post-quantum handshakes

  The backend tests also cover input checks, the private-address filter, the output parser, scoring, report escaping and the API's protections. The AI overview is tested against a local mock of the OpenAI API, including that the key never leaks and redirects are never followed.
- **Dashboard (Vitest and Testing Library):** run against saved real scan results.

## Development

```bash
./scripts/dev.sh       # API with auto-reload on :5220, dashboard with hot reload on http://localhost:5173
```

## Settings

Copy `.env.example` to `.env` to change:

| Setting | What it does |
|---|---|
| `PORT` | The port the app runs on |
| `DATA_DIR` | Where saved scans are stored |
| `OPENSSL_PATH` | Which OpenSSL to use |
| `HANDSHAKE_TIMEOUT_SECONDS` | How long to wait for each handshake |
| `OPENAI_API_KEY`, `OPENAI_MODEL` | Turn on AI overviews, and choose the model |

## Safety

- **Public websites only.** Addresses that resolve to private, loopback, link-local or reserved ranges are refused, including IPv6 forms that carry such addresses. Scans connect to the exact address that was checked.
- **Only reachable from this computer.** The app listens on 127.0.0.1. It refuses requests addressed to other host names and requests from other websites' pages.
- **Scans don't send data.** Each test is a TLS handshake with nothing sent over it.
- **AI is opt-in.** OpenAI is contacted only when you choose **Generate AI overview**, and only with that scan's results.
- **Saved scans are private.** They're stored in `data/`, readable only by your account.

## Limits

Results show what this computer's OpenSSL could test, from one network location, against one server address.
- A load balancer can route different visitors to servers with different settings.
- Options your OpenSSL lacks are reported as "can't test here" rather than as unsupported. For example, 3DES is missing from most modern OpenSSL builds.
