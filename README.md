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
| Node.js | 22.12 or later (with npm) | Builds and tests the dashboard |
| OpenSSL command-line tool | 3.5 or later | Runs the test handshakes. Only 3.5+ has ML-KEM, which the post-quantum tests need. On macOS: `brew install openssl@3`. |

The built-in `openssl` on macOS is LibreSSL, which can't run these tests. The install script finds a Homebrew OpenSSL and records it in `.env`. You can also set `OPENSSL_PATH` there yourself.

QuantumShield runs on macOS and Linux. On Windows, use WSL (Windows Subsystem for Linux): the scripts are bash. [WINDOWS-11-SETUP.md](WINDOWS-11-SETUP.md) walks through it step by step.

### Installing the requirements

**macOS** (with [Homebrew](https://brew.sh)):

```bash
brew install python@3.13 node openssl@3
```

**Linux:** use your distribution's packages if they're new enough. Check with `python3 --version`, `node --version` and `openssl version`.
- **Python:** Debian and Ubuntu also need the `python3-venv` package.
- **Node.js:** if your distribution's version is older than 22.12, install a current LTS release from [nodejs.org](https://nodejs.org) or with a version manager such as nvm.
- **OpenSSL:** if your distribution has an older OpenSSL than 3.5, the app still works, but post-quantum key exchange can't be tested. Install OpenSSL 3.5 or later alongside it and set `OPENSSL_PATH` to its `openssl` program.

## Get the code

The repository is public, so cloning needs no sign-in:

```bash
git clone https://github.com/cmangone8520/quantumshield.git
cd quantumshield
```

With the GitHub CLI, `gh repo clone cmangone8520/quantumshield` does the same. Run every command below from the `quantumshield` folder.

## Install and run

```bash
./scripts/install.sh   # Python environment, packages, dashboard build
./scripts/start.sh     # http://localhost:5220
```

The install script checks for Python 3.11+ and OpenSSL 3.5+ and says what's missing. It's safe to run again, for example after installing OpenSSL. Stop the app with Ctrl+C.

Open http://localhost:5220, enter a website (for example `cloudflare.com` or `https://example.com:8443`), and choose **Scan**. Most scans take a few seconds. A server that drops test connections can take up to about a minute and a half, because those tests are retried one at a time.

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
  - hostile servers whose certificate names, or data sent after the handshake, try to fake results

  The backend tests also cover input checks, the private-address filter, the output parser, scoring, report escaping and the API's protections. The AI overview is tested against a local mock of the OpenAI API, including that the key never leaks and redirects are never followed.
- **Dashboard (Vitest and Testing Library):** run against saved real scan results.
- **Acceptance tests:** pytest-bdd scenarios are in `backend/tests/features/`; dashboard interactions use Vitest. Build the frontend first (`npm run build` in `frontend/`) to run the acceptance scenario that serves the real dashboard assets through FastAPI.

CI runs the backend on OpenSSL 3.0 and 3.5 and reports branch-aware coverage. Only the three post-quantum integration tests skip on OpenSSL 3.0; CI requires every backend test to run on OpenSSL 3.5. It also builds, typechecks, lints, and tests the dashboard.

## Development

```bash
./scripts/dev.sh       # API with auto-reload on :5220, dashboard with hot reload on http://localhost:5173
./scripts/build.sh     # rebuild the dashboard that ./scripts/start.sh serves
(cd frontend && npm run lint)
```

## Settings

Set these in `.env` in the project folder. `.env.example` lists them all. If `.env` already exists, because the install script saved `OPENSSL_PATH` there, add lines to it rather than copying over it.

| Setting | What it does |
|---|---|
| `PORT` | The port the app runs on |
| `DATA_DIR` | Where saved scans are stored |
| `OPENSSL_PATH` | Which OpenSSL to use |
| `HANDSHAKE_TIMEOUT_SECONDS` | How long to wait for each handshake (2–30, default 8) |
| `OPENAI_API_KEY`, `OPENAI_MODEL` | Turn on AI overviews, and choose the model (default `gpt-6.2-sol`) |
| `OPENAI_BASE_URL` | A different OpenAI-compatible API address (default `https://api.openai.com/v1`) |

Restart the app after changing `.env`.

## Safety

- **Public websites only.** Addresses that resolve to private, loopback, link-local or reserved ranges are refused, including IPv6 forms that carry such addresses. Scans connect to the exact address that was checked.
- **Only reachable from this computer.** The app listens on 127.0.0.1. It refuses requests addressed to other host names and requests from other websites' pages.
- **Scans don't send data.** Each test is a TLS handshake with nothing sent over it.
- **AI is opt-in.** OpenAI is contacted only when you choose **Generate AI overview**, and only with that scan's results.
- **Saved scans are private.** They're stored in `data/`, readable only by your account.

## Troubleshooting

| Problem | What to do |
|---|---|
| The bottom of the scan history says "post-quantum tests off", or post-quantum groups show "Can’t test here" | The app found an OpenSSL older than 3.5, or LibreSSL. Install OpenSSL 3.5+ and set `OPENSSL_PATH` in `.env`, or rerun `./scripts/install.sh`. Then restart. |
| `npm ci` fails with `EACCES` or `EPERM` under `~/.npm` | Some files in npm's cache belong to root, usually because `sudo npm` was used once. Run `sudo chown -R "$(id -u):$(id -g)" ~/.npm` and install again. |
| pip tries to build `cryptography` and fails asking for Rust | Use `--prefer-binary` with `-c backend/constraints.txt` (the install script does). Older macOS versions only have ready-made packages for the pinned version. |
| `python3 -m venv` fails on Debian or Ubuntu | Install the `python3-venv` package. |
| `address already in use` when starting | Another program is using port 5220. Set a different `PORT` in `.env`. |
| `Unexpected host` | Open the app as `http://localhost:5220` or `http://127.0.0.1:5220`. Other names for this computer are refused on purpose. |
| The dashboard is blank or out of date | Run `./scripts/build.sh`, then restart. |
| A website is refused as "private or reserved" | That's on purpose: only public websites can be scanned. |
| "AI overviews are off" | `OPENAI_API_KEY` isn't set, or is still a placeholder or commented out (`#`). Fix the line in `.env` and restart. |
| "OpenAI rejected the API key" | The key is wrong or was revoked. Create a new one in your OpenAI account. |

## Limits

Results show what this computer's OpenSSL could test, from one network location, against one server address.
- A load balancer can route different visitors to servers with different settings.
- Options your OpenSSL lacks are reported as "can't test here" rather than as unsupported. For example, 3DES is missing from most modern OpenSSL builds.
