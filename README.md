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

The install script checks for Python 3.11+ and OpenSSL 3.5+ and says what's missing. It's safe to run again, for example after installing OpenSSL or pulling new code. Stop the app with Ctrl+C.

The install script also guards against supply-chain attacks:
- **Python packages** are installed from `backend/requirements-lock.txt`, and each file is checked against its SHA-256 hash. A package that was swapped or altered is refused.
- **Dashboard packages** are installed with `--ignore-scripts`, which is also set in `frontend/.npmrc`. A hijacked dependency's install script never runs. npm's registry signatures are then verified.
- **An integrity record** of the git commit and the OpenSSL program's SHA-256 is saved in `data/install.json`. Every start compares against it (see [Security](#security)).

Open http://localhost:5220, enter a website (for example `cloudflare.com` or `https://example.com:8443`), and choose **Scan**. Most scans take a few seconds. A server that drops test connections can take up to about a minute and a half, because those tests are retried one at a time.

### Manual installation

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes --prefer-binary -r backend/requirements-lock.txt
(cd frontend && npm ci --ignore-scripts && npm run build)
(cd backend && ../.venv/bin/python -m quantumshield.integrity record)
cd backend && ../.venv/bin/python -m quantumshield
```

`constraints.txt` pins the exact package versions the tests passed with. `requirements-lock.txt` adds the hash of every file PyPI has for those versions; regenerate it with `./scripts/lock.sh` after changing `constraints.txt` (CI checks they match). `--prefer-binary` matters on older Macs: without it, pip may try to compile `cryptography` from Rust source.

## AI overview (optional)

Store an OpenAI API key in the keychain and restart:

```bash
./scripts/set-key.sh      # asks for the key without showing it; offers to move one that's already in .env
```

The key goes into the macOS Keychain (or the Secret Service on Linux), not a file. Programs that collect secrets from project folders, such as a malicious package's install script, look for `.env` files. A key in `.env` still works, but the app warns about it at every start. Use a separate key for each app, so one leak can be revoked without breaking the others, and set a monthly budget for it in OpenAI's dashboard. `./scripts/set-key.sh --remove` deletes the stored key.

Each report then has a **Generate AI overview** button. The overview covers:
- the site's post-quantum readiness, and its exposure to "harvest now, decrypt later"
- what's already protected
- the risk to certificates and signatures
- a step-by-step preparation plan, with priority, effort and who typically does each step

The overview is saved with the scan and included in exports, labelled as AI-generated. Check it against the rule-based findings, which don't depend on AI.

Only the scan's assessment is sent to OpenAI: the statuses, findings and certificate details the report already shows. The key stays on this computer's server, never reaches the browser, and is removed from error messages.
- **OpenAI only:** requests go only to `https://api.openai.com`. To use another OpenAI-compatible address, set `OPENAI_BASE_URL` and start the app with `QS_ALLOW_CUSTOM_AI_URL=1` in the real environment. A line in `.env` can't allow it, so a tampered `.env` can't redirect scan results or the key.
- **Daily limit:** at most `AI_DAILY_LIMIT` overviews a day (default 50). The sidebar shows the key in use (its last four characters, as OpenAI's dashboard shows them), where it came from and today's count.
- **Site names withheld (optional):** with `AI_REDACT_HOSTNAMES=true`, the site's name is replaced with `[site]` everywhere in what is sent, including certificate names.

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
| `OPENAI_MODEL` | The model for AI overviews (default `gpt-6.2-sol`). Store the key itself with `./scripts/set-key.sh`. |
| `OPENAI_BASE_URL` | A different OpenAI-compatible API address. Used only if the app is started with `QS_ALLOW_CUSTOM_AI_URL=1`. |
| `AI_DAILY_LIMIT` | Most AI overviews per day (default 50; 0 = no limit) |
| `AI_REDACT_HOSTNAMES` | `true` leaves the site's name out of what's sent to OpenAI |
| `SCAN_RETENTION_DAYS` | Saved scans older than this are deleted (default 90; 0 = keep). At most 500 are kept either way. |

Restart the app after changing `.env`.

## Safety

- **Public websites only.** Addresses that resolve to private, loopback, link-local or reserved ranges are refused, including IPv6 forms that carry such addresses. Scans connect to the exact address that was checked.
- **Only reachable from this computer.** The app listens on 127.0.0.1. It refuses requests addressed to other host names and requests from other websites' pages.
- **Scans don't send data.** Each test is a TLS handshake with nothing sent over it.
- **AI is opt-in.** OpenAI is contacted only when you choose **Generate AI overview**, and only with that scan's results.
- **Saved scans are encrypted.** They're stored in `data/`, readable only by your account, and encrypted with a key kept in the keychain. That covers the site names too, so a copy of the database reveals nothing. See [Security](#security).

## Security

These protections came out of a breach tabletop exercise. In it, a hijacked npm package stole the secrets on the workstation, and the attacker abused the OpenAI key, backdoored the repository and leaked the scan history.

| Protection | What it does |
|---|---|
| Install scripts blocked | `npm ci --ignore-scripts` (and `frontend/.npmrc`) means a dependency's `postinstall` never runs. |
| Hash-checked Python packages | `pip install --require-hashes` refuses any package file that doesn't match the lock. |
| Key in the keychain | `./scripts/set-key.sh` keeps the OpenAI key out of `.env`, where collectors look. |
| OpenAI only | AI requests can't be redirected by editing `.env`. |
| Daily AI limit | Caps what a misused key costs through this app. |
| Encrypted scan history | Scans, including site names, are encrypted with a key in the keychain. Deleted rows are overwritten. |
| Retention and client tags | Old scans are deleted after `SCAN_RETENTION_DAYS`. An optional client tag on each scan makes "which clients are affected?" one lookup. |
| Confidential exports | Exported reports carry a confidentiality notice and the client's name. |
| Integrity checks | Each start compares the code commit and the OpenSSL program's SHA-256 with `data/install.json`. Differences show as warnings in the console, the dashboard and the audit log. |
| Audit log | `data/audit.log` records every API request, scan, AI request, export and blocked request. It never records secrets. |

**The audit log** has one JSON object per line. It moves to `audit.log.1` at 5 MB. Useful questions during an incident:

```bash
jq -c 'select(.event=="startup")' data/audit.log                     # what ran: commit, OpenSSL hash, AI host, key
jq -c 'select(.event=="ai.request") | {ts,host,to,key,bytes}' data/audit.log   # what was sent to OpenAI, and when
jq -r 'select(.event=="scan") | [.ts,.host,.client] | @tsv' data/audit.log      # every site scanned, by client
jq -c 'select(.event=="blocked")' data/audit.log                     # requests from other sites or host names
```

**If you suspect a breach:**
1. Revoke the OpenAI key in OpenAI's dashboard.
2. Copy `data/audit.log` somewhere safe before changing anything.
3. Run `./scripts/set-key.sh` with a new key.
4. Check `python -m quantumshield.integrity check` from the `backend` folder.

The keychain item `quantumshield / DATA_KEY` decrypts the scan history. If it's lost, the history can't be read.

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
| "Security checks" warnings in the dashboard | Each one says what changed. After `git pull` or `brew upgrade openssl`, run `./scripts/install.sh` again to record the new state. A change you didn't make is worth investigating before scanning. |
| "The Keychain couldn't be read" | Unlock the login keychain (Keychain Access), then restart. |
| "were encrypted with a different key" | The keychain item `quantumshield / DATA_KEY` is missing or was replaced. Restore it from a Keychain backup, or move `data/` aside to start an empty history. |
| AI overviews say `OPENAI_BASE_URL` points elsewhere | Remove `OPENAI_BASE_URL` from `.env`, or start with `QS_ALLOW_CUSTOM_AI_URL=1` if you really mean to use another address. |
| A website is refused as "private or reserved" | That's on purpose: only public websites can be scanned. |
| "AI overviews are off" | `OPENAI_API_KEY` isn't set, or is still a placeholder or commented out (`#`). Fix the line in `.env` and restart. |
| "OpenAI rejected the API key" | The key is wrong or was revoked. Create a new one in your OpenAI account. |

## Limits

Results show what this computer's OpenSSL could test, from one network location, against one server address.
- A load balancer can route different visitors to servers with different settings.
- Options your OpenSSL lacks are reported as "can't test here" rather than as unsupported. For example, 3DES is missing from most modern OpenSSL builds.
