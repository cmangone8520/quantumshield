# QuantumShield architecture

QuantumShield is a local web app. You enter a public website, and it runs a series of TLS handshakes against the site. It then scores the site's cryptography and its readiness for post-quantum cryptography, shows the results on a dashboard, and exports reports.

## Overview

```
Browser (React dashboard)
   │  JSON over HTTP, same origin (http://localhost:5220)
   ▼
FastAPI app (Python 3.11+)
   ├── security middleware     Host/Origin checks, security headers, body size limit
   ├── api routes              /api/scans, /api/scans/{id}, /api/scans/{id}/report.{json,md,html}
   ├── target                  URL parsing, DNS resolution, public-address check (pins the IP)
   ├── scanner                 runs the probe plan with bounded concurrency
   │     └── openssl runner    one `openssl s_client` handshake per probe, parsed into a result
   ├── certificates            chain parsing with `cryptography` (key types, sizes, curves, signatures)
   ├── assessment              findings, quantum-vulnerable inventory, score and grade
   ├── reports                 JSON, Markdown and standalone HTML (print to PDF)
   ├── store                   SQLite (data/quantumshield.db), encrypted with Fernet; retention and AI usage counts
   ├── keystore                secrets in the macOS Keychain / Linux Secret Service (OpenAI key, data key)
   ├── audit                   append-only JSON-lines log (data/audit.log), no secrets
   └── integrity               install record vs. running code commit and OpenSSL SHA-256
```

## Security design

- **Secrets:** the OpenAI key is read from the real environment, then the keychain, then `.env` (with a warning). The key that encrypts saved scans lives in the keychain; only where none exists does it fall back to `data/data.key`.
- **Saved scans:** each row holds an encrypted summary (for the history list), the encrypted full record and a keyed HMAC of `host:port` (for "compare with the previous scan"). No site name is stored in plaintext. A database from an earlier version is encrypted on first start, then vacuumed and its write-ahead log truncated, so no plaintext page survives. A canary value detects a wrong key instead of mixing two keys in one file.
- **AI requests:** the client refuses any address other than `https://api.openai.com` unless `QS_ALLOW_CUSTOM_AI_URL=1` is set in the real environment. Requests are counted per UTC day against `AI_DAILY_LIMIT`.
- **Audit log:** the HTTP middleware logs every `/api/` request and every blocked request. Handlers log scans, AI requests (destination, model, bytes sent, key hint), exports and deletions. Startup logs the integrity facts and warnings.
- **Supply chain:** Python installs require hashes (`requirements-lock.txt`), npm never runs install scripts, and CI runs `pip-audit`, `npm audit`, `npm audit signatures` and GitHub's dependency review on pull requests.

In normal use, one process serves both the API and the built React app on one port, so the browser only ever talks to `localhost:5220`. In development, Vite serves the frontend on port 5173 and forwards `/api` to the backend.

## Why the openssl command-line tool

Python's `ssl` module can't choose which key-exchange groups to offer. Testing post-quantum hybrid groups needs that, for example offering only `X25519MLKEM768`. The `openssl s_client` command can choose groups, protocol versions, TLS 1.2 cipher suites, TLS 1.3 cipher suites and signature algorithms. OpenSSL 3.5 and later also supports ML-KEM.

The backend therefore runs one short `s_client` handshake per test. Each runs with a timeout, with no shell, a fixed argument list and no data sent. The backend parses what was negotiated from the output:
- protocol, cipher and group
- temporary key
- the certificate chain (`-showcerts`)
- the verification result, checked against the `certifi` CA bundle

At startup the app checks the OpenSSL version. If OpenSSL is older than 3.5, it reports post-quantum tests as "can't test here" rather than "not supported".

## Scan plan (about 40 handshakes, 6 at a time)

| Area | Tests |
|---|---|
| Baseline | Browser-like hello (X25519MLKEM768 first), with the full chain, trust check and negotiated settings. If it fails, the scanner retries without post-quantum key shares, then with legacy TLS allowed. A server that only works without them is reported as intolerant of post-quantum handshakes. |
| Protocols | TLS 1.0, 1.1, 1.2 and 1.3, one at a time (legacy versions at security level 0, so the result shows what the server accepts) |
| Key exchange | Hybrid PQ: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Pure ML-KEM: 512, 768, 1024. Classical: X25519, X448, P-256, P-384, P-521, ffdhe2048 and 3072 |
| TLS 1.3 suites | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| TLS 1.2 suites | ECDHE/DHE/static RSA × AES-GCM, ChaCha20, CBC, plus 3DES |
| Certificates | Signature algorithms ECDSA, RSA, EdDSA and ML-DSA, each offered alone, to find every certificate the server has. A type counts as offered only if the certificate returned really has that key type, because some servers ignore the offer. |

Handshakes that time out or are reset during the parallel pass are retried one at a time. A second reset counts as "not accepted", because older servers close the connection instead of sending a TLS alert. A second timeout stays inconclusive.

## Assessment

The score is 0–100, from five weighted categories. It maps to a grade: A at 85 and above, B at 70, C at 55, D at 40, F below 40. A critical finding, such as an expired certificate or an RSA key under 2048 bits, caps the grade at D.

| Category | Points | What counts |
|---|---|---|
| Post-quantum key exchange | 30 | Hybrid ML-KEM negotiated by default, or only supported |
| Protocol | 20 | TLS 1.3 offered; TLS 1.0 and 1.1 refused |
| Cipher suites | 20 | Forward secrecy only, AEAD only, no 3DES or RC4 |
| Certificate | 20 | Key strength (RSA at least 2048 bits, or ECDSA), modern signature hash, trusted, not expiring |
| Quantum exposure | 10 | Fewer quantum-vulnerable components, a post-quantum certificate |

Each finding has a severity (critical, high, medium, low or info), a category, evidence and a recommendation.

The **cryptographic inventory** lists every RSA, elliptic-curve and finite-field Diffie-Hellman dependency found. It notes whether each one is a key exchange ("harvest now, decrypt later" risk) or a signature (risk only at connection time).

## Security of the app itself

- **Public targets only.** Hostnames are resolved once and every address is checked. Private, loopback, link-local and reserved ranges are refused, including IPv4 addresses embedded in IPv6 and NAT64 forms. The scan then connects to the checked IP, with the hostname sent as SNI, so DNS rebinding can't redirect it.
- **Local only.** The server listens on 127.0.0.1. Requests with any other `Host` header are refused, which blocks DNS rebinding against the app. Changes from other websites' pages are refused through an `Origin` check, and API requests must be JSON.
- **Safe subprocess.** `openssl` runs with an argument list, never a shell. Hostnames are validated, the connect address is an IP, and every process is killed at its timeout.
- **Safe output.** Data from scanned servers, such as certificate names, is shown as text only. React escapes it, and exported HTML escapes it too. A strict CSP forbids inline scripts.
- **Storage.** `data/` is created with permissions 0700 and the database with 0600.

## Phases

1. **Scanner core:** target safety, the openssl runner and parser, the scan plan, certificate analysis, with tests against real local TLS servers.
2. **Assessment and reports:** scoring, findings, inventory, JSON/Markdown/HTML exports, with tests.
3. **API:** FastAPI app, SQLite store, security middleware, with tests.
4. **Dashboard:** React with Vite and TypeScript, served by FastAPI after it's built, with component tests (Vitest).
5. **Packaging:** README with installation instructions, scripts for install, build, run and test.
