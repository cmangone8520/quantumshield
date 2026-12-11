# Setting up QuantumShield on Windows 11

QuantumShield checks a public website's TLS and certificate cryptography, rates how ready it is for post-quantum cryptography, and can write an AI overview with a preparation plan. You use it in your web browser at http://localhost:5220.

- **Code:** https://github.com/cmangone8520/quantumshield
- **Version this guide was written for:** `main` at commit `077a622`, December 2026.
- **Time:** about 30 minutes, most of it installing WSL and the requirements.

## How it runs on Windows

QuantumShield's scripts are written for macOS and Linux, and it needs a recent OpenSSL. On Windows 11 it runs inside **WSL** (Windows Subsystem for Linux), which is a Linux system built into Windows. You type commands in an **Ubuntu** terminal and use the app in your normal Windows browser.

Throughout this guide:
- **PowerShell** means a Windows PowerShell or Terminal window.
- **Ubuntu** means the Ubuntu terminal that WSL installs.

## Before you start: check with IT

This is a work computer, so check these first:

- **WSL:** installing it needs administrator rights, and some companies turn it off. Ask IT if `wsl --install` is blocked.
- **Scanning websites:** each scan makes about 40 TLS connections to the site you enter, using deliberately old and unusual settings. Security tools can flag that. Scan only sites you're allowed to test, and check whether your security team needs to know.
- **Sending data to OpenAI:** the optional AI overview sends a scan's results to OpenAI. Check whether your company allows OpenAI. If it doesn't, leave the key out: everything except the AI overview still works.
- **Your API key:** create a separate OpenAI key for this computer instead of copying your personal one, or use a company key if that's the policy.
- **The network:** see [Company networks](#company-networks). TLS inspection, the way many company networks watch encrypted traffic, changes scan results.

## 1. Install WSL and Ubuntu

In **PowerShell, run as administrator** (right-click Terminal, then **Run as administrator**):

```powershell
wsl --install
```

Restart Windows when asked. After the restart, Ubuntu opens and asks you to create a Linux user name and password. They don't need to match your Windows ones. You'll need the password for `sudo` commands.

To open Ubuntu later, choose **Ubuntu** from the Start menu or from the Terminal's tab menu.

## 2. Install the requirements in Ubuntu

| Software | Version needed | Tested with |
|---|---|---|
| Python | 3.11 or later | 3.14.4 |
| Node.js (with npm) | 22.12 or later | 24.14.1 |
| OpenSSL command-line tool | 3.5 or later | 3.6.2 |

**Python and Git.** In **Ubuntu**:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl
python3 --version     # must be 3.11 or later
```

**Node.js.** Ubuntu's own Node.js is usually too old, so install it with nvm:
1. Follow the install command at https://github.com/nvm-sh/nvm#installing-and-updating.
2. Close and reopen Ubuntu.
3. Run:

```bash
nvm install --lts
node --version        # must be 22.12 or later
```

**OpenSSL.** Check what Ubuntu has:

```bash
openssl version
```

- **3.5 or later:** you're done. Newer Ubuntu releases include it.
- **Older, such as 3.0 on Ubuntu 24.04:** install a current OpenSSL with Homebrew for Linux:
  1. Follow the install command at https://brew.sh, including the "Next steps" it prints.
  2. Run:

     ```bash
     brew install openssl@3
     /home/linuxbrew/.linuxbrew/opt/openssl@3/bin/openssl version   # must be 3.5 or later
     ```

  Without OpenSSL 3.5, the app still runs, but it can't test post-quantum key exchange.

## 3. Get the code

In **Ubuntu**:

```bash
mkdir -p ~/code && cd ~/code
git clone https://github.com/cmangone8520/quantumshield.git
cd quantumshield
```

- **Clone inside Ubuntu, into your Linux home folder,** as above. Code cloned with Git for Windows, or kept under `/mnt/c/`, gets Windows line endings and slow file access, which breaks the scripts.
- **No sign-in is needed:** the repository is public. You'll need to sign in only to push changes.
- **To see the files in Windows Explorer,** run `explorer.exe .` in Ubuntu, or go to `\\wsl.localhost\Ubuntu\home\<your Linux user>\code\quantumshield`.

## 4. Install

In **Ubuntu**, in the `quantumshield` folder.

If Ubuntu's OpenSSL was 3.5 or later:

```bash
./scripts/install.sh
```

If you installed OpenSSL with Homebrew, tell the script where it is:

```bash
OPENSSL_PATH=/home/linuxbrew/.linuxbrew/opt/openssl@3/bin/openssl ./scripts/install.sh
```

The script:
- checks Python 3.11+ and OpenSSL 3.5+
- saves the OpenSSL location in `.env`
- creates a Python environment in `.venv` and installs the exact tested package versions
- builds the dashboard

It's safe to run again.

## 5. Configure

Settings go in `.env` in the `quantumshield` folder. The install script may already have created it, so add lines to it rather than replacing it. To edit it:

```bash
nano .env      # save with Ctrl+O, Enter; exit with Ctrl+X
```

To turn on the AI overview, add:

```bash
OPENAI_API_KEY=sk-...your key...
```

Then keep the file private:

```bash
chmod 600 .env
```

| Setting | Default | What it does |
|---|---|---|
| `OPENAI_API_KEY` | none | Turns on AI overviews. Leave it out to run without AI. |
| `OPENAI_MODEL` | `gpt-6.2-sol` | The model used for overviews. |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | A different OpenAI-compatible address, for example a company gateway. |
| `PORT` | `5220` | The port the app runs on. |
| `OPENSSL_PATH` | `openssl` on your PATH | Which OpenSSL to use. |
| `HANDSHAKE_TIMEOUT_SECONDS` | `8` | How long to wait for each test connection (2–30). |
| `DATA_DIR` | `./data` | Where saved scans are kept. |

`.env` is never committed to Git. Never paste your key into a file that is.

## 6. Start it

In **Ubuntu**:

```bash
cd ~/code/quantumshield
./scripts/start.sh
```

Then open http://localhost:5220 in your Windows browser. Keep the Ubuntu window open while you use the app, and stop it with Ctrl+C.

The bottom of the scan history should say "post-quantum tests on". The Ubuntu window says whether AI overviews are on.

## 7. Check it works

1. Scan `cloudflare.com`. It takes a few seconds. In December 2026 it scored 69 (grade C) and was rated "Post-quantum ready".
2. If you added a key, choose **Generate AI overview** on the report. It takes about 15 seconds.
3. Optionally, run the tests with `./scripts/test.sh`. All should pass: 87 backend and 12 dashboard.

If the score is very different, or certificates show as untrusted, see [Company networks](#company-networks).

## 8. Bring your saved scans from the Mac (optional)

1. On the Mac, stop QuantumShield (Ctrl+C). Copy the folder `~/code/quantumshield/data` to a USB drive or another approved transfer method.
2. On Windows, make sure QuantumShield isn't running.
3. In Explorer, copy the `data` folder into `\\wsl.localhost\Ubuntu\home\<your Linux user>\code\quantumshield\`.
4. In **Ubuntu**, run:

```bash
cd ~/code/quantumshield
chmod 700 data && chmod 600 data/*
```

Then start the app. Scan results include the sites you scanned, so treat the folder as private.

## Company networks

- **WSL and VPNs:** if Ubuntu can't reach the internet, or http://localhost:5220 doesn't open in Windows, turn on WSL's mirrored networking. It makes WSL use Windows' own network connection.
  1. Create or edit `C:\Users\<you>\.wslconfig` with:

     ```ini
     [wsl2]
     networkingMode=mirrored
     ```

  2. In PowerShell, run `wsl --shutdown`, then reopen Ubuntu.
- **Installs failing with certificate errors:** if `pip`, `npm`, `curl` or `git` fail with errors such as "certificate verify failed" or "self-signed certificate in certificate chain", your network inspects TLS traffic. Ask IT for the company's root certificate as a `.crt` file. Then in **Ubuntu**:

  ```bash
  sudo cp /mnt/c/path/to/company-root.crt /usr/local/share/ca-certificates/
  sudo update-ca-certificates
  export PIP_CERT=/etc/ssl/certs/ca-certificates.crt
  export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
  ./scripts/install.sh
  ```

- **TLS inspection changes scan results.** QuantumShield would grade the company's proxy instead of the website.
  - **Signs:** certificates issued by your company rather than a public CA show as "untrusted", and every site gets similar results.
  - **What to do:** scan from a network without inspection, or ask IT to exempt the sites you scan.
- **Direct connections may be blocked.** Scans connect straight to each website on its HTTPS port, without an HTTP proxy. If web traffic must go through a proxy, scans fail with connection errors.
- **The AI overview may fail behind TLS inspection.** QuantumShield checks OpenAI's certificate against the public certificate authorities only, not your company's. If the overview fails with "Could not reach OpenAI", ask IT to exempt `api.openai.com`, or set `OPENAI_BASE_URL` to a company-approved gateway.

## Troubleshooting

| Problem | What to do |
|---|---|
| `wsl --install` fails or is blocked | Run PowerShell as administrator. If it's still blocked, ask IT to allow WSL. |
| `/usr/bin/env: 'bash\r': No such file or directory`, or `$'\r': command not found` | The code was cloned with Windows line endings. Delete the folder and clone again inside Ubuntu, as in step 3. |
| "post-quantum tests off" | OpenSSL is older than 3.5. Install it as in step 2, set `OPENSSL_PATH` in `.env`, and restart. |
| `python3 -m venv` fails | `sudo apt install python3-venv` |
| `node: command not found` after installing nvm | Close and reopen Ubuntu. |
| http://localhost:5220 doesn't open in Windows | Check the app is running in Ubuntu. If it is, turn on mirrored networking (above). |
| `address already in use` | Set a different `PORT` in `.env`. |
| `Unexpected host` | Open the app as `http://localhost:5220` or `http://127.0.0.1:5220`. |
| "AI overviews are off" | `OPENAI_API_KEY` is missing, commented out with `#` or a placeholder. Fix it in `.env` and restart. |
| "OpenAI rejected the API key" | The key is wrong or revoked. Create a new one. |
| The dashboard is blank | Run `./scripts/build.sh`, then restart. |

## Keeping it up to date

In **Ubuntu**:

```bash
cd ~/code/quantumshield
git pull
./scripts/install.sh   # picks up new packages and rebuilds the dashboard
```

Then restart the app.
