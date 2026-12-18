<div align="center">

<img src="assets/logo.svg" alt="apklite shield with light logo" width="84" />

# apklite

Static security scanner for Android APKs. Pure Python, zero Docker, built for SOC malware triage and pre-release audits.

[![Python](https://img.shields.io/badge/python-3.10%2B-16a34a?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![CI](https://img.shields.io/github/actions/workflow/status/Scofield2008/apklite/ci.yml?branch=main&style=flat-square&label=CI&color=22c55e)](https://github.com/Scofield2008/apklite/actions)
[![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS-15803d?style=flat-square)](https://mas.owasp.org/MASVS/)
[![Docker](https://img.shields.io/badge/docker-none-22c55e?style=flat-square)](https://github.com/Scofield2008/apklite)

</div>

Runs directly on `androguard`, `typer`, and `rich`. No containers, no Android SDK setup, and exits non-zero in CI/CD when severity thresholds are hit.

## Scanners

Everything lives under `src/apklite/scanners/` and maps findings to OWASP MASVS with a 0–100 risk score:

| Module | What it checks |
| --- | --- |
| `manifest.py` | Dangerous permissions, suspicious combos (`READ_SMS` + `INTERNET`, Accessibility + Overlay), `debuggable`, `allowBackup`, cleartext traffic, unprotected exported components |
| `secrets.py` | AWS, Google, Stripe, Slack, and GitHub keys, Firebase URLs, JWTs, PEM private keys, and plaintext `http://` endpoints across DEX strings, `resources.arsc`, and text assets |
| `signature.py` | SHA-256 hash, v1/v2/v3/v3.1 scheme verification, Janus (v1-only) check, debug keystores, cert expiry, weak signature algorithms |
| `obfuscation.py` | Protector libs (`libjiagu`, `libDexHelper`, `libshell`), embedded `.dex`/`.apk`/`.jar` payloads in `assets/` or `res/raw/`, heavy identifier obfuscation |

## Modes

- `--mode release` (default): Pre-release hygiene—misconfigurations, exported components, hardcoded secrets, signing certs.
- `--mode triage`: Malware/SOC triage—high-risk permission combos, external/cleartext endpoints, packers, dynamic payloads.

## Install

```bash
git clone https://github.com/Scofield2008/apklite.git
cd apklite
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# Linux / macOS
# source .venv/bin/activate

pip install -e ".[dev]"