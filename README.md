# Recon Engine (M1)

Lightweight external recon tool with a small Tkinter GUI. It runs a set of basic checks against a target (URL or domain) and writes a JSON report to `outputs/`.

## Features

- DNS record lookup (A/AAAA/MX/NS/TXT/CNAME)
- TLS certificate + protocol info (port 443)
- HTTP profile + security header checks
- Common TCP port scan
- JSON report output with a simple risk summary

## Requirements

- Python 3.10+ (uses `X | Y` type unions)
- Tkinter (bundled with most Python installs on Windows/macOS; on Debian/Ubuntu you may need `python3-tk`)

Install Python deps:

```bash
pip install -r requirements.txt
```

## Run

From the `Recon-engine/` folder:

```bash
python recon_m1.py
```

The GUI writes reports to `outputs/` and prints the output file path inside the app.

## Notes

- This is unauthenticated, external-only recon; results are best-effort and timeouts are intentional.
- Use only on targets you own or have explicit permission to test.

