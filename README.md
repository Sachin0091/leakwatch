# Leakwatch

Checks breach feeds and leak listing pages (including .onion pages through Tor), and alerts you when your organisation appears.

It stores redacted details only: title, date, record count and exposed data types. It does not download dumps, follow post links, log in to forums or solve CAPTCHAs. Emails, passwords, hashes and download links are removed before saving. Pattern matching can miss unusual formats, so treat the database as sensitive.

## Setup

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt

Add your domains under `watchlist` in `config.yaml`.

## Use

    .venv/bin/python -m leakwatch scan        # check once
    .venv/bin/python -m leakwatch monitor     # keep checking
    .venv/bin/python -m leakwatch dashboard   # http://127.0.0.1:8787

The dashboard has no login and only listens on this computer. Do not expose it to a network.

## Dark web pages

1. Install and start Tor: `brew install tor`, then `brew services start tor`.
2. Run `.venv/bin/python -m leakwatch check-tor`.
3. Add an `html` source to `config.yaml`, following the commented example.

.onion addresses are only ever requested through Tor. Check that monitoring a site is lawful for you before adding it.

## Alerts

Set the webhook address in your shell and choose `slack`, `discord` or `json` in `config.yaml`:

    export LEAKWATCH_WEBHOOK='https://...'

Without a webhook, matches are printed in the terminal and shown in the dashboard. Each match alerts once.

## Tests

    .venv/bin/pip install pytest && .venv/bin/python -m pytest

Breach data: Have I Been Pwned (CC BY 4.0). Ransomware claims: ransomware.live.
