# WebVul-Scanner — Defensive Baseline Refresh

WebVul-Scanner began as a small Flask prototype that sent SQL-injection, reflected-XSS and directory-traversal payloads. The 2026 maintenance branch replaces those unreliable active probes with a **defensive HTTP response-metadata baseline**.

## What the refreshed scanner does

- validates HTTP/HTTPS URLs;
- requires an explicit authorization confirmation in the local web UI;
- performs metadata-oriented GET requests with an 8-second timeout;
- follows at most three redirects and only on the same host/port;
- blocks HTTPS-to-HTTP downgrade redirects;
- checks for common response security headers;
- reports basic cookie-attribute warnings;
- records whether a `Server` header is exposed;
- returns observations rather than claiming that a site is vulnerable or safe.

## What it deliberately does not do

The maintained scanner does **not** send SQL injection, XSS, directory traversal, fuzzing, brute-force or content-discovery payloads. The historical probe modules remain only as compatibility shims and return `NOT_TESTED`.

For active application-security testing, use a dedicated scanner or manual assessment only with explicit authorization.

## Local-only web UI

The development entry point binds to:

```text
127.0.0.1:5000
```

and runs with Flask debug mode disabled.

## Requirements

- Python 3.10+

```bash
python -m pip install -r requirements.txt
python run.py
```

Open `http://127.0.0.1:5000/`.

## Tests

```bash
python -m unittest discover -s tests -v
```

The unit tests use mocks and do not perform real web scans.

## Interpretation

Missing headers and cookie-attribute warnings are configuration observations. Their presence or absence does not prove exploitable vulnerabilities, and a clean result does not demonstrate that an application is secure.
