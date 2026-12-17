# PhishGuard API

A FastAPI backend for an Android phishing-URL scanner. It checks submitted URLs with Google Safe Browsing and optionally looks up existing VirusTotal URL reports. Scan history is stored in SQLite.

## Important behaviour and privacy

- The API does **not** visit submitted websites.
- The API does **not** download content from submitted URLs.
- VirusTotal lookups are read-only by default: unknown URLs are not submitted.
- Google Safe Browsing receives the URL submitted for checking.
- A clean result is not proof that a URL is safe. Threat feeds can be incomplete or delayed.
- Do not expose API keys in the Android application. Keep them in the backend `.env` file.
- Use HTTPS when deploying the API outside your local development machine.
- This is a project starter, not a production security gateway. Add authentication, rate limiting, secure deployment settings, and appropriate privacy disclosures before public use.

## Requirements

- Python 3.10+
- Windows, Linux, or macOS
- Google Safe Browsing API key (optional for local API testing, required for live Google checks)
- VirusTotal API key (optional)

## Windows setup

Open PowerShell in this folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and add your API keys.

Run:

```powershell
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Open API documentation:

- http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/health

For an Android emulator, the host computer is usually reachable at `http://10.0.2.2:8000`.
For a physical Android phone, use your computer's LAN IP address and ensure both devices are on the same network. Do not expose this development server to the public internet.

## API endpoints

### `GET /health`

Shows whether provider API keys are configured.

### `POST /api/v1/scan`

Request:

```json
{
  "url": "https://example.com/",
  "check_virustotal": true
}
```

Example response shape:

```json
{
  "url": "https://example.com/",
  "verdict": "unknown",
  "risk_score": 0,
  "explanation": "Insufficient threat-intelligence results to determine whether this URL is safe.",
  "scanned_at": "2026-01-01T12:00:00+00:00",
  "indicators": {
    "https": true,
    "url_length": 20,
    "hostname": "example.com",
    "uses_ip_address": false,
    "contains_at_symbol": false,
    "contains_punycode": false,
    "subdomain_count": 0,
    "has_suspicious_terms": false
  },
  "providers": {},
  "disclaimer": "A clean result is not proof that a URL is safe. Threat feeds may be incomplete or delayed.",
  "scan_id": 1
}
```

Possible verdicts:

- `malicious`: a provider returned a positive threat finding.
- `suspicious`: a limited provider signal warrants review.
- `no_threat_detected`: configured checks completed without a detection.
- `unknown`: provider data was unavailable or insufficient.

The risk score is a simple explanatory project score, not a calibrated probability.

### `GET /api/v1/history?limit=20`

Returns recent scans.

### `GET /api/v1/history/{scan_id}`

Returns one stored scan result.

## Google Safe Browsing

Enable the API in Google Cloud and create an API key. Add it to `.env` as `GOOGLE_SAFE_BROWSING_KEY`.

Check current Google Safe Browsing API terms, eligibility, quotas, and usage restrictions before deployment. Google provides separate products and terms for different use cases.

## VirusTotal

Add a VirusTotal API key to `.env`, then set:

```env
ENABLE_VIRUSTOTAL=true
```

The backend first looks up an existing URL report. Unknown URLs are not submitted. This avoids sending a user's previously unseen URL to VirusTotal without explicit consent. The `VT_SUBMIT_UNKNOWN_URLS` option is reserved for a future consent-based workflow and is false by default.

Review VirusTotal's API terms and rate limits. Do not assume a public API key is suitable for commercial use.

## Android integration

Use Retrofit to call:

`POST http://10.0.2.2:8000/api/v1/scan`

from the Android emulator. Send JSON with `url` and optionally `check_virustotal`.

For a real phone, replace `10.0.2.2` with the development computer's local network IP. Android cleartext HTTP is suitable only for local testing; use HTTPS for deployment.

## Limitations

- URL reputation systems detect known or reported threats; newly created phishing sites may not yet be listed.
- URL characteristics alone do not prove malicious intent.
- This API does not inspect page content, follow redirects, or verify the identity of a website.
- Provider outages, quotas, and API-key restrictions can cause `unknown` results.
- The API intentionally avoids fetching arbitrary submitted URLs, reducing SSRF risk.
