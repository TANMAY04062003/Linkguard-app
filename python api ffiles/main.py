import os
import re
import base64
import ipaddress
from datetime import datetime, timezone
from typing import Optional, Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from dotenv import load_dotenv

from database import init_db, save_scan, get_scans, get_scan

load_dotenv()

APP_NAME = "PhishGuard API"
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
ENABLE_VIRUSTOTAL = os.getenv("ENABLE_VIRUSTOTAL", "false").lower() == "true"
VT_SUBMIT_UNKNOWN_URLS = os.getenv("VT_SUBMIT_UNKNOWN_URLS", "false").lower() == "true"
REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "15"))

app = FastAPI(
    title=APP_NAME,
    description="Android-facing URL threat-intelligence API using Google Safe Browsing and optional VirusTotal.",
    version="1.0.0",
)

@app.on_event("startup")
def startup():
    init_db()


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048, description="URL to check")
    check_virustotal: bool = True

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        value = value.strip()
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("URL contains control characters")
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only http:// and https:// URLs are accepted")
        if not parsed.hostname:
            raise ValueError("URL must contain a hostname")
        if parsed.username or parsed.password:
            raise ValueError("URLs containing embedded credentials are not accepted")
        if len(value) > 2048:
            raise ValueError("URL is too long")
        return value


def normalized_url(url: str) -> str:
    p = urlsplit(url)
    # Preserve path/query because they can be relevant to phishing detection.
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, ""))


def hostname_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def basic_url_indicators(url: str) -> dict[str, Any]:
    p = urlsplit(url)
    host = p.hostname or ""
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    return {
        "https": p.scheme.lower() == "https",
        "url_length": len(url),
        "hostname": host,
        "uses_ip_address": is_ip,
        "contains_at_symbol": "@" in url,
        "contains_punycode": "xn--" in host,
        "subdomain_count": max(0, len(host.split(".")) - 2) if not is_ip else 0,
        "has_suspicious_terms": bool(re.search(
            r"(login|verify|update|secure|account|password|wallet|banking|confirm)",
            (p.path + "?" + p.query).lower()
        )),
    }


async def google_safe_browsing_check(url: str) -> dict[str, Any]:
    if not GOOGLE_SAFE_BROWSING_KEY:
        return {"configured": False, "available": False, "threats": [], "error": "Google Safe Browsing API key is not configured"}

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={GOOGLE_SAFE_BROWSING_KEY}"
    )
    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            response = await client.post(endpoint, json=payload)
        if response.status_code == 200:
            data = response.json()
            matches = data.get("matches", [])
            return {
                "configured": True,
                "available": True,
                "threats": [
                    {
                        "threat_type": m.get("threatType"),
                        "platform": m.get("platformType"),
                        "threat_entry_type": m.get("threatEntryType"),
                    } for m in matches
                ],
                "matched": bool(matches),
                "error": None,
            }
        return {
            "configured": True, "available": False, "threats": [],
            "error": f"Google API returned HTTP {response.status_code}: {response.text[:300]}"
        }
    except httpx.HTTPError as exc:
        return {"configured": True, "available": False, "threats": [], "error": str(exc)}


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


async def virustotal_check(url: str, allow_submission: bool) -> dict[str, Any]:
    if not VIRUSTOTAL_API_KEY:
        return {"configured": False, "available": False, "matched": False, "error": "VirusTotal API key is not configured"}

    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    url_id = vt_url_id(url)
    base = "https://www.virustotal.com/api/v3"
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, headers=headers) as client:
            response = await client.get(f"{base}/urls/{url_id}")

            # Only submit an unknown URL if the caller and server configuration both permit it.
            if response.status_code == 404 and allow_submission and VT_SUBMIT_UNKNOWN_URLS:
                submitted = await client.post(
                    f"{base}/urls",
                    data={"url": url},
                )
                if submitted.status_code in (200, 201):
                    analysis_id = submitted.json().get("data", {}).get("id")
                    return {
                        "configured": True, "available": True, "matched": None,
                        "status": "submitted_pending_analysis",
                        "analysis_id": analysis_id,
                        "message": "URL submitted to VirusTotal; analysis may take time.",
                        "error": None,
                    }
                return {
                    "configured": True, "available": False, "matched": False,
                    "error": f"VirusTotal submission failed: HTTP {submitted.status_code} {submitted.text[:300]}"
                }

            if response.status_code == 404:
                return {
                    "configured": True, "available": True, "matched": None,
                    "status": "not_found",
                    "message": "URL is not present in VirusTotal. It was not submitted.",
                    "stats": None, "error": None,
                }
            if response.status_code != 200:
                return {
                    "configured": True, "available": False, "matched": False,
                    "error": f"VirusTotal returned HTTP {response.status_code}: {response.text[:300]}"
                }

            attrs = response.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            return {
                "configured": True,
                "available": True,
                "matched": malicious > 0 or suspicious > 0,
                "status": "analyzed",
                "stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": int(stats.get("harmless", 0)),
                    "undetected": int(stats.get("undetected", 0)),
                    "timeout": int(stats.get("timeout", 0)),
                },
                "reputation": attrs.get("reputation"),
                "last_analysis_date": attrs.get("last_analysis_date"),
                "error": None,
            }
    except httpx.HTTPError as exc:
        return {"configured": True, "available": False, "matched": False, "error": str(exc)}


def determine_result(google: dict, vt: dict) -> tuple[str, str, int]:
    if google.get("matched"):
        return "malicious", "A known threat was reported by Google Safe Browsing.", 95

    vt_stats = vt.get("stats") or {}
    vt_bad = vt_stats.get("malicious", 0) + vt_stats.get("suspicious", 0)
    vt_total = sum(vt_stats.values()) if vt_stats else 0
    if vt_bad >= 2:
        return "malicious", "Multiple VirusTotal engines flagged this URL.", 90
    if vt_bad == 1:
        return "suspicious", "At least one VirusTotal engine flagged this URL; review carefully.", 65

    if google.get("available") and vt.get("available") and vt.get("status") == "analyzed":
        return "no_threat_detected", "No threat was detected by the configured checks. This does not guarantee safety.", 5

    return "unknown", "Insufficient threat-intelligence results to determine whether this URL is safe.", 0


@app.get("/")
def root():
    return {"name": APP_NAME, "version": "1.0.0", "docs": "/docs", "health": "/health"}


@app.get("/health")
def health():
    return {
        "status": "ok",
        "google_safe_browsing_configured": bool(GOOGLE_SAFE_BROWSING_KEY),
        "virustotal_configured": bool(VIRUSTOTAL_API_KEY),
        "virustotal_enabled": ENABLE_VIRUSTOTAL,
    }


@app.post("/api/v1/scan")
async def scan_url(request: ScanRequest):
    url = normalized_url(request.url)

    google_task = google_safe_browsing_check(url)
    google = await google_task

    vt = {
        "configured": bool(VIRUSTOTAL_API_KEY),
        "available": False,
        "matched": False,
        "status": "skipped",
        "error": "VirusTotal check disabled or not requested",
    }
    if ENABLE_VIRUSTOTAL and request.check_virustotal:
        vt = await virustotal_check(url, allow_submission=False)

    verdict, explanation, risk_score = determine_result(google, vt)
    indicators = basic_url_indicators(url)

    result = {
        "url": url,
        "verdict": verdict,
        "risk_score": risk_score,
        "explanation": explanation,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "indicators": indicators,
        "providers": {
            "google_safe_browsing": google,
            "virustotal": vt,
        },
        "disclaimer": "A clean result is not proof that a URL is safe. Threat feeds may be incomplete or delayed.",
    }

    scan_id = save_scan(result)
    result["scan_id"] = scan_id
    return result


@app.get("/api/v1/history")
def history(limit: int = Query(default=20, ge=1, le=100)):
    return {"items": get_scans(limit)}


@app.get("/api/v1/history/{scan_id}")
def history_item(scan_id: int):
    item = get_scan(scan_id)
    if not item:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return item
