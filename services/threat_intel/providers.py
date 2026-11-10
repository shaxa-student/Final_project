"""Opt-in hash-only lookups. This module has no sample upload/download methods."""

import csv
import re
from datetime import datetime, timezone

import httpx

from apps.api.aegis.config import settings


def enabled_providers():
    config = settings()
    return (
        ["circl", "malwarebazaar_feed"]
        + (["virustotal"] if config.vt_api_key else [])
        + (["malwarebazaar"] if config.malwarebazaar_api_key else [])
    )


def public_query(provider, value, client):
    if provider == "circl":
        algorithm = {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
        response = client.get(f"https://hashlookup.circl.lu/lookup/{algorithm}/{value}")
        if response.status_code == 404:
            return {"status": "not_found", "reason": "Unknown to CIRCL; this is not a clean verdict"}
        response.raise_for_status()
        raw = response.json()
        key = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(value)]
        if str(raw.get(key, "")).lower() != value:
            raise ValueError("CIRCL response hash mismatch")
        return {
            "status": "completed",
            "meaning": "Known-file database match; presence alone does not establish safety or malware",
            "filename": raw.get("FileName"),
            "source": raw.get("source"),
            "trust": raw.get("hashlookup:trust"),
            "hashes": {k: raw.get(k) for k in ("MD5", "SHA-1", "SHA-256")},
        }
    # The public recent feed is downloaded as metadata; the searched hash is never sent to it.
    response = client.get("https://bazaar.abuse.ch/export/csv/recent/")
    response.raise_for_status()
    if len(response.content) > 8 * 1024 * 1024 or "MalwareBazaar" not in response.text[:500]:
        raise ValueError("Unexpected MalwareBazaar public feed")
    rows = csv.reader(
        (line for line in response.text.splitlines() if not line.startswith("#")), skipinitialspace=True
    )
    for row in rows:
        if len(row) < 9:
            continue
        if value in [v.lower() for v in row[1:4]]:
            return {
                "status": "completed",
                "family_label": row[8] if row[8] != "n/a" else None,
                "meaning": "Listed as malware by the MalwareBazaar public recent feed",
                "first_seen_by_provider": row[0],
                "sha256": row[1],
                "file_type": row[6],
                "source": "https://bazaar.abuse.ch/export/csv/recent/",
                "hash_disclosed": False,
            }
    return {
        "status": "not_found",
        "reason": "Not in the recent MalwareBazaar feed; older samples may be absent. Not a clean verdict",
        "hash_disclosed": False,
    }


def normalize_hash(value):
    value = value.strip().lower()
    if len(value) not in (32, 40, 64) or not re.fullmatch("[a-f0-9]+", value):
        raise ValueError("Expected an MD5, SHA-1 or SHA-256 hex digest")
    return value


def query(provider: str, value: str, client: httpx.Client | None = None):
    value = normalize_hash(value)
    config = settings()
    stamp = datetime.now(timezone.utc).isoformat()
    base = {"provider": provider, "queried_at": stamp, "assertion_source": "external_provider"}
    if config.offline_mode:
        return {**base, "status": "offline", "reason": "OFFLINE_MODE disables external lookups"}
    key = config.vt_api_key if provider == "virustotal" else config.malwarebazaar_api_key
    if not key and provider not in {"circl", "malwarebazaar_feed"}:
        return {
            **base,
            "status": "not_configured",
            "reason": "API key is absent; configure environment secret",
        }
    own = client is None
    client = client or httpx.Client(timeout=30, follow_redirects=False, trust_env=False)
    try:
        if provider in {"circl", "malwarebazaar_feed"}:
            return {**base, **public_query(provider, value, client)}
        if provider == "virustotal":
            response = client.get(
                f"https://www.virustotal.com/api/v3/files/{value}", headers={"x-apikey": key}
            )
        elif provider == "malwarebazaar":
            response = client.post(
                "https://mb-api.abuse.ch/api/v1/",
                headers={"Auth-Key": key},
                data={"query": "get_info", "hash": value},
            )
        else:
            raise ValueError("Unsupported provider")
        if response.status_code == 429:
            return {**base, "status": "quota_exhausted", "retry_after": response.headers.get("retry-after")}
        if response.status_code in (401, 403):
            return {**base, "status": "unauthorized"}
        if response.status_code == 404:
            return {**base, "status": "not_found", "meaning": "Unknown to provider; not a clean verdict"}
        response.raise_for_status()
        raw = response.json()
        if provider == "virustotal":
            a = raw["data"]["attributes"]
            return {
                **base,
                "status": "completed",
                "detections": a.get("last_analysis_stats", {}),
                "engines": a.get("last_analysis_results", {}),
                "labels": a.get("popular_threat_classification", {}),
                "first_seen_by_provider": a.get("first_submission_date"),
                "last_analysis_date": a.get("last_analysis_date"),
            }
        if raw.get("query_status") != "ok":
            status = {
                "hash_not_found": "not_found",
                "no_api_key": "unauthorized",
                "user_blacklisted": "unauthorized",
            }.get(raw.get("query_status"), "provider_error")
            return {**base, "status": status, "provider_status": raw.get("query_status")}
        a = raw["data"][0]
        return {
            **base,
            "status": "completed",
            "first_seen_by_provider": a.get("first_seen"),
            "last_seen_by_provider": a.get("last_seen"),
            "family_label": a.get("signature"),
            "tags": a.get("tags", []),
        }
    except (httpx.HTTPError, ValueError, KeyError, IndexError):
        return {**base, "status": "unavailable", "reason": "Provider connection or response schema failed"}
    finally:
        if own:
            client.close()
