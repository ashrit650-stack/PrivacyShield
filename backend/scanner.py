import hashlib
import json
import re
from pathlib import Path
from typing import Any

import requests


BREACH_DATA_PATH = Path(__file__).with_name("mock_breaches.json")
PII_PATTERNS = [
    ("Email", re.compile(r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])", re.I), "MEDIUM"),
    ("Phone_IN", re.compile(r"(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)"), "MEDIUM"),
    ("Aadhaar_Number", re.compile(r"(?<!\d)(?:\d{4}[\s-]?){2}\d{4}(?!\d)"), "HIGH"),
    ("PAN_Card", re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])", re.I), "HIGH"),
    ("Credit_Card", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), "CRITICAL"),
    ("AWS_Access_Key", re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])", re.I), "CRITICAL"),
    (
        "Generic_Secret",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|client[_-]?secret|secret|access[_-]?token|auth[_-]?token|token)\b"""
            r"""['"]?\s*[:=]\s*['"]?([A-Za-z0-9_./+=@-]{8,128})"""
        ),
        "HIGH",
    ),
]

RISK_WEIGHTS = {"LOW": 5, "MEDIUM": 12, "HIGH": 22, "CRITICAL": 35}


def hash_identifier(value: str) -> str:
    """Return a stable SHA-256 digest without retaining the supplied identifier."""
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()


def _mask(value: str, strict: bool = True) -> str:
    compact = re.sub(r"\s+", "", value)
    if len(compact) <= 5:
        return "*" * len(compact)
    visible_prefix = compact[:1] if strict else compact[:3]
    return f"{visible_prefix}****{compact[-1:] if strict else compact[-2:]}"


def _is_luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def scan_text_for_leaks(raw_text: str, strict_masking: bool = True) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    for pii_type, pattern, severity in PII_PATTERNS:
        for line_number, line in enumerate(raw_text.splitlines(), start=1):
            for match in pattern.finditer(line):
                value = match.group(1) if pii_type == "Generic_Secret" else match.group(0)
                if pii_type == "Credit_Card" and not _is_luhn_valid(value):
                    continue
                value_hash = hash_identifier(value)
                identity = (pii_type, value_hash, line_number)
                if identity in seen:
                    continue
                seen.add(identity)
                findings.append({
                    "type": pii_type,
                    "masked_value": _mask(value, strict_masking),
                    "hash": value_hash,
                    "severity": severity,
                    "line_number": line_number,
                    "confidence": 0.88 if pii_type == "Generic_Secret" else 0.98,
                })

    risk_score = min(100, sum(RISK_WEIGHTS[item["severity"]] for item in findings))
    return {
        "total_leaks_found": len(findings),
        "risk_score": risk_score,
        "findings": findings,
    }


def check_breach_database(email: str) -> list[dict[str, Any]]:
    target_hash = hash_identifier(email)
    with BREACH_DATA_PATH.open("r", encoding="utf-8") as file:
        breaches = json.load(file)
    return [breach for breach in breaches if breach.get("email_hash") == target_hash]


def search_public_github(email: str, access_token: str | None = None) -> dict[str, Any]:
    """Search public repository metadata; the caller must inform users this shares the email."""
    try:
        response = requests.get(
            "https://api.github.com/search/repositories",
            params={"q": email, "per_page": 5},
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "Personal-Data-Leakage-Investigator",
                **({"Authorization": f"Bearer {access_token}"} if access_token else {}),
            },
            timeout=6,
        )
    except requests.Timeout:
        return {"status": "timeout", "results": []}
    except requests.RequestException:
        return {"status": "unavailable", "results": []}

    if response.status_code in (403, 429):
        return {"status": "rate_limited", "results": []}
    if response.status_code != 200:
        return {"status": "unavailable", "results": []}

    try:
        items = response.json().get("items", [])
    except (ValueError, AttributeError):
        return {"status": "unavailable", "results": []}

    results = [
        {
            "repo": item.get("full_name", "Unknown repository"),
            "url": item.get("html_url", ""),
            "description": item.get("description"),
        }
        for item in items
        if isinstance(item, dict) and item.get("html_url")
    ]
    return {"status": "ok", "results": results}


def search_live_breaches(email: str, api_key: str) -> dict[str, Any]:
    try:
        response = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{requests.utils.quote(email, safe='')}",
            params={"truncateResponse": "false"},
            headers={
                "hibp-api-key": api_key,
                "user-agent": "Personal-Data-Leakage-Investigator",
            },
            timeout=8,
        )
    except requests.Timeout:
        return {"status": "timeout", "breaches": []}
    except requests.RequestException:
        return {"status": "unavailable", "breaches": []}

    if response.status_code == 404:
        return {"status": "ok", "breaches": []}
    if response.status_code == 401:
        return {"status": "invalid_api_key", "breaches": []}
    if response.status_code == 429:
        return {"status": "rate_limited", "breaches": []}
    if response.status_code != 200:
        return {"status": "unavailable", "breaches": []}
    try:
        items = response.json()
    except ValueError:
        return {"status": "unavailable", "breaches": []}
    if not isinstance(items, list):
        return {"status": "unavailable", "breaches": []}

    return {
        "status": "ok",
        "breaches": [
            {
                "source": "Have I Been Pwned",
                "platform_name": item.get("Title") or item.get("Name") or "Reported service",
                "domain": item.get("Domain") or "",
                "platform_type": item.get("Category") or "Online service",
                "category": item.get("Category") or "Online service",
                "breach_date": item.get("BreachDate") or "",
                "severity": "HIGH",
                "leaked_data": item.get("DataClasses") or [],
                "attack_vector": "Reported data breach (Have I Been Pwned)",
                "dpo_email": None,
                "synthetic": False,
            }
            for item in items
            if isinstance(item, dict)
        ],
    }


def check_password_k_anonymity(password: str) -> dict[str, Any]:
    password_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = password_hash[:5], password_hash[5:]
    try:
        response = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={
                "Add-Padding": "true",
                "User-Agent": "Personal-Data-Leakage-Investigator",
            },
            timeout=8,
        )
    except requests.Timeout:
        return {"status": "timeout", "compromised": False, "exposure_count": None}
    except requests.RequestException:
        return {"status": "unavailable", "compromised": False, "exposure_count": None}

    if response.status_code == 429:
        return {"status": "rate_limited", "compromised": False, "exposure_count": None}
    if response.status_code != 200:
        return {"status": "unavailable", "compromised": False, "exposure_count": None}
    for row in response.text.splitlines():
        candidate, separator, count = row.partition(":")
        if separator and candidate.strip().upper() == suffix:
            try:
                exposure_count = int(count.strip())
            except ValueError:
                return {"status": "unavailable", "compromised": False, "exposure_count": None}
            return {
                "status": "ok",
                "compromised": exposure_count > 0,
                "exposure_count": exposure_count,
            }
    return {"status": "ok", "compromised": False, "exposure_count": 0}


def calculate_email_risk(breaches: list[dict[str, Any]], public_mention_count: int) -> int:
    severity_weights = {"LOW": 8, "MEDIUM": 15, "HIGH": 25, "CRITICAL": 40}
    breach_score = sum(severity_weights.get(item.get("severity", "MEDIUM"), 15) for item in breaches)
    return min(100, breach_score + min(public_mention_count, 3) * 15)


def remediation_recommendations(breaches: list[dict[str, Any]], mention_count: int) -> list[str]:
    recommendations = [
        "Change passwords on affected accounts and any account that reused them.",
        "Enable multi-factor authentication, preferably with an authenticator app or security key.",
    ]
    if any("Password" in field for breach in breaches for field in breach.get("leaked_data", [])):
        recommendations.insert(0, "Rotate any password associated with the affected account immediately.")
    if mention_count:
        recommendations.append("Review public repositories and remove exposed identifiers or credentials.")
    recommendations.append("Revoke and rotate any API keys or access tokens that may have been exposed.")
    return list(dict.fromkeys(recommendations))


def generate_threat_insights(breaches: list[dict[str, Any]]) -> dict[str, Any]:
    severity_weights = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    dated_breaches = sorted(
        breaches,
        key=lambda breach: breach.get("breach_date") or breach.get("date", ""),
    )
    trend = "stable"
    if len(dated_breaches) > 1:
        first = severity_weights.get(dated_breaches[0].get("severity", "MEDIUM"), 2)
        latest = severity_weights.get(dated_breaches[-1].get("severity", "MEDIUM"), 2)
        trend = "rising" if latest > first else "decreasing" if latest < first else "stable"

    exposed_passwords = sum(
        1
        for breach in breaches
        for field in breach.get("leaked_data", [])
        if "password" in field.lower()
    )
    return {
        "breach_incidents": len(breaches),
        "exposed_passwords_count": exposed_passwords,
        "compromised_apps_count": len({
            breach.get("platform_name") or breach.get("source")
            for breach in breaches
        }),
        "risk_trend": trend,
    }
