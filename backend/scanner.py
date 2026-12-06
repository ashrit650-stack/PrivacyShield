import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import requests


BREACH_DATA_PATH = Path(__file__).with_name("mock_breaches.json")
SUPPORTED_FILE_EXTENSIONS = {
    ".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".json", ".html",
    ".htm", ".css", ".txt", ".env", ".csv", ".log",
}
PII_PATTERNS = [
    ("Email", re.compile(r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])", re.I), "MEDIUM"),
    ("Phone_IN", re.compile(r"(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)"), "MEDIUM"),
    ("Aadhaar_Number", re.compile(r"(?<!\d)(?:\d{4}[\s-]?){2}\d{4}(?!\d)"), "HIGH"),
    ("PAN_Card", re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])", re.I), "HIGH"),
    ("Credit_Card", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), "CRITICAL"),
]

RISK_WEIGHTS = {
    "INFORMATIONAL": 1,
    "LOW": 5,
    "MEDIUM": 12,
    "HIGH": 22,
    "CRITICAL": 35,
}
SEVERITY_RANK = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    re.I,
)
PUBLIC_KEY_PATTERN = re.compile(r"-----BEGIN PUBLIC KEY-----|(?<!\S)ssh-(?:rsa|ed25519)\s+\S+", re.I)
DATABASE_URI_PATTERN = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql|oracle|sqlserver|jdbc:[a-z0-9]+)://[^\s'\"<>]+",
    re.I,
)
CREDENTIAL_ASSIGNMENT_PATTERN = re.compile(
    r"""(?ix)
    (?P<key>\b[\w-]*(?:api[_-]?key|client[_-]?secret|secret(?:[_-]?key)?|
    access[_-]?token|auth(?:entication)?[_-]?token|authorization|bearer|token|
    password|passwd|pwd|aws[_-]?secret[_-]?access[_-]?key)\b)["']?
    \s*(?:=|:|=>)\s*
    (?P<value>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^,\s;)}]+)
    """
)
BEARER_TOKEN_PATTERN = re.compile(r"\bBearer\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})", re.I)
KNOWN_TOKEN_PATTERNS = [
    ("GitHub_Access_Token", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,255}(?![A-Za-z0-9])"), "HIGH"),
    ("Slack_Token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])"), "HIGH"),
    ("Stripe_Secret_Key", re.compile(r"(?<![A-Za-z0-9])sk_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9])"), "HIGH"),
    ("Google_API_Key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])"), "HIGH"),
    ("JWT_Token", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])"), "HIGH"),
    ("AWS_Access_Key_ID", re.compile(r"(?<![A-Z0-9])A(?:KIA|SIA)[0-9A-Z]{16}(?![A-Z0-9])", re.I), "MEDIUM"),
]
IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
PLACEHOLDER_VALUES = {
    "", "none", "null", "undefined", "false", "true", "password",
    "changeme", "change_me", "replace_me", "replace-me", "redacted",
    "example", "bearer", "akiaiosfodnn7example",
    "your_api_key", "your_token", "your_password",
}

DETECTION_DETAILS = {
    "Email": (
        "An email-address pattern was found. This is a format match, not a breach check.",
        "Remove it from public source or logs; use a synthetic address in examples.",
    ),
    "Phone_IN": (
        "A phone number matching the supported Indian-number pattern was found.",
        "Remove or redact it, and avoid committing personal contact data.",
    ),
    "Aadhaar_Number": (
        "A 12-digit Aadhaar-like value was found. Its identity or validity was not verified.",
        "Remove it from source and logs; restrict access and rotate or report it if exposed.",
    ),
    "PAN_Card": (
        "A PAN-like identifier was found. Its identity or validity was not verified.",
        "Remove it from source and logs; replace it with a clearly synthetic fixture.",
    ),
    "Credit_Card": (
        "A number matching a payment-card pattern and checksum was found; no payment network was contacted.",
        "Remove it immediately, follow your payment-data incident process, and do not store card numbers in source.",
    ),
    "API_Key": (
        "A literal value is assigned to a key or secret-like setting. The credential was not validated.",
        "Revoke and rotate it if genuine; load replacements from a secret manager or environment configuration.",
    ),
    "Client_Secret": (
        "A literal value is assigned to a client-secret setting. The credential was not validated.",
        "Revoke and rotate it if genuine; store it in a secret manager, never in source control.",
    ),
    "Hardcoded_Password": (
        "A literal value is assigned to a password-like setting. The password was not validated.",
        "Change it if genuine, remove it from source and history, and use managed secret storage.",
    ),
    "Access_Token": (
        "A literal value is assigned to an access-token setting. The token was not validated.",
        "Revoke and rotate it if genuine; use short-lived, least-privilege tokens from a secret manager.",
    ),
    "Authentication_Token": (
        "A literal value is assigned to an authentication-token setting. It was not validated.",
        "Revoke and rotate it if genuine; avoid embedding authentication tokens in source.",
    ),
    "AWS_Secret_Access_Key": (
        "A literal value is assigned to an AWS secret-access-key setting. It was not validated.",
        "Deactivate and rotate it if genuine; use IAM roles or a managed secret store.",
    ),
    "Private_Key_Indicator": (
        "A PEM private-key header was found. Key integrity and usability were not checked.",
        "Remove the key from source and history; revoke or replace it and store the replacement securely.",
    ),
    "Database_Connection_String": (
        "A database or broker connection URI was found. Any embedded credentials were not validated.",
        "Remove it from source; rotate embedded credentials if genuine and load them from managed configuration.",
    ),
    "GitHub_Access_Token": (
        "A string matching a GitHub token prefix was found; it was not validated with GitHub.",
        "Revoke and rotate it if genuine; use a narrowly scoped, short-lived token.",
    ),
    "Slack_Token": (
        "A string matching a Slack token prefix was found; it was not validated with Slack.",
        "Revoke and rotate it if genuine; restrict scopes and keep it in managed secret storage.",
    ),
    "Stripe_Secret_Key": (
        "A string matching a Stripe secret-key prefix was found; it was not validated with Stripe.",
        "Revoke and rotate it if genuine; keep test and live keys out of source control.",
    ),
    "Google_API_Key": (
        "A string matching a Google API-key prefix was found; it was not validated with Google.",
        "Rotate it if genuine and restrict its allowed APIs and origins.",
    ),
    "JWT_Token": (
        "A three-part JWT-like string was found; its signature and validity were not checked.",
        "Revoke or expire it if genuine; never commit live authentication tokens.",
    ),
    "AWS_Access_Key_ID": (
        "A string matches an AWS access-key identifier format. An identifier alone does not grant access and was not validated.",
        "Remove it from public source; review associated credentials if this identifier is genuine.",
    ),
    "IP_Address": (
        "An IPv4 address was found; whether it is personal or sensitive depends on context.",
        "Remove or generalize it if it identifies private infrastructure or a person.",
    ),
    "Public_Key_Indicator": (
        "A public-key marker was found. Public keys are generally not secret; this is informational only.",
        "Confirm the key is intended to be public and that no corresponding private key is included.",
    ),
}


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


def safe_file_name(file_name: str | None, default: str = "pasted-input.txt") -> str:
    """Return a display-only basename, normalizing both Windows and POSIX separators."""
    basename = Path((file_name or "").replace("\\", "/")).name
    return basename[:255] if basename not in {"", ".", ".."} else default


def is_supported_scan_file(file_name: str | None) -> bool:
    basename = safe_file_name(file_name, default="").lower()
    if not basename:
        return False
    extension = ".env" if basename == ".env" or basename.startswith(".env.") else Path(basename).suffix
    return extension in SUPPORTED_FILE_EXTENSIONS


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().strip("\"'").lower()
    return (
        normalized in PLACEHOLDER_VALUES
        or normalized.startswith(("your_", "sample_", "example_", "dummy_", "placeholder"))
        or normalized.startswith(("process.env.", "os.getenv(", "getenv(", "${"))
        or (normalized.startswith("<") and normalized.endswith(">"))
        or set(normalized) == {"*"}
    )


def _credential_type(key: str) -> tuple[str, str]:
    normalized = key.lower().replace("-", "_")
    if "password" in normalized or normalized in {"passwd", "pwd"}:
        return "Hardcoded_Password", "HIGH"
    if "aws_secret_access_key" in normalized:
        return "AWS_Secret_Access_Key", "CRITICAL"
    if "client_secret" in normalized:
        return "Client_Secret", "HIGH"
    if "secret" in normalized:
        return "API_Key", "HIGH"
    if "api_key" in normalized:
        return "API_Key", "HIGH"
    if "access_token" in normalized:
        return "Access_Token", "HIGH"
    return "Authentication_Token", "HIGH"


def _valid_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def _is_part_of_longer_number(line: str, start: int, end: int) -> bool:
    before = line[:start].rstrip()
    after = line[end:].lstrip()
    return bool(
        (before and before[-1].isdigit())
        or (after and after[0].isdigit())
    )


def scan_text_for_leaks(
    raw_text: str,
    strict_masking: bool = True,
    file_name: str = "pasted-input.txt",
) -> dict[str, Any]:
    safe_name = safe_file_name(file_name)
    findings_by_identity: dict[tuple[int, str], dict[str, Any]] = {}

    def add_finding(
        detection_type: str,
        value: str,
        line_number: int,
        severity: str,
        confidence: float,
    ) -> None:
        value = value.strip().strip("\"'")
        if not value or _is_placeholder(value):
            return
        value_hash = hash_identifier(value)
        identity = (line_number, value_hash)
        explanation, remediation = DETECTION_DETAILS[detection_type]
        finding = {
            "type": detection_type,
            "detection_type": detection_type,
            "masked_value": _mask(value, strict_masking),
            "hash": value_hash,
            "severity": severity,
            "file_name": safe_name,
            "line_number": line_number,
            "explanation": explanation,
            "remediation": remediation,
            "confidence": confidence,
        }
        existing = findings_by_identity.get(identity)
        if existing is None or SEVERITY_RANK[severity] > SEVERITY_RANK[existing["severity"]]:
            findings_by_identity[identity] = finding

    for line_number, line in enumerate(raw_text.splitlines(), start=1):
        for detection_type, pattern, severity in PII_PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(0)
                if detection_type == "Credit_Card" and not _is_luhn_valid(value):
                    continue
                if detection_type == "Aadhaar_Number" and _is_part_of_longer_number(
                    line, match.start(), match.end()
                ):
                    continue
                add_finding(detection_type, value, line_number, severity, 0.98)

        for match in PRIVATE_KEY_PATTERN.finditer(line):
            add_finding("Private_Key_Indicator", match.group(0), line_number, "CRITICAL", 0.99)
        for match in PUBLIC_KEY_PATTERN.finditer(line):
            add_finding("Public_Key_Indicator", match.group(0), line_number, "INFORMATIONAL", 0.98)

        for match in DATABASE_URI_PATTERN.finditer(line):
            value = match.group(0).rstrip(".,;)]}")
            has_credentials = re.search(r"://[^/@\s]+:[^/@\s]+@", value) is not None
            severity = "CRITICAL" if has_credentials else "HIGH"
            add_finding("Database_Connection_String", value, line_number, severity, 0.96)

        for detection_type, pattern, severity in KNOWN_TOKEN_PATTERNS:
            for match in pattern.finditer(line):
                add_finding(detection_type, match.group(0), line_number, severity, 0.96)

        for match in CREDENTIAL_ASSIGNMENT_PATTERN.finditer(line):
            raw_value = match.group("value")
            value = raw_value.strip("\"'")
            key = match.group("key")
            detection_type, severity = _credential_type(key)
            add_finding(detection_type, value, line_number, severity, 0.9)

        for match in BEARER_TOKEN_PATTERN.finditer(line):
            add_finding("Authentication_Token", match.group("value"), line_number, "HIGH", 0.94)

        for match in IPV4_PATTERN.finditer(line):
            value = match.group(0)
            if _valid_ipv4(value):
                add_finding("IP_Address", value, line_number, "LOW", 0.9)

    findings = sorted(
        findings_by_identity.values(),
        key=lambda item: (item["line_number"], -SEVERITY_RANK[item["severity"]], item["type"]),
    )
    risk_score = min(100, sum(RISK_WEIGHTS[item["severity"]] for item in findings))
    return {
        "total_leaks_found": len(findings),
        "risk_score": risk_score,
        "file_name": safe_name,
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
