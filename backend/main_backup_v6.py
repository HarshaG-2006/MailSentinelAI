import re
import hashlib
import ipaddress
import socket
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

import requests
import dns.resolver

from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware


app = FastAPI(
    title="MailSentinelAI",
    description="AI-Powered Email Threat Detection and Forensic Intelligence Platform",
    version="6.0.0"
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:5175"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# GENERAL HELPERS
# ============================================================

def get_threat_level(score):
    if score >= 85:
        return "CRITICAL"
    elif score >= 65:
        return "HIGH"
    elif score >= 35:
        return "MEDIUM"
    else:
        return "LOW"


def safe_text(value):
    if value is None:
        return ""
    return str(value).strip()


# ============================================================
# DNS HELPERS
# ============================================================

def get_txt_records(domain):
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=4)

        records = []

        for answer in answers:
            try:
                text = "".join(
                    part.decode() if isinstance(part, bytes) else part
                    for part in answer.strings
                )
                records.append(text)
            except Exception:
                records.append(str(answer).strip('"'))

        return records

    except Exception:
        return []


def check_spf(domain):
    records = get_txt_records(domain)

    spf_records = [
        record
        for record in records
        if record.lower().startswith("v=spf1")
    ]

    if not spf_records:
        return {
            "status": "MISSING",
            "record": None,
            "details": "No SPF record found"
        }

    record = spf_records[0]

    if "-all" in record.lower():
        status = "STRICT"
        details = "SPF record uses hard fail (-all)"

    elif "~all" in record.lower():
        status = "SOFTFAIL"
        details = "SPF record uses soft fail (~all)"

    elif "?all" in record.lower():
        status = "NEUTRAL"
        details = "SPF record uses neutral (?all)"

    elif "+all" in record.lower():
        status = "INSECURE"
        details = "SPF record allows all senders (+all)"

    else:
        status = "PRESENT"
        details = "SPF record found"

    return {
        "status": status,
        "record": record,
        "details": details
    }


def check_dmarc(domain):
    dmarc_domain = f"_dmarc.{domain}"
    records = get_txt_records(dmarc_domain)

    dmarc_records = [
        record
        for record in records
        if record.lower().startswith("v=dmarc1")
    ]

    if not dmarc_records:
        return {
            "status": "MISSING",
            "record": None,
            "policy": None,
            "details": "No DMARC record found"
        }

    record = dmarc_records[0]

    policy_match = re.search(
        r"(?:^|;)\s*p=([^;]+)",
        record,
        re.IGNORECASE
    )

    policy_value = (
        policy_match.group(1).strip().lower()
        if policy_match
        else None
    )

    if policy_value == "reject":
        status = "STRICT"
        details = "DMARC policy is reject"

    elif policy_value == "quarantine":
        status = "QUARANTINE"
        details = "DMARC policy is quarantine"

    elif policy_value == "none":
        status = "MONITORING"
        details = "DMARC policy is none"

    else:
        status = "PRESENT"
        details = "DMARC record found"

    return {
        "status": status,
        "record": record,
        "policy": policy_value,
        "details": details
    }


# ============================================================
# DOMAIN INTELLIGENCE
# ============================================================

def analyze_domain(domain):
    domain = safe_text(domain).lower().rstrip(".")

    result = {
        "domain": domain,
        "status": "ANALYZED",
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "txt_records": [],
        "spf": None,
        "dmarc": None,
        "risk_score": 0,
        "risk_level": "LOW",
        "indicators": []
    }

    if not domain:
        result["status"] = "INVALID"
        return result

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
    except Exception:
        resolver = dns.resolver.Resolver()

    def query_records(record_type):
        try:
            answers = resolver.resolve(
                domain,
                record_type
            )

            return [
                str(answer).strip()
                for answer in answers
            ]

        except Exception:
            return []

    # A records
    result["a_records"] = query_records("A")

    # AAAA records
    result["aaaa_records"] = query_records("AAAA")

    # MX records
    result["mx_records"] = query_records("MX")

    # NS records
    result["ns_records"] = query_records("NS")

    # TXT records
    result["txt_records"] = query_records("TXT")

    # --------------------------------------------------------
    # SPF
    # --------------------------------------------------------

    spf_records = [
        record
        for record in result["txt_records"]
        if record.lower().startswith("v=spf1")
    ]

    if spf_records:

        result["spf"] = {
            "status": "PRESENT",
            "record": spf_records[0]
        }

    else:

        result["spf"] = {
            "status": "MISSING",
            "record": None
        }

        result["risk_score"] += 5

        result["indicators"].append(
            "SPF record not found"
        )

    # --------------------------------------------------------
    # DMARC
    # --------------------------------------------------------

    try:

        dmarc_answers = resolver.resolve(
            f"_dmarc.{domain}",
            "TXT"
        )

        dmarc_records = [
            str(answer).strip()
            for answer in dmarc_answers
        ]

        dmarc_record = next(
            (
                record
                for record in dmarc_records
                if record.lower().startswith("v=dmarc1")
            ),
            None
        )

        if dmarc_record:

            policy_match = re.search(
                r"(?:^|;)\s*p=([^;]+)",
                dmarc_record,
                re.IGNORECASE
            )

            policy_value = (
                policy_match.group(1).strip().lower()
                if policy_match
                else "unknown"
            )

            result["dmarc"] = {
                "status": "PRESENT",
                "policy": policy_value,
                "record": dmarc_record
            }

            if policy_value == "none":

                result["risk_score"] += 3

                result["indicators"].append(
                    "DMARC policy is monitoring only (p=none)"
                )

        else:

            result["dmarc"] = {
                "status": "MISSING",
                "policy": None,
                "record": None
            }

            result["risk_score"] += 5

            result["indicators"].append(
                "DMARC record not found"
            )

    except Exception:

        result["dmarc"] = {
            "status": "MISSING",
            "policy": None,
            "record": None
        }

        result["risk_score"] += 5

        result["indicators"].append(
            "DMARC record not found"
        )

    # --------------------------------------------------------
    # MX intelligence
    # --------------------------------------------------------

    if not result["mx_records"]:

        result["risk_score"] += 3

        result["indicators"].append(
            "No MX records found for domain"
        )

    # --------------------------------------------------------
    # A / AAAA intelligence
    # --------------------------------------------------------

    if (
        not result["a_records"]
        and not result["aaaa_records"]
    ):

        result["risk_score"] += 5

        result["indicators"].append(
            "Domain has no A or AAAA record"
        )

    # --------------------------------------------------------
    # Domain structure analysis
    # --------------------------------------------------------

    if len(domain) > 50:

        result["risk_score"] += 5

        result["indicators"].append(
            "Unusually long domain name"
        )

    if domain.count("-") >= 3:

        result["risk_score"] += 5

        result["indicators"].append(
            "Multiple hyphens in domain name"
        )

    labels = domain.split(".")

    if len(labels) >= 5:

        result["risk_score"] += 5

        result["indicators"].append(
            "Deeply nested subdomain structure"
        )

    # --------------------------------------------------------
    # Numeric-only hostname detection
    # --------------------------------------------------------

    hostname_without_tld = labels[0] if labels else ""

    if (
        hostname_without_tld
        and hostname_without_tld.isdigit()
    ):

        result["risk_score"] += 5

        result["indicators"].append(
            "Numeric-only hostname detected"
        )

    # --------------------------------------------------------
    # Final domain score
    # --------------------------------------------------------

    result["risk_score"] = min(
        result["risk_score"],
        100
    )

    result["risk_level"] = get_threat_level(
        result["risk_score"]
    )

    return result


# ============================================================
# IP GEOLOCATION
# ============================================================

def get_ip_geolocation(ip):

    try:

        ip_obj = ipaddress.ip_address(ip)

        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
        ):

            return {
                "status": "PRIVATE",
                "ip": ip,
                "country": None,
                "region": None,
                "city": None,
                "latitude": None,
                "longitude": None,
                "isp": None,
                "org": None,
                "details": "Private/local IP address"
            }

    except Exception:

        return {
            "status": "INVALID",
            "ip": ip
        }

    try:

        response = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=5
        )

        data = response.json()

        if not data.get("success", True):

            return {
                "status": "LOOKUP_FAILED",
                "ip": ip,
                "details": data.get(
                    "message",
                    "Geolocation lookup failed"
                )
            }

        return {
            "status": "FOUND",
            "ip": ip,
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "isp": data.get("connection", {}).get("isp"),
            "org": data.get("connection", {}).get("org"),
            "type": data.get("type")
        }

    except Exception as e:

        return {
            "status": "LOOKUP_FAILED",
            "ip": ip,
            "details": str(e)
        }


# ============================================================
# IP ANALYSIS
# ============================================================

def analyze_ip(ip):

    result = {
        "ip": ip,
        "status": "ANALYZED",
        "type": "UNKNOWN",
        "risk_score": 0,
        "risk_level": "LOW",
        "indicators": [],
        "geolocation": None
    }

    try:

        ip_obj = ipaddress.ip_address(ip)

        if ip_obj.is_private:

            result["type"] = "PRIVATE"

            result["indicators"].append(
                "Private IP address"
            )

        elif ip_obj.is_loopback:

            result["type"] = "LOOPBACK"

            result["indicators"].append(
                "Loopback IP address"
            )

        elif ip_obj.is_link_local:

            result["type"] = "LINK_LOCAL"

            result["indicators"].append(
                "Link-local IP address"
            )

        elif ip_obj.is_multicast:

            result["type"] = "MULTICAST"

            result["risk_score"] += 10

            result["indicators"].append(
                "Multicast IP address"
            )

        elif ip_obj.is_reserved:

            result["type"] = "RESERVED"

            result["risk_score"] += 10

            result["indicators"].append(
                "Reserved IP address"
            )

        else:

            result["type"] = "PUBLIC"

            geo = get_ip_geolocation(ip)

            result["geolocation"] = geo

            if geo.get("status") == "FOUND":

                result["risk_score"] += 10

                result["indicators"].append(
                    "Public IP address identified and geolocated"
                )

    except ValueError:

        result["status"] = "INVALID"

        result["risk_score"] = 0

        result["indicators"].append(
            "Invalid IP address"
        )

    result["risk_score"] = min(
        result["risk_score"],
        100
    )

    result["risk_level"] = get_threat_level(
        result["risk_score"]
    )

    return result


# ============================================================
# DKIM
# ============================================================

def parse_dkim_signature(message):

    dkim_header = message.get(
        "DKIM-Signature"
    )

    if not dkim_header:
        return None

    selector_match = re.search(
        r"(?:^|;)\s*s=([^;]+)",
        dkim_header,
        re.IGNORECASE
    )

    domain_match = re.search(
        r"(?:^|;)\s*d=([^;]+)",
        dkim_header,
        re.IGNORECASE
    )

    return {
        "selector": (
            selector_match.group(1).strip()
            if selector_match
            else None
        ),
        "domain": (
            domain_match.group(1).strip()
            if domain_match
            else None
        )
    }


def check_dkim(message, sender_domain):

    signature = parse_dkim_signature(message)

    if not signature:

        return {
            "status": "NOT_PRESENT",
            "selector": None,
            "domain": sender_domain,
            "record": None,
            "details": "No DKIM-Signature header found"
        }

    selector = signature["selector"]

    dkim_domain = (
        signature["domain"]
        or sender_domain
    )

    if not selector:

        return {
            "status": "INVALID_HEADER",
            "selector": None,
            "domain": dkim_domain,
            "record": None,
            "details": "DKIM signature does not contain selector"
        }

    try:

        record_domain = (
            f"{selector}._domainkey.{dkim_domain}"
        )

        records = get_txt_records(
            record_domain
        )

        if records:

            return {
                "status": "PUBLIC_KEY_FOUND",
                "selector": selector,
                "domain": dkim_domain,
                "record": records[0],
                "details": (
                    "DKIM public key record found. "
                    "Cryptographic signature verification "
                    "is not implemented."
                )
            }

        return {
            "status": "KEY_NOT_FOUND",
            "selector": selector,
            "domain": dkim_domain,
            "record": None,
            "details": "DKIM public key record not found"
        }

    except Exception as e:

        return {
            "status": "LOOKUP_FAILED",
            "selector": selector,
            "domain": dkim_domain,
            "record": None,
            "details": str(e)
        }


# ============================================================
# AUTHENTICATION ANALYSIS
# ============================================================

def analyze_authentication(
    message,
    sender_domain
):

    authentication_results = message.get(
        "Authentication-Results"
    )

    header_spf = "NOT_REPORTED"
    header_dkim = "NOT_REPORTED"
    header_dmarc = "NOT_REPORTED"

    if authentication_results:

        auth_lower = authentication_results.lower()

        spf_match = re.search(
            r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)",
            auth_lower
        )

        dkim_match = re.search(
            r"\bdkim=(pass|fail|neutral|none|temperror|permerror)",
            auth_lower
        )

        dmarc_match = re.search(
            r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)",
            auth_lower
        )

        if spf_match:
            header_spf = spf_match.group(1).upper()

        if dkim_match:
            header_dkim = dkim_match.group(1).upper()

        if dmarc_match:
            header_dmarc = dmarc_match.group(1).upper()

    spf = check_spf(sender_domain)

    dkim = check_dkim(
        message,
        sender_domain
    )

    dmarc = check_dmarc(
        sender_domain
    )

    return {
        "status": "ANALYZED",

        "authentication_results_header":
            authentication_results,

        "spf": {
            "header_result": header_spf,
            "live_dns": spf
        },

        "dkim": {
            "header_result": header_dkim,
            "live_dns": dkim
        },

        "dmarc": {
            "header_result": header_dmarc,
            "live_dns": dmarc
        }
    }


# ============================================================
# SENDER SPOOFING
# ============================================================

def analyze_sender(message):

    from_header = safe_text(
        message.get("From")
    )

    reply_to = safe_text(
        message.get("Reply-To")
    )

    return_path = safe_text(
        message.get("Return-Path")
    )

    display_name = ""
    email_address = ""

    match = re.search(
        r'(?:"?([^"<]*)"?\s*)?<([^>]+)>',
        from_header
    )

    if match:

        display_name = (
            match.group(1) or ""
        ).strip()

        email_address = (
            match.group(2) or ""
        ).strip()

    else:

        email_address = from_header

    domain = ""

    if "@" in email_address:
        domain = email_address.split(
            "@",
            1
        )[1].lower()

    reply_domain = ""

    if "@" in reply_to:
        reply_domain = reply_to.split(
            "@",
            1
        )[1].lower()

    return_path_domain = ""

    if "@" in return_path:
        return_path_domain = return_path.split(
            "@",
            1
        )[1].lower()

    risk_score = 0
    indicators = []

    if (
        reply_domain
        and domain
        and reply_domain != domain
    ):

        risk_score += 25

        indicators.append(
            "Reply-To domain differs from sender domain"
        )

    if (
        return_path_domain
        and domain
        and return_path_domain != domain
    ):

        risk_score += 30

        indicators.append(
            "Return-Path domain differs from sender domain"
        )

    free_providers = {
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com"
    }

    known_org_words = [
        "paypal",
        "microsoft",
        "apple",
        "amazon",
        "google",
        "bank",
        "security",
        "support",
        "admin",
        "billing"
    ]

    display_lower = display_name.lower()

    if (
        domain in free_providers
        and any(
            word in display_lower
            for word in known_org_words
        )
    ):

        risk_score += 25

        indicators.append(
            "Possible organization impersonation using free email provider"
        )

    if any(
        word in display_lower
        for word in known_org_words
    ):

        if domain in free_providers:

            risk_score += 15

            indicators.append(
                "Sender display name may impersonate a known organization"
            )

    risk_score = min(
        risk_score,
        100
    )

    return {
        "display_name": display_name,
        "email": email_address,
        "domain": domain,
        "reply_to": reply_to,
        "reply_domain": reply_domain,
        "return_path": return_path,
        "return_path_domain": return_path_domain,
        "risk_score": risk_score,
        "risk_level": get_threat_level(
            risk_score
        ),
        "indicators": indicators
    }


# ============================================================
# URL ANALYSIS
# ============================================================

def analyze_url(url):

    result = {
        "url": url,
        "domain": "",
        "scheme": "",
        "risk_score": 0,
        "risk_level": "LOW",
        "indicators": [],
        "domain_intelligence": None
    }

    try:

        parsed = urlparse(url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""

        result["scheme"] = scheme
        result["domain"] = hostname

        score = 0

        # ----------------------------------------------------
        # HTTP
        # ----------------------------------------------------

        if scheme == "http":

            score += 20

            result["indicators"].append(
                "Unencrypted HTTP connection"
            )

        # ----------------------------------------------------
        # Hostname IP
        # ----------------------------------------------------

        try:

            ipaddress.ip_address(
                hostname
            )

            score += 20

            result["indicators"].append(
                "URL uses an IP address instead of a domain"
            )

        except ValueError:
            pass

        # ----------------------------------------------------
        # Suspicious keywords
        # ----------------------------------------------------

        suspicious_keywords = [
            "login",
            "verify",
            "account",
            "password",
            "secure",
            "update",
            "confirm",
            "bank",
            "wallet",
            "otp"
        ]

        found_keywords = [
            keyword
            for keyword in suspicious_keywords
            if keyword in url.lower()
        ]

        if found_keywords:

            keyword_score = min(
                len(found_keywords) * 8,
                25
            )

            score += keyword_score

            result["indicators"].append(
                "Suspicious security/account keywords detected"
            )

        # ----------------------------------------------------
        # Long URL
        # ----------------------------------------------------

        if len(url) > 100:

            score += 10

            result["indicators"].append(
                "Unusually long URL"
            )

        # ----------------------------------------------------
        # @ symbol
        # ----------------------------------------------------

        if "@" in url:

            score += 15

            result["indicators"].append(
                "URL contains @ symbol"
            )

        # ----------------------------------------------------
        # Multiple subdomains
        # ----------------------------------------------------

        if hostname:

            labels = hostname.split(".")

            if len(labels) >= 4:

                score += 5

                result["indicators"].append(
                    "Multiple subdomains detected"
                )

        # ----------------------------------------------------
        # Look-alike keywords
        # ----------------------------------------------------

        lookalike_patterns = [
            "paypa1",
            "micros0ft",
            "g00gle",
            "amaz0n",
            "app1e",
            "faceb00k",
            "netfl1x",
            "secure-login",
            "account-verify"
        ]

        if any(
            pattern in hostname.lower()
            for pattern in lookalike_patterns
        ):

            score += 25

            result["indicators"].append(
                "Possible look-alike or impersonation domain"
            )

        # ----------------------------------------------------
        # Suspicious hyphens
        # ----------------------------------------------------

        if hostname.count("-") >= 3:

            score += 10

            result["indicators"].append(
                "Domain contains multiple hyphens"
            )

        result["risk_score"] = min(
            score,
            100
        )

        result["risk_level"] = get_threat_level(
            result["risk_score"]
        )

        # ----------------------------------------------------
        # Domain Intelligence
        # ----------------------------------------------------

        if hostname:

            try:

                ipaddress.ip_address(
                    hostname
                )

            except ValueError:

                result["domain_intelligence"] = (
                    analyze_domain(hostname)
                )

        return result

    except Exception as e:

        result["risk_score"] = 0

        result["risk_level"] = "LOW"

        result["indicators"].append(
            f"URL parsing error: {str(e)}"
        )

        return result


# ============================================================
# ATTACHMENT ANALYSIS
# ============================================================

def analyze_attachment(
    filename,
    content_type,
    payload
):

    filename = safe_text(filename)

    extension = ""

    if "." in filename:
        extension = "." + filename.rsplit(
            ".",
            1
        )[1].lower()

    size_bytes = len(payload)

    sha256 = hashlib.sha256(
        payload
    ).hexdigest()

    guessed_type = content_type

    risk_score = 0
    indicators = []
    file_signature = ""

    dangerous_extensions = {
        ".exe",
        ".dll",
        ".scr",
        ".bat",
        ".cmd",
        ".com",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".ps1",
        ".msi",
        ".hta",
        ".jar"
    }

    macro_extensions = {
        ".docm",
        ".xlsm",
        ".pptm"
    }

    archive_extensions = {
        ".zip",
        ".rar",
        ".7z",
        ".iso",
        ".img"
    }

    if extension in dangerous_extensions:

        risk_score += 70

        indicators.append(
            f"Dangerous executable/script extension: {extension}"
        )

    if extension in macro_extensions:

        risk_score += 45

        indicators.append(
            "Macro-enabled Office document detected"
        )

    if extension in archive_extensions:

        risk_score += 15

        indicators.append(
            "Archive attachment detected"
        )

    if re.search(
        r"\.[a-z0-9]{1,6}\.(exe|scr|bat|cmd|js|vbs)$",
        filename.lower()
    ):

        risk_score += 40

        indicators.append(
            "Suspicious double file extension"
        )

    if filename.startswith("."):

        risk_score += 10

        indicators.append(
            "Hidden file name detected"
        )

    if size_bytes > 25 * 1024 * 1024:

        risk_score += 10

        indicators.append(
            "Attachment larger than 25 MB"
        )

    # --------------------------------------------------------
    # File signatures
    # --------------------------------------------------------

    if payload.startswith(b"MZ"):

        risk_score += 80

        file_signature = (
            "Windows executable signature detected"
        )

        indicators.append(
            "PE/MZ executable signature found"
        )

        guessed_type = "application/x-msdownload"

    elif payload.startswith(b"%PDF"):

        file_signature = (
            "Valid PDF signature detected"
        )

        if extension != ".pdf":

            risk_score += 20

            indicators.append(
                "File signature does not match extension"
            )

    elif payload.startswith(b"PK"):

        file_signature = (
            "ZIP/Office Open XML signature detected"
        )

        if extension in macro_extensions:

            risk_score += 20

    elif payload.startswith(b"\xff\xd8\xff"):

        file_signature = (
            "Valid JPEG signature detected"
        )

    elif payload.startswith(b"\x89PNG"):

        file_signature = (
            "Valid PNG signature detected"
        )

    else:

        file_signature = (
            "Unknown or unsupported file signature"
        )

    # --------------------------------------------------------
    # MIME mismatch
    # --------------------------------------------------------

    if (
        content_type
        and guessed_type
        and content_type != guessed_type
        and extension not in macro_extensions
    ):

        risk_score += 20

        indicators.append(
            "MIME type mismatch"
        )

    risk_score = min(
        risk_score,
        100
    )

    return {
        "filename": filename,
        "content_type": content_type,
        "guessed_type": guessed_type,
        "extension": extension,
        "size_bytes": size_bytes,
        "size_kb": round(
            size_bytes / 1024,
            2
        ),
        "sha256": sha256,
        "risk_score": risk_score,
        "risk_level": get_threat_level(
            risk_score
        ),
        "file_signature": file_signature,
        "indicators": indicators
    }


# ============================================================
# EMAIL BODY
# ============================================================

def extract_email_body(message):

    body_parts = []

    if message.is_multipart():

        for part in message.walk():

            content_type = part.get_content_type()

            if content_type == "text/plain":

                try:

                    body_parts.append(
                        part.get_content()
                    )

                except Exception:

                    payload = part.get_payload(
                        decode=True
                    )

                    if payload:

                        body_parts.append(
                            payload.decode(
                                errors="replace"
                            )
                        )

    else:

        try:

            body_parts.append(
                message.get_content()
            )

        except Exception:

            payload = message.get_payload(
                decode=True
            )

            if payload:

                body_parts.append(
                    payload.decode(
                        errors="replace"
                    )
                )

    return "\n".join(
        body_parts
    ).strip()


# ============================================================
# URL EXTRACTION
# ============================================================

def extract_urls(text):

    if not text:
        return []

    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(
        pattern,
        text,
        re.IGNORECASE
    )

    cleaned = []

    for url in urls:

        url = url.rstrip(
            ".,;:!?)]}"
        )

        if url not in cleaned:
            cleaned.append(url)

    return cleaned


# ============================================================
# IP EXTRACTION
# ============================================================

def extract_ips(text):

    if not text:
        return []

    pattern = (
        r"\b(?:"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\."
        r"){3}"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
    )

    ips = re.findall(
        pattern,
        text
    )

    return list(
        dict.fromkeys(ips)
    )


# ============================================================
# RECEIVED IP EXTRACTION
# ============================================================

def extract_received_ips(message):

    received_headers = message.get_all(
        "Received",
        []
    )

    ips = []

    for header in received_headers:

        matches = re.findall(
            r"\[(\d{1,3}(?:\.\d{1,3}){3})\]",
            header
        )

        for ip in matches:

            if ip not in ips:
                ips.append(ip)

    return ips


# ============================================================
# CONTENT THREAT ANALYSIS
# ============================================================

def analyze_content(
    body,
    sender_result,
    urls,
    attachments
):

    text = body.lower()

    score = 0
    indicators = []

    urgent_keywords = [
        "urgent",
        "immediately",
        "action required",
        "account suspended",
        "account locked",
        "verify now",
        "act now"
    ]

    credential_keywords = [
        "password",
        "otp",
        "login",
        "verify",
        "username",
        "credential",
        "bank account"
    ]

    for keyword in urgent_keywords:

        if keyword in text:

            score += 8

            indicators.append(
                f"Urgency language detected: {keyword}"
            )

    for keyword in credential_keywords:

        if keyword in text:

            score += 8

            indicators.append(
                f"Credential-related language detected: {keyword}"
            )

    if urls:

        url_bonus = min(
            len(urls) * 3,
            10
        )

        score += url_bonus

        indicators.append(
            f"{len(urls)} URL(s) found in email"
        )

    for sender_indicator in sender_result.get(
        "indicators",
        []
    ):

        score += 8

        indicators.append(
            f"Sender issue: {sender_indicator}"
        )

    # URL contribution
    for url in urls:

        url_result = analyze_url(url)

        score += int(
            url_result["risk_score"] * 0.25
        )

    # Attachment contribution
    for attachment in attachments:

        score += int(
            attachment["risk_score"] * 0.30
        )

    score = min(
        score,
        100
    )

    return {
        "risk_score": score,
        "risk_level": get_threat_level(
            score
        ),
        "indicators": indicators
    }


# ============================================================
# FINAL THREAT SCORING
# ============================================================

def calculate_final_score(
    content_score,
    sender_score,
    url_score,
    attachment_score,
    ip_score,
    authentication
):

    score = (
        content_score * 0.30
        + sender_score * 0.25
        + url_score * 0.20
        + attachment_score * 0.20
        + ip_score * 0.05
    )

    # --------------------------------------------------------
    # Live DNS penalties
    # --------------------------------------------------------

    spf_status = authentication.get(
        "spf",
        {}
    ).get(
        "live_dns",
        {}
    ).get(
        "status"
    )

    dmarc_status = authentication.get(
        "dmarc",
        {}
    ).get(
        "live_dns",
        {}
    ).get(
        "status"
    )

    if spf_status == "MISSING":
        score += 3

    elif spf_status == "INSECURE":
        score += 5

    if dmarc_status == "MISSING":
        score += 3

    elif dmarc_status == "MONITORING":
        score += 1

    # --------------------------------------------------------
    # Authentication header penalties
    # --------------------------------------------------------

    for auth_type in [
        "spf",
        "dkim",
        "dmarc"
    ]:

        header_result = authentication.get(
            auth_type,
            {}
        ).get(
            "header_result"
        )

        if header_result == "FAIL":

            score += 5

    # --------------------------------------------------------
    # Combination boosts
    # --------------------------------------------------------

    if (
        content_score >= 50
        and url_score >= 50
    ):

        score += 12

    if (
        sender_score >= 50
        and content_score >= 40
    ):

        score += 10

    if attachment_score >= 70:

        score += 15

    if (
        url_score >= 60
        and sender_score >= 50
    ):

        score += 10

    strong_components = sum(
        component >= 50
        for component in [
            content_score,
            sender_score,
            url_score,
            attachment_score,
            ip_score
        ]
    )

    if strong_components >= 3:

        score += 10

    score = max(
        0,
        min(
            round(score),
            100
        )
    )

    # --------------------------------------------------------
    # Critical overrides
    # --------------------------------------------------------

    if content_score >= 80:

        score = max(
            score,
            85
        )

    if attachment_score >= 85:

        score = max(
            score,
            85
        )

    if (
        url_score >= 80
        and sender_score >= 60
    ):

        score = max(
            score,
            85
        )

    return score


# ============================================================
# ROOT
# ============================================================

@app.get("/")
def root():

    return {
        "message": "MailSentinelAI backend is running",
        "version": "6.0.0",
        "features": [
            "Email parsing",
            "Phishing detection",
            "Sender spoofing analysis",
            "URL threat analysis",
            "Domain intelligence",
            "DNS intelligence",
            "SPF analysis",
            "DKIM analysis",
            "DMARC analysis",
            "Attachment forensics",
            "SHA-256 hashing",
            "IP intelligence",
            "IP geolocation",
            "Threat scoring"
        ]
    }


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "service": "MailSentinelAI",
        "version": "6.0.0"
    }


# ============================================================
# EMAIL ANALYSIS
# ============================================================

@app.post("/analyze")
async def analyze_email(
    file: UploadFile = File(...)
):

    try:

        content = await file.read()

        message = BytesParser(
            policy=policy.default
        ).parsebytes(content)

        sender_result = analyze_sender(
            message
        )

        sender_domain = sender_result.get(
            "domain",
            ""
        )

        authentication = analyze_authentication(
            message,
            sender_domain
        )

        body = extract_email_body(
            message
        )

        urls = extract_urls(
            body
        )

        # Include URLs from HTML when available
        if message.is_multipart():

            for part in message.walk():

                if part.get_content_type() == "text/html":

                    try:

                        html_body = part.get_content()

                        html_urls = extract_urls(
                            html_body
                        )

                        for url in html_urls:

                            if url not in urls:
                                urls.append(url)

                    except Exception:
                        pass

        url_results = [
            analyze_url(url)
            for url in urls
        ]

        # ----------------------------------------------------
        # Attachments
        # ----------------------------------------------------

        attachments = []

        for part in message.walk():

            filename = part.get_filename()

            if filename:

                payload = part.get_payload(
                    decode=True
                )

                if payload is None:
                    payload = b""

                content_type = (
                    part.get_content_type()
                )

                attachment_result = analyze_attachment(
                    filename,
                    content_type,
                    payload
                )

                attachments.append(
                    attachment_result
                )

        # ----------------------------------------------------
        # IP extraction
        # ----------------------------------------------------

        all_text = (
            body
            + "\n"
            + "\n".join(
                str(value)
                for value in message.items()
            )
        )

        extracted_ips = extract_ips(
            all_text
        )

        received_ips = extract_received_ips(
            message
        )

        all_ips = list(
            dict.fromkeys(
                extracted_ips
                + received_ips
            )
        )

        ip_results = [
            analyze_ip(ip)
            for ip in all_ips
        ]

        # ----------------------------------------------------
        # Component scores
        # ----------------------------------------------------

        url_score = max(
            [
                result["risk_score"]
                for result in url_results
            ],
            default=0
        )

        attachment_score = max(
            [
                attachment["risk_score"]
                for attachment in attachments
            ],
            default=0
        )

        ip_score = max(
            [
                ip["risk_score"]
                for ip in ip_results
            ],
            default=0
        )

        content_analysis = analyze_content(
            body,
            sender_result,
            urls,
            attachments
        )

        content_score = content_analysis[
            "risk_score"
        ]

        sender_score = sender_result[
            "risk_score"
        ]

        final_score = calculate_final_score(
            content_score,
            sender_score,
            url_score,
            attachment_score,
            ip_score,
            authentication
        )

        # ----------------------------------------------------
        # Threat indicators
        # ----------------------------------------------------

        threat_indicators = (
            content_analysis.get(
                "indicators",
                []
            )
        )

        # ----------------------------------------------------
        # Domain intelligence summary
        # ----------------------------------------------------

        domain_intelligence = []

        for url_result in url_results:

            domain_info = url_result.get(
                "domain_intelligence"
            )

            if domain_info:

                domain_intelligence.append(
                    domain_info
                )

        # ----------------------------------------------------
        # Risk breakdown
        # ----------------------------------------------------

        risk_breakdown = {

            "content": {
                "risk_score": content_score,
                "risk_level": get_threat_level(
                    content_score
                ),
                "indicators":
                    content_analysis.get(
                        "indicators",
                        []
                    )
            },

            "sender_spoofing":
                sender_result,

            "url_threat": {
                "risk_score": url_score,
                "risk_level": get_threat_level(
                    url_score
                ),
                "urls": url_results
            },

            "domain_intelligence": {
                "risk_score": max(
                    [
                        domain.get(
                            "risk_score",
                            0
                        )
                        for domain
                        in domain_intelligence
                    ],
                    default=0
                ),
                "risk_level": get_threat_level(
                    max(
                        [
                            domain.get(
                                "risk_score",
                                0
                            )
                            for domain
                            in domain_intelligence
                        ],
                        default=0
                    )
                ),
                "domains":
                    domain_intelligence
            },

            "attachment_threat": {
                "risk_score": attachment_score,
                "risk_level": get_threat_level(
                    attachment_score
                ),
                "attachments": attachments
            },

            "ip_intelligence": {
                "risk_score": ip_score,
                "risk_level": get_threat_level(
                    ip_score
                ),
                "ips": ip_results
            }
        }

        return {

            "filename":
                file.filename,

            "subject":
                message.get(
                    "Subject",
                    ""
                ),

            "from":
                message.get(
                    "From",
                    ""
                ),

            "to":
                message.get(
                    "To",
                    ""
                ),

            "reply_to":
                message.get(
                    "Reply-To",
                    ""
                ),

            "return_path":
                message.get(
                    "Return-Path",
                    ""
                ),

            "authentication":
                authentication,

            "sender_spoofing":
                sender_result,

            "attachments":
                attachments,

            "urls":
                url_results,

            "ips":
                ip_results,

            "email_body":
                body,

            "threat_analysis": {
                "risk_score":
                    content_score,

                "risk_level":
                    get_threat_level(
                        content_score
                    ),

                "indicators":
                    threat_indicators
            },

            "risk_score":
                final_score,

            "threat_level":
                get_threat_level(
                    final_score
                ),

            "risk_breakdown":
                risk_breakdown,

            "domain_intelligence":
                domain_intelligence,

            "forensic_notes": [
                "Live DNS checks provide domain configuration intelligence.",
                "IP geolocation is informational and does not by itself indicate malicious activity.",
                "DKIM public-key presence is checked, but full cryptographic DKIM signature verification is not implemented."
            ]
        }

    except Exception as e:

        return {
            "error": str(e)
        }