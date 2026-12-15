# ============================================================
# MailSentinelAI - Backend API
# Version 7.1.0
# ============================================================

import re
import hashlib
import ipaddress
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

import requests
import dns.resolver

from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI(
    title="MailSentinelAI",
    description="AI-Powered Email Threat Detection and Forensic Intelligence Platform",
    version="7.1.0"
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
    allow_headers=["*"]
)


# ============================================================
# GENERAL HELPERS
# ============================================================

def safe_text(value):
    if value is None:
        return ""
    return str(value).strip()


def get_threat_level(score):
    score = int(score or 0)

    if score >= 85:
        return "CRITICAL"
    elif score >= 65:
        return "HIGH"
    elif score >= 35:
        return "MEDIUM"
    else:
        return "LOW"


def unique_list(items):
    return list(dict.fromkeys(items))


# ============================================================
# DNS HELPERS
# ============================================================

def get_txt_records(domain):
    domain = safe_text(domain).lower().rstrip(".")

    if not domain:
        return []

    try:
        answers = dns.resolver.resolve(
            domain,
            "TXT",
            lifetime=4
        )

        records = []

        for answer in answers:
            try:
                if hasattr(answer, "strings"):
                    text = "".join(
                        part.decode(errors="replace")
                        if isinstance(part, bytes)
                        else str(part)
                        for part in answer.strings
                    )
                else:
                    text = str(answer).strip('"')

                records.append(text)

            except Exception:
                records.append(str(answer).strip('"'))

        return unique_list(records)

    except Exception:
        return []


def check_spf(domain):
    domain = safe_text(domain).lower().rstrip(".")

    if not domain:
        return {
            "status": "INVALID",
            "record": None,
            "details": "No sender domain available"
        }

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
    low = record.lower()

    if "-all" in low:
        status = "STRICT"
        details = "SPF record uses hard fail (-all)"
    elif "~all" in low:
        status = "SOFTFAIL"
        details = "SPF record uses soft fail (~all)"
    elif "?all" in low:
        status = "NEUTRAL"
        details = "SPF record uses neutral (?all)"
    elif "+all" in low:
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
    domain = safe_text(domain).lower().rstrip(".")

    if not domain:
        return {
            "status": "INVALID",
            "record": None,
            "policy": None,
            "details": "No sender domain available"
        }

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
        "indicators": [],
        "structural_analysis": {},
        "brand_analysis": {},
        "dns_health": {}
    }

    if not domain:
        result["status"] = "INVALID"
        return result

    known_brands = {
        "paypal": ["paypal.com"],
        "microsoft": ["microsoft.com", "office.com", "outlook.com"],
        "google": ["google.com", "gmail.com"],
        "amazon": ["amazon.com", "amazon.in"],
        "apple": ["apple.com", "icloud.com"],
        "facebook": ["facebook.com", "meta.com"],
        "instagram": ["instagram.com"],
        "netflix": ["netflix.com"],
        "linkedin": ["linkedin.com"],
        "github": ["github.com"],
        "dropbox": ["dropbox.com"],
        "adobe": ["adobe.com"],
        "docusign": ["docusign.com"],
        "chase": ["chase.com"]
    }

    suspicious_tlds = {
        "zip",
        "mov",
        "top",
        "xyz",
        "click",
        "work",
        "download",
        "gq",
        "tk",
        "ml",
        "ga",
        "cf",
        "pw",
        "country",
        "stream"
    }

    suspicious_words = {
        "login",
        "signin",
        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "update",
        "confirm",
        "password",
        "billing",
        "payment",
        "wallet",
        "support",
        "alert",
        "authenticate",
        "auth",
        "recover",
        "reset",
        "unlock",
        "webmail",
        "bank"
    }

    # --------------------------------------------------------
    # DNS Resolver
    # --------------------------------------------------------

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

            values = []

            for answer in answers:
                value = str(answer).strip().strip('"')

                if record_type == "MX":
                    value = value.rstrip(".")

                values.append(value)

            return values

        except Exception:
            return []

    # --------------------------------------------------------
    # DNS Records
    # --------------------------------------------------------

    result["a_records"] = query_records("A")
    result["aaaa_records"] = query_records("AAAA")
    result["mx_records"] = query_records("MX")
    result["ns_records"] = query_records("NS")
    result["txt_records"] = query_records("TXT")

    result["dns_health"] = {
        "has_a": bool(result["a_records"]),
        "has_aaaa": bool(result["aaaa_records"]),
        "has_mx": bool(result["mx_records"]),
        "has_ns": bool(result["ns_records"]),
        "has_txt": bool(result["txt_records"])
    }

    # --------------------------------------------------------
    # SPF
    # --------------------------------------------------------

    spf_records = [
        record
        for record in result["txt_records"]
        if record.lower().startswith("v=spf1")
    ]

    if spf_records:

        spf_record = spf_records[0]
        low = spf_record.lower()

        if "-all" in low:
            spf_status = "STRICT"
        elif "~all" in low:
            spf_status = "SOFTFAIL"
        elif "?all" in low:
            spf_status = "NEUTRAL"
        elif "+all" in low:
            spf_status = "INSECURE"
        else:
            spf_status = "PRESENT"

        result["spf"] = {
            "status": spf_status,
            "record": spf_record
        }

        if spf_status == "INSECURE":
            result["risk_score"] += 8
            result["indicators"].append(
                "SPF policy allows all senders (+all)"
            )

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

        dmarc_records = get_txt_records(
            f"_dmarc.{domain}"
        )

        dmarc_record = next(
            (
                record
                for record in dmarc_records
                if record.lower().startswith("v=dmarc1")
            ),
            None
        )

        if dmarc_record:

            match = re.search(
                r"(?:^|;)\s*p=([^;]+)",
                dmarc_record,
                re.IGNORECASE
            )

            policy_value = (
                match.group(1).strip().lower()
                if match
                else "unknown"
            )

            if policy_value == "reject":
                status = "STRICT"
            elif policy_value == "quarantine":
                status = "QUARANTINE"
            elif policy_value == "none":
                status = "MONITORING"
            else:
                status = "PRESENT"

            result["dmarc"] = {
                "status": status,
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
            "DMARC record could not be verified"
        )

    # --------------------------------------------------------
    # DNS Health Risk
    # --------------------------------------------------------

    if not result["mx_records"]:

        result["risk_score"] += 3

        result["indicators"].append(
            "No MX records found for domain"
        )

    if not result["ns_records"]:

        result["risk_score"] += 2

        result["indicators"].append(
            "No NS records found for domain"
        )

    if (
        not result["a_records"]
        and not result["aaaa_records"]
    ):

        result["risk_score"] += 5

        result["indicators"].append(
            "Domain has no A or AAAA record"
        )

    # --------------------------------------------------------
    # Domain Structure
    # --------------------------------------------------------

    labels = [
        item
        for item in domain.split(".")
        if item
    ]

    registrable = (
        ".".join(labels[-2:])
        if len(labels) >= 2
        else domain
    )

    tld = labels[-1] if labels else ""

    hyphen_count = domain.count("-")

    digit_count = sum(
        char.isdigit()
        for char in domain
    )

    suspicious_found = sorted(
        word
        for word in suspicious_words
        if word in domain
    )

    result["structural_analysis"] = {
        "length": len(domain),
        "label_count": len(labels),
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "tld": tld,
        "registered_like_domain": registrable,
        "suspicious_words": suspicious_found
    }

    if len(domain) > 50:

        result["risk_score"] += 5

        result["indicators"].append(
            "Unusually long domain name"
        )

    if hyphen_count >= 3:

        result["risk_score"] += 5

        result["indicators"].append(
            "Multiple hyphens in domain name"
        )

    if len(labels) >= 5:

        result["risk_score"] += 5

        result["indicators"].append(
            "Deeply nested subdomain structure"
        )

    if tld in suspicious_tlds:

        result["risk_score"] += 8

        result["indicators"].append(
            f"Domain uses a higher-risk/suspicious TLD: .{tld}"
        )

    if suspicious_found:

        result["risk_score"] += min(
            len(suspicious_found) * 2,
            8
        )

        result["indicators"].append(
            "Security/account-related words appear in the domain"
        )

    # --------------------------------------------------------
    # Brand Look-Alike Detection
    # --------------------------------------------------------

    def normalize_lookalike_text(text):

        translation = str.maketrans({
            "0": "o",
            "1": "l",
            "2": "z",
            "3": "e",
            "4": "a",
            "5": "s",
            "6": "g",
            "7": "t",
            "8": "b",
            "9": "g"
        })

        return text.lower().translate(translation)

    labels_for_brand = [
        re.sub(
            r"[^a-z0-9]",
            "",
            label.lower()
        )
        for label in labels
        if label
    ]

    matches = []

    for brand, official_domains in known_brands.items():

        if domain in official_domains:
            continue

        normalized_brand = re.sub(
            r"[^a-z0-9]",
            "",
            brand.lower()
        )

        if not normalized_brand:
            continue

        best_similarity = 0.0
        best_label = ""
        best_reason = ""

        for label in labels_for_brand:

            if not label:
                continue

            translated_label = normalize_lookalike_text(
                label
            )

            original_ratio = SequenceMatcher(
                None,
                label,
                normalized_brand
            ).ratio()

            translated_ratio = SequenceMatcher(
                None,
                translated_label,
                normalized_brand
            ).ratio()

            current_similarity = max(
                original_ratio,
                translated_ratio
            )

            if normalized_brand in label:

                current_reason = (
                    "brand name embedded in domain"
                )

            elif normalized_brand in translated_label:

                current_reason = (
                    "brand name appears after "
                    "character substitution"
                )

            else:

                current_reason = (
                    "high similarity / possible look-alike"
                )

            if current_similarity > best_similarity:

                best_similarity = current_similarity
                best_label = label
                best_reason = current_reason

        if (
            best_label
            and normalize_lookalike_text(
                best_label
            ) == normalized_brand
        ):

            matches.append({
                "brand": brand,
                "similarity": 1.0,
                "matched_label": best_label,
                "reason": (
                    "brand name matches after "
                    "character substitution"
                )
            })

        elif (
            best_label
            and best_similarity >= 0.80
        ):

            matches.append({
                "brand": brand,
                "similarity": round(
                    best_similarity,
                    3
                ),
                "matched_label": best_label,
                "reason": best_reason
            })

        elif normalized_brand in "".join(
            labels_for_brand
        ):

            matches.append({
                "brand": brand,
                "similarity": round(
                    best_similarity,
                    3
                ),
                "matched_label": best_label,
                "reason": (
                    "brand name embedded in domain"
                )
            })

    result["brand_analysis"] = {
        "matches": matches,
        "look_alike_detected": bool(matches)
    }

    if matches:

        best = max(
            matches,
            key=lambda item: item["similarity"]
        )

        similarity = best["similarity"]
        brand = best["brand"]

        if similarity >= 0.92:

            result["risk_score"] += 30
            strength = "strong"

        elif similarity >= 0.85:

            result["risk_score"] += 22
            strength = "high"

        else:

            result["risk_score"] += 15
            strength = "moderate"

        result["indicators"].append(
            f"Possible {brand} look-alike domain detected "
            f"({strength} similarity: {similarity:.0%})"
        )

    if matches and suspicious_found:

        result["risk_score"] += 10

        result["indicators"].append(
            "Look-alike brand signal combined with "
            "security/account wording"
        )

    if matches and not result["mx_records"]:

        result["risk_score"] += 8

        result["indicators"].append(
            "Look-alike domain has no MX record"
        )

    if (
        matches
        and result["spf"]["status"] == "MISSING"
        and result["dmarc"]["status"] == "MISSING"
    ):

        result["risk_score"] += 8

        result["indicators"].append(
            "Look-alike domain is missing both SPF and DMARC"
        )

    result["risk_score"] = min(
        max(result["risk_score"], 0),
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

        connection = data.get(
            "connection",
            {}
        )

        return {
            "status": "FOUND",
            "ip": ip,
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "isp": connection.get("isp"),
            "org": connection.get("org"),
            "type": data.get("type")
        }

    except Exception as error:

        return {
            "status": "LOOKUP_FAILED",
            "ip": ip,
            "details": str(error)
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

    signature = parse_dkim_signature(
        message
    )

    if not signature:

        return {
            "status": "NOT_PRESENT",
            "selector": None,
            "domain": sender_domain,
            "record": None,
            "details": (
                "No DKIM-Signature header found"
            )
        }

    selector = signature.get(
        "selector"
    )

    dkim_domain = (
        signature.get("domain")
        or sender_domain
    )

    if not selector:

        return {
            "status": "INVALID_HEADER",
            "selector": None,
            "domain": dkim_domain,
            "record": None,
            "details": (
                "DKIM signature does not contain selector"
            )
        }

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
                "Full cryptographic signature verification "
                "is not implemented."
            )
        }

    return {
        "status": "KEY_NOT_FOUND",
        "selector": selector,
        "domain": dkim_domain,
        "record": None,
        "details": (
            "DKIM public key record not found"
        )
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

        auth_lower = (
            authentication_results.lower()
        )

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
            header_spf = (
                spf_match.group(1).upper()
            )

        if dkim_match:
            header_dkim = (
                dkim_match.group(1).upper()
            )

        if dmarc_match:
            header_dmarc = (
                dmarc_match.group(1).upper()
            )

    spf = check_spf(
        sender_domain
    )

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

        email_address = (
            from_header
            .strip()
        )

    domain = ""

    if "@" in email_address:

        domain = (
            email_address
            .split("@", 1)[1]
            .lower()
            .strip()
            .rstrip(">")
        )

    reply_domain = ""

    reply_match = re.search(
        r"@([A-Za-z0-9.-]+)",
        reply_to
    )

    if reply_match:

        reply_domain = (
            reply_match.group(1)
            .lower()
            .rstrip(".")
        )

    return_path_domain = ""

    return_match = re.search(
        r"@([A-Za-z0-9.-]+)",
        return_path
    )

    if return_match:

        return_path_domain = (
            return_match.group(1)
            .lower()
            .rstrip(".")
        )

    risk_score = 0
    indicators = []

    # --------------------------------------------------------
    # Reply-To mismatch
    # --------------------------------------------------------

    if (
        reply_domain
        and domain
        and reply_domain != domain
    ):

        risk_score += 25

        indicators.append(
            "Reply-To domain differs from sender domain"
        )

    # --------------------------------------------------------
    # Return-Path mismatch
    # --------------------------------------------------------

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

    impersonation_word = any(
        word in display_lower
        for word in known_org_words
    )

    if (
        domain in free_providers
        and impersonation_word
    ):

        risk_score += 25

        indicators.append(
            "Possible organization impersonation "
            "using free email provider"
        )

    if (
        impersonation_word
        and domain in free_providers
    ):

        risk_score += 15

        indicators.append(
            "Sender display name may impersonate "
            "a known organization"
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

        "return_path_domain":
            return_path_domain,

        "risk_score": risk_score,

        "risk_level":
            get_threat_level(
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

        parsed = urlparse(
            url
        )

        scheme = (
            parsed.scheme
            .lower()
        )

        hostname = (
            parsed.hostname
            or ""
        ).lower()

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
        # IP Address URL
        # ----------------------------------------------------

        try:

            ipaddress.ip_address(
                hostname
            )

            score += 20

            result["indicators"].append(
                "URL uses an IP address "
                "instead of a domain"
            )

        except ValueError:
            pass

        # ----------------------------------------------------
        # Suspicious Keywords
        # ----------------------------------------------------

        suspicious_keywords = [
            "login",
            "signin",
            "verify",
            "verification",
            "account",
            "password",
            "secure",
            "security",
            "update",
            "confirm",
            "bank",
            "wallet",
            "otp",
            "payment"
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
                "Suspicious security/account "
                "keywords detected"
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
        # @ Symbol
        # ----------------------------------------------------

        if "@" in url:

            score += 15

            result["indicators"].append(
                "URL contains @ symbol"
            )

        # ----------------------------------------------------
        # Multiple Subdomains
        # ----------------------------------------------------

        if hostname:

            labels = hostname.split(".")

            if len(labels) >= 4:

                score += 5

                result["indicators"].append(
                    "Multiple subdomains detected"
                )

        # ----------------------------------------------------
        # Look-Alike Patterns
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
            pattern in hostname
            for pattern in lookalike_patterns
        ):

            score += 25

            result["indicators"].append(
                "Possible look-alike or "
                "impersonation domain"
            )

        # ----------------------------------------------------
        # Suspicious Hyphens
        # ----------------------------------------------------

        if hostname.count("-") >= 3:

            score += 10

            result["indicators"].append(
                "Domain contains multiple hyphens"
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
                    analyze_domain(
                        hostname
                    )
                )

                domain_info = (
                    result["domain_intelligence"]
                )

                domain_score = int(
                    domain_info.get(
                        "risk_score",
                        0
                    )
                )

                contribution = min(
                    round(domain_score * 0.40),
                    30
                )

                if contribution:

                    score += contribution

                    result["indicators"].append(
                        f"Domain intelligence contributed "
                        f"{contribution} risk points"
                    )

                if domain_info.get(
                    "brand_analysis",
                    {}
                ).get(
                    "look_alike_detected"
                ):

                    score += 10

                    result["indicators"].append(
                        "URL domain matches a possible "
                        "brand impersonation pattern"
                    )

        result["risk_score"] = min(
            score,
            100
        )

        result["risk_level"] = (
            get_threat_level(
                result["risk_score"]
            )
        )

        return result

    except Exception as error:

        result["indicators"].append(
            f"URL parsing error: {str(error)}"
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

    filename = safe_text(
        filename
    )

    payload = (
        payload
        if isinstance(payload, bytes)
        else b""
    )

    extension = ""

    if "." in filename:

        extension = (
            "."
            + filename.rsplit(
                ".",
                1
            )[1].lower()
        )

    size_bytes = len(
        payload
    )

    sha256 = hashlib.sha256(
        payload
    ).hexdigest()

    guessed_type = (
        content_type
        or "application/octet-stream"
    )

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

    # --------------------------------------------------------
    # Dangerous Extensions
    # --------------------------------------------------------

    if extension in dangerous_extensions:

        risk_score += 70

        indicators.append(
            f"Dangerous executable/script "
            f"extension: {extension}"
        )

    # --------------------------------------------------------
    # Macro Files
    # --------------------------------------------------------

    if extension in macro_extensions:

        risk_score += 45

        indicators.append(
            "Macro-enabled Office document detected"
        )

    # --------------------------------------------------------
    # Archives
    # --------------------------------------------------------

    if extension in archive_extensions:

        risk_score += 15

        indicators.append(
            "Archive attachment detected"
        )

    # --------------------------------------------------------
    # Double Extension
    # --------------------------------------------------------

    if re.search(
        r"\.[a-z0-9]{1,8}\.(exe|scr|bat|cmd|js|jse|vbs|vbe|ps1)$",
        filename.lower()
    ):

        risk_score += 40

        indicators.append(
            "Suspicious double file extension"
        )

    # --------------------------------------------------------
    # Hidden File
    # --------------------------------------------------------

    if filename.startswith("."):

        risk_score += 10

        indicators.append(
            "Hidden file name detected"
        )

    # --------------------------------------------------------
    # Large Attachment
    # --------------------------------------------------------

    if size_bytes > 25 * 1024 * 1024:

        risk_score += 10

        indicators.append(
            "Attachment larger than 25 MB"
        )

    # --------------------------------------------------------
    # File Signature
    # --------------------------------------------------------

    if payload.startswith(
        b"MZ"
    ):

        risk_score += 80

        file_signature = (
            "Windows executable signature detected"
        )

        guessed_type = (
            "application/x-msdownload"
        )

        indicators.append(
            "PE/MZ executable signature found"
        )

    elif payload.startswith(
        b"%PDF"
    ):

        file_signature = (
            "Valid PDF signature detected"
        )

        if extension != ".pdf":

            risk_score += 20

            indicators.append(
                "File signature does not "
                "match extension"
            )

    elif payload.startswith(
        b"PK"
    ):

        file_signature = (
            "ZIP/Office Open XML signature detected"
        )

        if extension in macro_extensions:

            risk_score += 20

            indicators.append(
                "Macro-enabled Office container detected"
            )

    elif payload.startswith(
        b"\xff\xd8\xff"
    ):

        file_signature = (
            "Valid JPEG signature detected"
        )

    elif payload.startswith(
        b"\x89PNG"
    ):

        file_signature = (
            "Valid PNG signature detected"
        )

    elif payload.startswith(
        b"GIF8"
    ):

        file_signature = (
            "Valid GIF signature detected"
        )

    else:

        file_signature = (
            "Unknown or unsupported file signature"
        )

    # --------------------------------------------------------
    # MIME Mismatch
    # --------------------------------------------------------

    if (
        content_type
        and guessed_type
        and content_type != guessed_type
        and extension not in macro_extensions
        and not (
            extension == ".pdf"
            and guessed_type == "application/pdf"
        )
    ):

        # Do not penalize normal ZIP/Office
        # container MIME variations too aggressively.
        if not (
            extension in {
                ".zip",
                ".docx",
                ".xlsx",
                ".pptx"
            }
            and payload.startswith(b"PK")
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

        "risk_level":
            get_threat_level(
                risk_score
            ),

        "file_signature":
            file_signature,

        "indicators":
            indicators
    }


# ============================================================
# EMAIL BODY EXTRACTION
# ============================================================

def extract_email_body(message):

    body_parts = []

    if message.is_multipart():

        for part in message.walk():

            content_type = (
                part.get_content_type()
            )

            if content_type != "text/plain":
                continue

            try:

                content = part.get_content()

                if content:
                    body_parts.append(
                        content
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

            content = message.get_content()

            if content:
                body_parts.append(
                    content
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

    pattern = (
        r'https?://[^\s<>"\']+'
    )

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

            cleaned.append(
                url
            )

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

    valid_ips = []

    for ip in ips:

        try:

            ipaddress.ip_address(
                ip
            )

            valid_ips.append(
                ip
            )

        except ValueError:
            pass

    return unique_list(
        valid_ips
    )


# ============================================================
# RECEIVED HEADER IP EXTRACTION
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

            try:

                ipaddress.ip_address(
                    ip
                )

                if ip not in ips:
                    ips.append(ip)

            except ValueError:
                pass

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

    text = safe_text(
        body
    ).lower()

    score = 0
    indicators = []

    urgent_keywords = [
        "urgent",
        "immediately",
        "action required",
        "account suspended",
        "account locked",
        "verify now",
        "act now",
        "last warning",
        "final warning"
    ]

    credential_keywords = [
        "password",
        "otp",
        "login",
        "verify",
        "username",
        "credential",
        "bank account",
        "credit card",
        "debit card",
        "pin"
    ]

    payment_keywords = [
        "payment",
        "invoice",
        "refund",
        "transaction",
        "wire transfer",
        "gift card",
        "crypto",
        "bitcoin"
    ]

    # --------------------------------------------------------
    # Urgency
    # --------------------------------------------------------

    for keyword in urgent_keywords:

        if keyword in text:

            score += 8

            indicators.append(
                f"Urgency language detected: {keyword}"
            )

    # --------------------------------------------------------
    # Credential Requests
    # --------------------------------------------------------

    for keyword in credential_keywords:

        if keyword in text:

            score += 8

            indicators.append(
                f"Credential-related language detected: {keyword}"
            )

    # --------------------------------------------------------
    # Payment Language
    # --------------------------------------------------------

    for keyword in payment_keywords:

        if keyword in text:

            score += 5

            indicators.append(
                f"Payment-related language detected: {keyword}"
            )

    # --------------------------------------------------------
    # URLs
    # --------------------------------------------------------

    if urls:

        url_bonus = min(
            len(urls) * 3,
            10
        )

        score += url_bonus

        indicators.append(
            f"{len(urls)} URL(s) found in email"
        )

    # --------------------------------------------------------
    # Sender Indicators
    # --------------------------------------------------------

    for sender_indicator in sender_result.get(
        "indicators",
        []
    ):

        score += 8

        indicators.append(
            f"Sender issue: {sender_indicator}"
        )

    # --------------------------------------------------------
    # URL Risk
    # --------------------------------------------------------

    for url in urls:

        url_result = analyze_url(
            url
        )

        score += int(
            url_result.get(
                "risk_score",
                0
            ) * 0.25
        )

    # --------------------------------------------------------
    # Attachment Risk
    # --------------------------------------------------------

    for attachment in attachments:

        score += int(
            attachment.get(
                "risk_score",
                0
            ) * 0.30
        )

    score = min(
        score,
        100
    )

    return {

        "risk_score": score,

        "risk_level":
            get_threat_level(
                score
            ),

        "indicators":
            unique_list(
                indicators
            )
    }


# ============================================================
# FINAL RISK SCORING
# ============================================================

def calculate_final_score(
    content_score,
    sender_score,
    url_score,
    attachment_score,
    ip_score,
    authentication,
    domain_score=0
):

    score = (
        content_score * 0.28
        + sender_score * 0.24
        + url_score * 0.22
        + attachment_score * 0.20
        + ip_score * 0.04
        + min(domain_score, 100) * 0.02
    )

    # --------------------------------------------------------
    # Live SPF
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

    if spf_status == "MISSING":

        score += 3

    elif spf_status == "INSECURE":

        score += 5

    # --------------------------------------------------------
    # Live DMARC
    # --------------------------------------------------------

    dmarc_status = authentication.get(
        "dmarc",
        {}
    ).get(
        "live_dns",
        {}
    ).get(
        "status"
    )

    if dmarc_status == "MISSING":

        score += 3

    elif dmarc_status == "MONITORING":

        score += 1

    # --------------------------------------------------------
    # Authentication Header Failures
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
    # Combination Boosts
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
    # Critical Overrides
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
# ROOT ENDPOINT
# ============================================================

@app.get("/")
def root():

    return {

        "message":
            "MailSentinelAI backend is running",

        "version":
            "7.1.0",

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

            "Dangerous extension detection",

            "File signature analysis",

            "SHA-256 hashing",

            "IP intelligence",

            "IP geolocation",

            "Threat scoring",

            "Brand look-alike detection",

            "Domain structure analysis"
        ]
    }


# ============================================================
# HEALTH ENDPOINT
# ============================================================

@app.get("/health")
def health():

    return {

        "status":
            "healthy",

        "service":
            "MailSentinelAI",

        "version":
            "7.1.0"
    }


# ============================================================
# MAIN EMAIL ANALYSIS ENDPOINT
# ============================================================

@app.post("/analyze")
async def analyze_email(
    file: UploadFile = File(...)
):

    try:

        # ----------------------------------------------------
        # Read uploaded email
        # ----------------------------------------------------

        content = await file.read()

        if not content:

            return {
                "error":
                    "Uploaded email file is empty"
            }

        # ----------------------------------------------------
        # Parse .eml
        # ----------------------------------------------------

        message = BytesParser(
            policy=policy.default
        ).parsebytes(
            content
        )

        # ----------------------------------------------------
        # Sender
        # ----------------------------------------------------

        sender_result = analyze_sender(
            message
        )

        sender_domain = (
            sender_result.get(
                "domain",
                ""
            )
        )

        # ----------------------------------------------------
        # Authentication
        # ----------------------------------------------------

        authentication = (
            analyze_authentication(
                message,
                sender_domain
            )
        )

        # ----------------------------------------------------
        # Body
        # ----------------------------------------------------

        body = extract_email_body(
            message
        )

        # ----------------------------------------------------
        # URLs
        # ----------------------------------------------------

        urls = extract_urls(
            body
        )

        # ----------------------------------------------------
        # HTML URLs
        # ----------------------------------------------------

        if message.is_multipart():

            for part in message.walk():

                if (
                    part.get_content_type()
                    == "text/html"
                ):

                    try:

                        html_body = (
                            part.get_content()
                        )

                        html_urls = (
                            extract_urls(
                                html_body
                            )
                        )

                        for url in html_urls:

                            if url not in urls:

                                urls.append(
                                    url
                                )

                    except Exception:
                        pass

        urls = unique_list(
            urls
        )

        # ----------------------------------------------------
        # Analyze URLs
        # ----------------------------------------------------

        url_results = []

        for url in urls:

            url_results.append(
                analyze_url(
                    url
                )
            )

        # ----------------------------------------------------
        # Attachments
        # ----------------------------------------------------

        attachments = []

        for part in message.walk():

            filename = part.get_filename()

            if not filename:
                continue

            payload = part.get_payload(
                decode=True
            )

            if payload is None:
                payload = b""

            content_type = (
                part.get_content_type()
            )

            attachment_result = (
                analyze_attachment(
                    filename,
                    content_type,
                    payload
                )
            )

            attachments.append(
                attachment_result
            )

        # ----------------------------------------------------
        # IP Extraction
        # ----------------------------------------------------

        header_text = "\n".join(
            f"{key}: {value}"
            for key, value in message.items()
        )

        all_text = (
            body
            + "\n"
            + header_text
        )

        extracted_ips = (
            extract_ips(
                all_text
            )
        )

        received_ips = (
            extract_received_ips(
                message
            )
        )

        all_ips = unique_list(
            extracted_ips
            + received_ips
        )

        # ----------------------------------------------------
        # IP Analysis
        # ----------------------------------------------------

        ip_results = []

        for ip in all_ips:

            ip_results.append(
                analyze_ip(
                    ip
                )
            )

        # ----------------------------------------------------
        # Domain Intelligence
        # ----------------------------------------------------

        domain_intelligence = []

        for url_result in url_results:

            domain_info = (
                url_result.get(
                    "domain_intelligence"
                )
            )

            if not domain_info:
                continue

            domain_name = (
                domain_info.get(
                    "domain"
                )
            )

            already_exists = any(
                existing.get(
                    "domain"
                ) == domain_name
                for existing
                in domain_intelligence
            )

            if not already_exists:

                domain_intelligence.append(
                    domain_info
                )

        # ----------------------------------------------------
        # Component Scores
        # ----------------------------------------------------

        url_score = max(
            [
                result.get(
                    "risk_score",
                    0
                )
                for result in url_results
            ],
            default=0
        )

        attachment_score = max(
            [
                attachment.get(
                    "risk_score",
                    0
                )
                for attachment
                in attachments
            ],
            default=0
        )

        ip_score = max(
            [
                ip.get(
                    "risk_score",
                    0
                )
                for ip in ip_results
            ],
            default=0
        )

        # ----------------------------------------------------
        # Content Analysis
        # ----------------------------------------------------

        content_analysis = (
            analyze_content(
                body,
                sender_result,
                urls,
                attachments
            )
        )

        content_score = (
            content_analysis.get(
                "risk_score",
                0
            )
        )

        sender_score = (
            sender_result.get(
                "risk_score",
                0
            )
        )

        domain_score = max(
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

        # ----------------------------------------------------
        # Final Score
        # ----------------------------------------------------

        final_score = (
            calculate_final_score(
                content_score,
                sender_score,
                url_score,
                attachment_score,
                ip_score,
                authentication,
                domain_score
            )
        )

        # ----------------------------------------------------
        # Threat Indicators
        # ----------------------------------------------------

        threat_indicators = (
            content_analysis.get(
                "indicators",
                []
            )
        )

        # ----------------------------------------------------
        # Risk Breakdown
        # ----------------------------------------------------

        risk_breakdown = {

            "content": {

                "risk_score":
                    content_score,

                "risk_level":
                    get_threat_level(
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

                "risk_score":
                    url_score,

                "risk_level":
                    get_threat_level(
                        url_score
                    ),

                "urls":
                    url_results
            },

            "domain_intelligence": {

                "risk_score":
                    domain_score,

                "risk_level":
                    get_threat_level(
                        domain_score
                    ),

                "domains":
                    domain_intelligence
            },

            "attachment_threat": {

                "risk_score":
                    attachment_score,

                "risk_level":
                    get_threat_level(
                        attachment_score
                    ),

                "attachments":
                    attachments
            },

            "ip_intelligence": {

                "risk_score":
                    ip_score,

                "risk_level":
                    get_threat_level(
                        ip_score
                    ),

                "ips":
                    ip_results
            }
        }

        # ----------------------------------------------------
        # Final Response
        # ----------------------------------------------------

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

                "DKIM public-key presence is checked, but full cryptographic DKIM signature verification is not implemented.",

                "Attachment SHA-256 hashes are calculated locally.",

                "Dangerous executable and script extensions are flagged.",

                "File signatures are checked against attachment extensions.",

                "Domain risk combines DNS configuration, structure, suspicious wording, and explainable brand look-alike signals.",

                "Risk scores are heuristic indicators and should not be treated as a definitive malware verdict."
            ]
        }

    except Exception as error:

        return {

            "error":
                str(error),

            "filename":
                file.filename,

            "risk_score":
                0,

            "threat_level":
                "LOW"
        }


# ============================================================
# END OF FILE
# ============================================================