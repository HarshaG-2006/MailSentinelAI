import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from email.message import EmailMessage
from main import app, verify_dkim_signature


client = TestClient(app)

BASE_DIR = Path(__file__).resolve().parent.parent


def analyze_email(filename):
    email_file = BASE_DIR / filename

    with open(email_file, "rb") as f:
        response = client.post(
            "/analyze",
            files={
                "file": (
                    filename,
                    f,
                    "message/rfc822"
                )
            }
        )

    return response


# ============================================================
# SAFE EMAIL TEST
# ============================================================

def test_safe_email():
    response = analyze_email("test_email.eml")

    assert response.status_code == 200

    data = response.json()

    assert data["threat_level"] == "LOW"
    assert data["risk_score"] < 35


# ============================================================
# PHISHING EMAIL TEST
# ============================================================

def test_phishing_email():
    response = analyze_email("phishing_test.eml")

    assert response.status_code == 200

    data = response.json()

    assert data["threat_level"] == "CRITICAL"
    assert data["risk_score"] >= 85

    assert len(data["urls"]) > 0

    assert data["sender_spoofing"]["risk_level"] == "CRITICAL"


# ============================================================
# MALICIOUS ATTACHMENT TEST
# ============================================================

def test_malicious_attachment_detection():
    response = analyze_email("malicious_attachment_test.eml")

    assert response.status_code == 200

    data = response.json()

    assert data["threat_level"] == "CRITICAL"
    assert data["risk_score"] >= 85

    assert len(data["attachments"]) > 0

    attachment = data["attachments"][0]

    assert attachment["filename"] == "SecurityUpdate.exe"
    assert attachment["extension"] == ".exe"
    assert attachment["risk_level"] == "CRITICAL"
    assert attachment["risk_score"] == 100

    assert "PE/MZ executable signature found" in attachment["indicators"]
    assert "Dangerous executable/script extension: .exe" in attachment["indicators"]


# ============================================================
# ATTACHMENT SHA256 TEST
# ============================================================

def test_attachment_hash():
    response = analyze_email("malicious_attachment_test.eml")

    assert response.status_code == 200

    data = response.json()

    attachment = data["attachments"][0]

    assert "sha256" in attachment
    assert len(attachment["sha256"]) == 64

# ============================================================
# DKIM CRYPTOGRAPHIC VERIFICATION TESTS
# ============================================================

def test_dkim_signature_not_present():
    message = EmailMessage()

    result = verify_dkim_signature(
        message,
        b"From: test@example.com\r\n\r\nHello"
    )

    assert result["status"] == "NOT_PRESENT"


def test_dkim_signature_pass(monkeypatch):
    message = EmailMessage()
    message["DKIM-Signature"] = "v=1; a=rsa-sha256; d=example.com; s=test;"

    monkeypatch.setattr("main.dkim.verify", lambda raw_message: True)

    result = verify_dkim_signature(message, b"sample raw email")

    assert result["status"] == "PASS"


def test_dkim_signature_fail(monkeypatch):
    message = EmailMessage()
    message["DKIM-Signature"] = "v=1; a=rsa-sha256; d=example.com; s=test;"

    monkeypatch.setattr("main.dkim.verify", lambda raw_message: False)

    result = verify_dkim_signature(message, b"sample raw email")

    assert result["status"] == "FAIL"


def test_dkim_signature_error(monkeypatch):
    message = EmailMessage()
    message["DKIM-Signature"] = "v=1; a=rsa-sha256; d=example.com; s=test;"

    def raise_error(raw_message):
        raise Exception("DNS lookup failed")

    monkeypatch.setattr("main.dkim.verify", raise_error)

    result = verify_dkim_signature(message, b"sample raw email")

    assert result["status"] == "ERROR"
