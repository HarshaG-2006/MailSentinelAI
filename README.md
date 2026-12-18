# MailSentinelAI

### AI-Powered Email Threat Detection and Forensic Intelligence Platform

MailSentinelAI is an email security analysis platform designed to inspect `.eml` files and identify potential phishing, sender spoofing, suspicious URLs, malicious attachments, domain risks, and suspicious IP addresses.

It combines email parsing, security indicators, DNS intelligence, authentication checks, and explainable risk scoring to help users understand potential email threats.

---

## Features

### 1. Email Analysis
- Upload and parse `.eml` email files.
- Extract sender, recipient, subject, reply-to, and return-path information.
- Extract email body content, URLs, IP addresses, and attachments.

### 2. Phishing and Content Detection
- Identify suspicious email content and phishing indicators.
- Analyze suspicious wording and potentially deceptive messages.
- Generate content-based risk assessments.

### 3. Sender Spoofing Analysis
- Examine sender identity and email headers.
- Identify sender and reply-to inconsistencies.
- Assess potential sender impersonation.

### 4. URL and Domain Intelligence
- Analyze extracted URLs.
- Identify suspicious URL structures and unsupported schemes.
- Detect potentially deceptive domain names and brand look-alikes.
- Examine domain configuration and structural indicators.

### 5. Email Authentication
- SPF policy analysis through DNS TXT records.
- DKIM public-key DNS lookup.
- DKIM cryptographic signature verification.
- DMARC policy analysis through DNS.

### 6. Attachment Forensics
- Inspect attachment filenames and MIME types.
- Identify potentially dangerous file extensions.
- Examine file signatures and MIME mismatches.
- Calculate SHA-256 attachment hashes.

### 7. IP Intelligence
- Extract IP addresses from email content and headers.
- Analyze IP addresses.
- Retrieve informational IP geolocation data.

### 8. Threat Scoring
- Generate an overall risk score.
- Classify threats into risk levels.
- Display individual risk assessments for different analysis categories.
- Provide forensic notes to explain relevant findings.

---

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19 |
| Frontend build tool | Vite |
| Backend | Python 3.13.15 |
| API framework | FastAPI |
| Email parsing | Python email package |
| DNS intelligence | dnspython |
| DKIM verification | dkimpy |
| HTTP requests | Requests |
| API server | Uvicorn |
| Frontend linting | Oxlint |
| Version control | Git and GitHub |
| Backend hosting | Render |
| Frontend hosting | Vercel |

---

## System Architecture

```mermaid
flowchart TD
    A[User] --> B[React Frontend]
    B --> C[Upload EML File]
    C --> D[FastAPI Backend]
    D --> E[Email Parsing]
    E --> F[Security Analysis]
    F --> G[SPF DKIM DMARC]
    F --> H[Sender and Content Analysis]
    F --> I[URL and Domain Analysis]
    F --> J[Attachment Forensics]
    F --> K[IP Intelligence]
    G --> L[Threat Scoring]
    H --> L
    I --> L
    J --> L
    K --> L
    L --> M[Structured JSON Response]
    M --> B
    B --> N[Threat Assessment Dashboard]
```

## Email Analysis Workflow

1. Upload an `.eml` email file.
2. Validate the file type, size, and email headers.
3. Parse the email and extract its contents.
4. Analyze sender identity and authentication.
5. Inspect URLs, domains, attachments, and IP addresses.
6. Calculate individual and overall risk scores.
7. Return a structured JSON response.
8. Display the threat assessment on the frontend.

## Project Structure

```text
MailSentinelAI/
├── backend/
│   ├── main.py
│   └── tests/
├── frontend/
│   ├── public/
│   ├── src/
│   │   └── App.jsx
│   ├── package.json
│   └── vite.config.js
├── requirements.txt
├── .python-version
├── .gitignore
└── README.md
```
