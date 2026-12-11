# DarkWatch

**Scan. Monitor. Protect.**

DarkWatch is a full-stack cybersecurity platform for website security assessments, digital exposure monitoring, public threat intelligence correlation, and continuous monitoring — built with **React + TypeScript + Tailwind CSS** and **Python + FastAPI + SQLAlchemy**.

---

## Features

- **Authentication & Recovery Keys**
  - Argon2id password hashing and JWT session management (`Remember me` support).
  - Generates **10 one-time recovery keys** upon registration with copy and `.txt` download options for password recovery.
- **Website Security Scanner**
  - **SSL/TLS & HTTPS**: Certificate validity, expiration countdown, hostname verification, TLS version, and HTTP-to-HTTPS redirect checks.
  - **Security Headers**: HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
  - **DNS & Subdomains**: `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `CAA`, SPF, DMARC, and Certificate Transparency (`crt.sh`) subdomain discovery.
  - **Misconfigurations**: Server banner disclosure, cookie security flags (`HttpOnly`, `Secure`, `SameSite`), permissive CORS, mixed content references, `/.well-known/security.txt`, and exposed sensitive files (`/.git/HEAD`, `/.env`).
  - **WHOIS / RDAP & Fingerprinting**: Domain expiration, registrar transfer lock status (`rdap.org`), CMS/JS library fingerprinting with CVE mapping, and HTTP status / TTFB latency tracking.
  - **SSRF & Scope Protection**: Blocks localhost, private, loopback, link-local, and reserved IPs, protects against DNS rebinding, and restricts to standard HTTP/HTTPS ports.
- **Threat Intelligence & Correlation**
  - Integrates public feeds from **URLhaus**, **ThreatFox**, **Feodo Tracker**, **CISA KEV**, and **NIST NVD** (plus offline demo fixtures).
  - Correlates discovered assets, scan findings, and threat indicators with separate severity and confidence scores.
- **Digital Exposure & Activity Log Monitoring**
  - Free online email and domain breach lookup via **XposedOrNot** (with optional HIBP API key support and synthetic offline fixtures).
  - Nginx/Apache access log analyzer for brute-force login attempts, request spikes, and suspicious paths.
- **Continuous Monitoring & Reports**
  - Configurable monitoring intervals, scan-to-scan comparison, alerts, and downloadable **CSV** / **JSON** reports.
- **Dual Themes**
  - Full **Dark** and **Light** themes persisted across sessions.

---

## Tech Stack

- **Frontend**: React 18, TypeScript, Tailwind CSS, React Router, Recharts, Lucide React, Vite
- **Backend**: Python 3.11+, FastAPI, Pydantic, SQLAlchemy, Argon2-cffi, PyJWT, HTTPX, dnspython
- **Database**: SQLite (configured for easy PostgreSQL migration via `DATABASE_URL`)
- **Testing**: Pytest

---

## Project Structure

```text
DarkWatch/
├── backend/
│   ├── app/
│   │   ├── api/            # REST API endpoints
│   │   ├── assessment/     # Website security scanner & scoring
│   │   ├── auth/           # Argon2id auth, JWT & recovery keys
│   │   ├── correlation/    # Threat correlation engine
│   │   ├── database/       # SQLAlchemy session & init
│   │   ├── discovery/      # SSRF guard, DNS & CT discovery
│   │   ├── exposure/       # XposedOrNot / HIBP exposure checks
│   │   ├── intelligence/   # Public threat feed sync & lookup
│   │   ├── models/         # Database models
│   │   └── monitoring/     # Access log analyzer & scheduler
│   ├── tests/              # Automated Pytest suite
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── context/
│   │   ├── layouts/
│   │   ├── pages/
│   │   ├── services/
│   │   └── styles/
│   └── package.json
├── LICENSE
└── README.md
```

---

## Local Setup

### 1. Backend
```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

### 3. Run Tests
```bash
backend\.venv\Scripts\pytest backend\tests\test_darkwatch.py -v
```

---

## Author

**Sanmathi CK**
