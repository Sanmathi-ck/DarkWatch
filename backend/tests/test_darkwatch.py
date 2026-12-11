import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

# Ensure backend root is on sys.path and use isolated test SQLite DB
BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))
os.environ["DATABASE_URL"] = "sqlite:///./test_darkwatch.db"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest"

from app.database.session import Base, engine  # noqa: E402
from app.discovery.ssrf_guard import SSRFBlockedError, normalize_domain, resolve_and_validate_host, validate_http_url  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def clean_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


client = TestClient(app)


def _register_and_login(email: str = "alice@example.com", name: str = "Alice Security") -> str:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": name,
            "email": email,
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
            "accepted_terms": True,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["access_token"]


def test_auth_lifecycle_and_password_reset():
    # Weak password rejected
    bad = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob",
            "email": "bob@example.com",
            "password": "weak",
            "confirm_password": "weak",
            "accepted_terms": True,
        },
    )
    assert bad.status_code == 422

    token = _register_and_login()
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "alice@example.com"

    # Register another user and verify 10 recovery keys + password reset with recovery key
    reg_rec = client.post(
        "/api/auth/register",
        json={
            "full_name": "Rec User",
            "email": "rec@example.com",
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
            "accepted_terms": True,
        },
    )
    assert reg_rec.status_code == 201
    keys = reg_rec.json()["recovery_keys"]
    assert len(keys) == 10

    reset = client.post(
        "/api/auth/reset-with-recovery-key",
        json={"email": "rec@example.com", "recovery_key": keys[0], "new_password": "NewStrongPassword456"},
    )
    assert reset.status_code == 200

    # Same recovery key cannot be reused
    reuse = client.post(
        "/api/auth/reset-with-recovery-key",
        json={"email": "rec@example.com", "recovery_key": keys[0], "new_password": "AnotherPassword789"},
    )
    assert reuse.status_code == 400

    login = client.post("/api/auth/login", json={"email": "rec@example.com", "password": "NewStrongPassword456"})
    assert login.status_code == 200


def test_ssrf_and_domain_validation():
    for blocked in ["localhost", "127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.50"]:
        with pytest.raises(SSRFBlockedError):
            normalize_domain(blocked)

    with pytest.raises(SSRFBlockedError):
        validate_http_url("https://example.com:8443/test")

    # DNS rebinding simulation: domain resolves to private IP
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.0.5", 0))]):
        with pytest.raises(SSRFBlockedError):
            resolve_and_validate_host("rebind.example.com")


def test_website_verification_isolation_and_scan():
    token_a = _register_and_login("usera@example.com", "User A")
    token_b = _register_and_login("userb@example.com", "User B")

    reg = client.post(
        "/api/websites",
        json={"domain": "example.com"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert reg.status_code == 201
    site = reg.json()["website"]
    assert site["is_verified"] is True

    # User B cannot access User A's website
    scan_b = client.post(
        "/api/scans",
        json={"website_id": site["id"]},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert scan_b.status_code == 404

    # Mock real assessment result for offline test determinism
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.url = "https://example.com/"
    mock_resp.headers = {"Server": "nginx/1.24.0"}
    mock_resp.is_redirect = False
    mock_resp.text = "<html>ok</html>"

    with (
        patch("app.assessment.scanner.resolve_and_validate_host", return_value=["93.184.216.34"]),
        patch("app.assessment.scanner.inspect_tls_certificate", return_value={
            "https_available": True,
            "valid_cert": True,
            "hostname_valid": True,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "issuer": "DigiCert",
            "subject": "example.com",
            "expires_at": "2027-01-01T00:00:00+00:00",
            "days_until_expiry": 180,
            "error": None,
        }),
        patch("app.assessment.scanner._safe_http_get", return_value=(mock_resp, ["200 https://example.com/"], None)),
        patch("app.assessment.scanner.collect_dns_records", return_value={"A": ["93.184.216.34"], "TXT": [], "DMARC": []}),
        patch("app.assessment.scanner.discover_ct_subdomains", return_value=["www.example.com", "api.example.com"]),
    ):
        scan_resp = client.post(
            "/api/scans",
            json={"website_id": site["id"], "categories": ["tls", "headers", "dns", "subdomains", "misconfig"]},
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert scan_resp.status_code == 201
        scan_data = scan_resp.json()["scan"]
        assert scan_data["status"] == "completed"
        assert 0 <= scan_data["security_score"] <= 100
        assert len(scan_data["findings"]) > 0

        # Export CSV and JSON
        exp_json = client.get(f"/api/scans/{scan_data['id']}/export?format=json", headers={"Authorization": f"Bearer {token_a}"})
        assert exp_json.status_code == 200
        exp_csv = client.get(f"/api/scans/{scan_data['id']}/export?format=csv", headers={"Authorization": f"Bearer {token_a}"})
        assert exp_csv.status_code == 200
        assert "Title" in exp_csv.text


def test_threat_intel_exposure_and_log_analysis():
    token = _register_and_login()
    headers = {"Authorization": f"Bearer {token}"}

    # Load offline fixtures & lookup
    fix = client.post("/api/threat-intel/demo-fixtures", headers=headers)
    assert fix.status_code == 200
    assert fix.json()["added"] == 3

    lookup_hit = client.get("/api/threat-intel/lookup?query=198.51.100.42", headers=headers)
    assert lookup_hit.status_code == 200
    assert lookup_hit.json()["threats_found"] is True
    assert lookup_hit.json()["match_classification"] == "confirmed_indicator_match"

    lookup_clean = client.get("/api/threat-intel/lookup?query=clean-domain.example", headers=headers)
    assert lookup_clean.status_code == 200
    assert lookup_clean.json()["threats_found"] is False

    # Free online exposure check via XposedOrNot (mocked for offline test determinism)
    mock_xon = MagicMock()
    mock_xon.status_code = 404
    with patch("httpx.Client.get", return_value=mock_xon):
        exp_live = client.post(
            "/api/exposure/check",
            json={"query_type": "email", "query_value": "test@example.com", "use_synthetic_fixture": False},
            headers=headers,
        )
        assert exp_live.status_code == 200
        assert exp_live.json()["mode"] == "live_free"

    # Synthetic fixture works offline
    exp_syn = client.post(
        "/api/exposure/check",
        json={"query_type": "email", "query_value": "test@example.com", "use_synthetic_fixture": True},
        headers=headers,
    )
    assert exp_syn.status_code == 200
    assert len(exp_syn.json()["records"]) == 1

    # Log analysis detects brute force and suspicious paths
    sample_logs = "\n".join([
        '203.0.113.10 - - [10/Dec/2026:12:00:01 +0000] "POST /wp-login.php HTTP/1.1" 401 512',
        '203.0.113.10 - - [10/Dec/2026:12:00:02 +0000] "POST /wp-login.php HTTP/1.1" 401 512',
        '203.0.113.10 - - [10/Dec/2026:12:00:03 +0000] "POST /wp-login.php HTTP/1.1" 401 512',
        '203.0.113.10 - - [10/Dec/2026:12:00:04 +0000] "POST /wp-login.php HTTP/1.1" 401 512',
        '203.0.113.10 - - [10/Dec/2026:12:00:05 +0000] "POST /wp-login.php HTTP/1.1" 401 512',
        '198.51.100.22 - - [10/Dec/2026:12:01:00 +0000] "GET /.env HTTP/1.1" 404 128',
    ])
    log_resp = client.post("/api/logs/analyze", json={"log_text": sample_logs}, headers=headers)
    assert log_resp.status_code == 200
    data = log_resp.json()
    assert data["parsed_requests"] == 6
    assert len(data["alerts_generated"]) >= 2
