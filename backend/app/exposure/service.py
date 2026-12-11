from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.models import ExposureRecord

settings = get_settings()

SYNTHETIC_EXPOSURE_FIXTURES = [
    {
        "breach_name": "Synthetic-SaaS-Leak-2024 (Offline Fixture)",
        "breach_date": "2024-03-15",
        "data_classes": ["Email addresses", "Usernames"],
        "details": "Synthetic offline fixture record for testing exposure workflows without network access.",
    }
]


def _check_xposedornot_email(db: Session, user_id: int, email: str, website_id: int | None) -> dict[str, Any]:
    """Free, keyless online breach lookup via XposedOrNot public API."""
    url = f"https://api.xposedornot.com/v1/check-email/{email}"
    try:
        with httpx.Client(timeout=8.0, headers={"User-Agent": "DarkWatch-ExposureMonitor/1.0"}) as client:
            resp = client.get(url)
            if resp.status_code == 404:
                return {
                    "query_type": "email",
                    "query_value": email,
                    "live_provider_configured": True,
                    "provider": "XposedOrNot (Free)",
                    "mode": "live_free",
                    "message": "No known breaches found for this email on XposedOrNot.",
                    "records": [],
                }
            if resp.status_code == 200:
                data = resp.json()
                if data.get("Error") == "Not found":
                    return {
                        "query_type": "email",
                        "query_value": email,
                        "live_provider_configured": True,
                        "provider": "XposedOrNot (Free)",
                        "mode": "live_free",
                        "message": "No known breaches found for this email on XposedOrNot.",
                        "records": [],
                    }
                breaches_nested = data.get("breaches", [])
                breach_names = breaches_nested[0] if breaches_nested and isinstance(breaches_nested[0], list) else breaches_nested
                records: list[ExposureRecord] = []
                for b_name in breach_names:
                    rec = ExposureRecord(
                        user_id=user_id,
                        website_id=website_id,
                        query_type="email",
                        query_value=email,
                        breach_name=str(b_name),
                        breach_date=None,
                        data_classes=["Email addresses"],
                        source="xposedornot_free",
                        verification_status="confirmed_provider_record",
                        is_synthetic=False,
                        details=f"Reported in public breach '{b_name}' via XposedOrNot.",
                    )
                    db.add(rec)
                    records.append(rec)
                db.commit()
                return {
                    "query_type": "email",
                    "query_value": email,
                    "live_provider_configured": True,
                    "provider": "XposedOrNot (Free)",
                    "mode": "live_free",
                    "message": f"Found {len(records)} breach record(s) via XposedOrNot.",
                    "records": [_serialize_exposure(r) for r in records],
                }
            return {
                "query_type": "email",
                "query_value": email,
                "live_provider_configured": True,
                "provider": "XposedOrNot (Free)",
                "mode": "error",
                "message": f"XposedOrNot returned HTTP {resp.status_code}.",
                "records": [],
            }
    except Exception as exc:
        return {
            "query_type": "email",
            "query_value": email,
            "live_provider_configured": True,
            "provider": "XposedOrNot (Free)",
            "mode": "error",
            "message": f"Online breach lookup failed: {exc}",
            "records": [],
        }


def _check_xposedornot_domain(db: Session, user_id: int, domain: str, website_id: int | None) -> dict[str, Any]:
    """Free online domain breach catalog lookup via XposedOrNot public breaches endpoint."""
    try:
        with httpx.Client(timeout=8.0, headers={"User-Agent": "DarkWatch-ExposureMonitor/1.0"}) as client:
            resp = client.get("https://api.xposedornot.com/v1/breaches")
            if resp.status_code == 200:
                exposed = resp.json().get("exposedBreaches", [])
                matches = [
                    b for b in exposed
                    if domain in (b.get("domain") or "").lower() or domain.split(".")[0] == (b.get("breachID") or "").lower()
                ]
                records: list[ExposureRecord] = []
                for b in matches[:15]:
                    rec = ExposureRecord(
                        user_id=user_id,
                        website_id=website_id,
                        query_type="domain",
                        query_value=domain,
                        breach_name=b.get("breachID", "Unknown"),
                        breach_date=b.get("breachedDate"),
                        data_classes=b.get("exposedData", []),
                        source="xposedornot_free",
                        verification_status="confirmed_provider_record",
                        is_synthetic=False,
                        details=b.get("exposureDescription"),
                    )
                    db.add(rec)
                    records.append(rec)
                db.commit()
                return {
                    "query_type": "domain",
                    "query_value": domain,
                    "live_provider_configured": True,
                    "provider": "XposedOrNot (Free)",
                    "mode": "live_free",
                    "message": (
                        f"Found {len(records)} public breach catalog match(es) for {domain}."
                        if records
                        else f"No public breach catalog entries matched {domain} on XposedOrNot."
                    ),
                    "records": [_serialize_exposure(r) for r in records],
                }
    except Exception as exc:
        return {
            "query_type": "domain",
            "query_value": domain,
            "live_provider_configured": True,
            "provider": "XposedOrNot (Free)",
            "mode": "error",
            "message": f"Online domain exposure lookup failed: {exc}",
            "records": [],
        }
    return {
        "query_type": "domain",
        "query_value": domain,
        "live_provider_configured": True,
        "provider": "XposedOrNot (Free)",
        "mode": "live_free",
        "message": f"No public breach entries matched {domain}.",
        "records": [],
    }


def check_exposure(
    db: Session,
    user_id: int,
    query_type: str,
    query_value: str,
    use_synthetic_fixture: bool = False,
    website_id: int | None = None,
) -> dict[str, Any]:
    cleaned = query_value.strip().lower()
    records: list[ExposureRecord] = []

    if use_synthetic_fixture:
        for fix in SYNTHETIC_EXPOSURE_FIXTURES:
            rec = ExposureRecord(
                user_id=user_id,
                website_id=website_id,
                query_type=query_type,
                query_value=cleaned,
                breach_name=fix["breach_name"],
                breach_date=fix["breach_date"],
                data_classes=fix["data_classes"],
                source="synthetic_offline_fixture",
                verification_status="synthetic_test_record",
                is_synthetic=True,
                details=fix["details"],
            )
            db.add(rec)
            records.append(rec)
        db.commit()
        return {
            "query_type": query_type,
            "query_value": cleaned,
            "live_provider_configured": True,
            "mode": "synthetic_fixture",
            "message": "Synthetic offline test fixture records generated for verification.",
            "records": [_serialize_exposure(r) for r in records],
        }

    # If optional HIBP API key is configured, use HIBP for email; otherwise use free XposedOrNot online API
    if settings.HIBP_API_KEY and query_type == "email":
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{cleaned}?truncateResponse=false"
        headers = {"hibp-api-key": settings.HIBP_API_KEY, "user-agent": "DarkWatch-ExposureMonitor/1.0"}
        try:
            with httpx.Client(timeout=8.0) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code == 404:
                    return {
                        "query_type": query_type,
                        "query_value": cleaned,
                        "live_provider_configured": True,
                        "provider": "Have I Been Pwned",
                        "mode": "live",
                        "message": "No known breaches found for this email in Have I Been Pwned.",
                        "records": [],
                    }
                if resp.status_code == 200:
                    for b in resp.json():
                        rec = ExposureRecord(
                            user_id=user_id,
                            website_id=website_id,
                            query_type=query_type,
                            query_value=cleaned,
                            breach_name=b.get("Name", "Unknown Breach"),
                            breach_date=b.get("BreachDate"),
                            data_classes=b.get("DataClasses", []),
                            source="haveibeenpwned",
                            verification_status="confirmed_provider_record" if b.get("IsVerified") else "unverified_association",
                            is_synthetic=False,
                            details=b.get("Description"),
                        )
                        db.add(rec)
                        records.append(rec)
                    db.commit()
                    return {
                        "query_type": query_type,
                        "query_value": cleaned,
                        "live_provider_configured": True,
                        "provider": "Have I Been Pwned",
                        "mode": "live",
                        "message": f"Found {len(records)} breach record(s) from Have I Been Pwned.",
                        "records": [_serialize_exposure(r) for r in records],
                    }
        except Exception:
            pass

    if query_type == "email":
        return _check_xposedornot_email(db, user_id, cleaned, website_id)
    return _check_xposedornot_domain(db, user_id, cleaned, website_id)


def _serialize_exposure(r: ExposureRecord) -> dict[str, Any]:
    return {
        "id": r.id,
        "query_type": r.query_type,
        "query_value": r.query_value,
        "breach_name": r.breach_name,
        "breach_date": r.breach_date,
        "data_classes": r.data_classes or [],
        "source": r.source,
        "verification_status": r.verification_status,
        "is_synthetic": r.is_synthetic,
        "details": r.details,
        "checked_at": r.checked_at.isoformat() if r.checked_at else None,
    }
