import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.security import check_rate_limit, generate_secure_token, get_current_user, record_audit_log
from app.config import get_settings
from app.correlation.engine import run_correlation_for_website
from app.database.session import get_db
from app.discovery.ssrf_guard import SSRFBlockedError, normalize_domain
from app.discovery.verifier import verify_domain_ownership
from app.exposure.service import _serialize_exposure, check_exposure
from app.intelligence.feeds import (
    load_offline_demo_indicators,
    lookup_indicator,
    sync_public_threat_feeds,
)
from app.models.models import (
    Alert,
    Asset,
    Correlation,
    DomainVerification,
    ExposureRecord,
    Investigation,
    MonitoringSchedule,
    Scan,
    SecurityFinding,
    ThreatIndicator,
    User,
    UserPreference,
    Website,
)
from app.monitoring.logs import analyze_access_logs
from app.monitoring.scheduler import execute_and_persist_scan

router = APIRouter(prefix="/api", tags=["Platform"])
settings = get_settings()


# ---------- Schemas ----------
class WebsiteCreateRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    display_name: Optional[str] = Field(default=None, max_length=255)


class WebsiteVerifyRequest(BaseModel):
    method: str = Field(pattern="^(dns_txt|html_file)$")


class ScanCreateRequest(BaseModel):
    website_id: int
    categories: list[str] = Field(default=["tls", "headers", "dns", "subdomains", "misconfig", "whois", "fingerprint", "uptime"])


class FindingUpdateRequest(BaseModel):
    status: str = Field(pattern="^(open|resolved|accepted)$")


class ExposureCheckRequest(BaseModel):
    query_type: str = Field(pattern="^(email|domain)$")
    query_value: str = Field(min_length=3, max_length=255)
    use_synthetic_fixture: bool = False
    website_id: Optional[int] = None


class LogAnalyzeRequest(BaseModel):
    log_text: str = Field(min_length=5, max_length=500000)
    website_id: Optional[int] = None


class MonitoringScheduleUpdate(BaseModel):
    enabled: bool = True
    interval_hours: int = Field(default=24, ge=1, le=720)


class SettingsUpdateRequest(BaseModel):
    theme: Optional[str] = Field(default=None, pattern="^(dark|light)$")
    email_alerts: Optional[bool] = None
    weekly_digest: Optional[bool] = None
    default_monitoring_interval_hours: Optional[int] = Field(default=None, ge=1, le=720)


# ---------- Helpers ----------
def _get_user_website(db: Session, user_id: int, website_id: int) -> Website:
    site = db.query(Website).filter(Website.id == website_id, Website.user_id == user_id).first()
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    return site


def _serialize_website(w: Website) -> dict:
    return {
        "id": w.id,
        "domain": w.domain,
        "display_name": w.display_name or w.domain,
        "url": w.url,
        "is_verified": w.is_verified,
        "verification_method": w.verification_method,
        "verification_token": w.verification_token,
        "verified_at": w.verified_at.isoformat() if w.verified_at else None,
        "last_score": w.last_score,
        "last_status": w.last_status,
        "last_scanned_at": w.last_scanned_at.isoformat() if w.last_scanned_at else None,
        "created_at": w.created_at.isoformat() if w.created_at else None,
    }


def _serialize_finding(f: SecurityFinding) -> dict:
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "website_id": f.website_id,
        "finding_key": f.finding_key,
        "title": f.title,
        "description": f.description,
        "severity": f.severity,
        "confidence": f.confidence,
        "evidence": f.evidence,
        "affected_asset": f.affected_asset,
        "why_it_matters": f.why_it_matters,
        "remediation": f.remediation,
        "example_config": f.example_config,
        "verification_steps": f.verification_steps,
        "status": f.status,
        "detected_at": f.detected_at.isoformat() if f.detected_at else None,
    }


def _serialize_scan(s: Scan, include_details: bool = False) -> dict:
    data = {
        "id": s.id,
        "website_id": s.website_id,
        "domain": s.website.domain if s.website else None,
        "status": s.status,
        "categories": s.categories or [],
        "security_score": s.security_score,
        "overall_status": s.overall_status,
        "summary": s.summary or {},
        "error_message": s.error_message,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
    }
    if include_details:
        data["findings"] = [_serialize_finding(f) for f in s.findings]
        data["observations"] = [
            {
                "id": o.id,
                "category": o.category,
                "key": o.key,
                "value": o.value,
                "observed_at": o.observed_at.isoformat() if o.observed_at else None,
            }
            for o in s.observations
        ]
    return data


# ---------- Dashboard ----------
@router.get("/dashboard")
def get_dashboard(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    websites = db.query(Website).filter(Website.user_id == current_user.id).all()
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id, Scan.status == "completed")
        .order_by(Scan.completed_at.asc())
        .all()
    )
    open_findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.user_id == current_user.id, SecurityFinding.status == "open")
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.user_id == current_user.id)
        .order_by(Alert.created_at.desc())
        .limit(8)
        .all()
    )
    correlations = (
        db.query(Correlation)
        .filter(Correlation.user_id == current_user.id, Correlation.status == "open")
        .all()
    )

    scores = [w.last_score for w in websites if w.last_score is not None]
    avg_score = round(sum(scores) / len(scores)) if scores else None
    crit_high = sum(1 for f in open_findings if f.severity in {"critical", "high"})

    # Real trend data from completed scans
    trends = [
        {
            "date": s.completed_at.strftime("%b %d") if s.completed_at else "",
            "score": s.security_score or 0,
            "domain": s.website.domain if s.website else "",
        }
        for s in scans[-15:]
    ]

    recent_activity = []
    for s in reversed(scans[-5:]):
        recent_activity.append({
            "id": f"scan-{s.id}",
            "type": "scan",
            "title": f"Scan completed for {s.website.domain if s.website else 'website'}",
            "status": s.overall_status or "Completed",
            "timestamp": s.completed_at.isoformat() if s.completed_at else s.started_at.isoformat(),
        })
    for a in alerts[:5]:
        recent_activity.append({
            "id": f"alert-{a.id}",
            "type": a.category,
            "title": a.title,
            "status": a.severity,
            "timestamp": a.created_at.isoformat() if a.created_at else None,
        })
    recent_activity.sort(key=lambda x: x["timestamp"] or "", reverse=True)

    return {
        "metrics": {
            "total_websites": len(websites),
            "verified_websites": sum(1 for w in websites if w.is_verified),
            "completed_scans": len(scans),
            "open_findings": len(open_findings),
            "critical_high_findings": crit_high,
            "active_threats": len(correlations),
            "avg_security_score": avg_score,
        },
        "trends": trends,
        "recent_activity": recent_activity[:8],
        "recent_alerts": [
            {
                "id": a.id,
                "category": a.category,
                "severity": a.severity,
                "title": a.title,
                "message": a.message,
                "is_read": a.is_read,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in alerts
        ],
        "websites": [_serialize_website(w) for w in websites],
    }


# ---------- Websites & Verification ----------
@router.get("/websites")
def list_websites(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sites = db.query(Website).filter(Website.user_id == current_user.id).order_by(Website.created_at.desc()).all()
    return {"websites": [_serialize_website(w) for w in sites]}


@router.post("/websites", status_code=status.HTTP_201_CREATED)
def register_website(
    payload: WebsiteCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        domain = normalize_domain(payload.domain)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    existing = db.query(Website).filter(Website.user_id == current_user.id, Website.domain == domain).first()
    if existing:
        return {"website": _serialize_website(existing), "already_registered": True}

    token = generate_secure_token("dw_")
    site = Website(
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        domain=domain,
        display_name=(payload.display_name or domain).strip(),
        url=f"https://{domain}",
        verification_token=token,
        is_verified=True,
        verification_method="direct",
        verified_at=datetime.now(timezone.utc),
    )
    db.add(site)
    db.flush()

    db.add(
        MonitoringSchedule(
            website_id=site.id,
            user_id=current_user.id,
            enabled=True,
            interval_hours=24,
            next_run_at=datetime.now(timezone.utc) + timedelta(hours=24),
        )
    )
    db.commit()
    db.refresh(site)
    record_audit_log(db, "website.register", user_id=current_user.id, resource_type="website", resource_id=site.id, request=request)
    return {"website": _serialize_website(site), "already_registered": False}


@router.post("/websites/{website_id}/verify")
def verify_website(
    website_id: int,
    payload: WebsiteVerifyRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    site = _get_user_website(db, current_user.id, website_id)
    ok, details = verify_domain_ownership(site.domain, site.verification_token, payload.method)

    ver_record = DomainVerification(
        website_id=site.id,
        method=payload.method,
        token=site.verification_token,
        status="verified" if ok else "failed",
        details=details,
    )
    db.add(ver_record)

    if ok:
        site.is_verified = True
        site.verification_method = payload.method
        site.verified_at = datetime.now(timezone.utc)
        record_audit_log(db, "website.verified", user_id=current_user.id, resource_type="website", resource_id=site.id, request=request)

    db.commit()
    db.refresh(site)
    if not ok:
        raise HTTPException(status_code=400, detail=details)
    return {"verified": True, "details": details, "website": _serialize_website(site)}


@router.delete("/websites/{website_id}")
def delete_website(
    website_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    site = _get_user_website(db, current_user.id, website_id)
    db.delete(site)
    db.commit()
    record_audit_log(db, "website.delete", user_id=current_user.id, resource_type="website", resource_id=website_id, request=request)
    return {"deleted": True}


# ---------- Scans & Findings ----------
@router.post("/scans", status_code=status.HTTP_201_CREATED)
def start_scan(
    payload: ScanCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    check_rate_limit(f"scan:{current_user.id}", limit=20)
    site = _get_user_website(db, current_user.id, payload.website_id)

    allowed_cats = {"tls", "headers", "dns", "subdomains", "misconfig", "whois", "fingerprint", "uptime"}
    categories = [c for c in payload.categories if c in allowed_cats] or list(allowed_cats)

    try:
        outcome = execute_and_persist_scan(db, site, current_user.id, categories)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}")

    record_audit_log(db, "scan.completed", user_id=current_user.id, resource_type="scan", resource_id=outcome["scan"].id, request=request)
    return {
        "scan": _serialize_scan(outcome["scan"], include_details=True),
        "comparison": outcome["comparison"],
    }


@router.get("/scans")
def list_scans(
    website_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Scan).filter(Scan.user_id == current_user.id)
    if website_id is not None:
        q = q.filter(Scan.website_id == website_id)
    scans = q.order_by(Scan.started_at.desc()).limit(50).all()
    return {"scans": [_serialize_scan(s, include_details=False) for s in scans]}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"scan": _serialize_scan(scan, include_details=True)}


@router.get("/scans/{scan_id}/export")
def export_scan(
    scan_id: int,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    serialized = _serialize_scan(scan, include_details=True)

    if format == "json":
        return Response(
            content=json.dumps(serialized, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="darkwatch-scan-{scan.id}.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Title", "Severity", "Confidence", "Status", "Affected Asset", "Evidence", "Remediation", "Detected At"])
    for f in serialized["findings"]:
        writer.writerow([
            f["id"],
            f["title"],
            f["severity"],
            f["confidence"],
            f["status"],
            f["affected_asset"],
            f["evidence"],
            f["remediation"],
            f["detected_at"],
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="darkwatch-scan-{scan.id}.csv"'},
    )


@router.patch("/findings/{finding_id}")
def update_finding_status(
    finding_id: int,
    payload: FindingUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id, SecurityFinding.user_id == current_user.id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    finding.status = payload.status
    db.commit()
    return {"finding": _serialize_finding(finding)}


# ---------- Threat Intelligence ----------
@router.post("/threat-intel/sync")
def sync_threat_intel(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    result = sync_public_threat_feeds(db)
    # Re-run correlation across user's verified websites
    sites = db.query(Website).filter(Website.user_id == current_user.id, Website.is_verified.is_(True)).all()
    for s in sites:
        run_correlation_for_website(db, current_user.id, s)
    return result


@router.post("/threat-intel/demo-fixtures")
def load_demo_fixtures(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    added = load_offline_demo_indicators(db)
    return {"added": added, "note": "Loaded clearly labeled offline demo fixtures for testing."}


@router.get("/threat-intel/lookup")
def threat_intel_lookup(
    query: str = Query(min_length=2, max_length=255),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return lookup_indicator(db, query, current_user.id)


@router.get("/threat-intel/indicators")
def list_indicators(
    limit: int = Query(default=40, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items = db.query(ThreatIndicator).order_by(ThreatIndicator.last_seen_at.desc()).limit(limit).all()
    return {
        "indicators": [
            {
                "id": i.id,
                "indicator_type": i.indicator_type,
                "indicator_value": i.indicator_value,
                "source": i.source,
                "threat_type": i.threat_type,
                "malware_family": i.malware_family,
                "confidence": i.confidence,
                "severity": i.severity,
                "last_seen_at": i.last_seen_at.isoformat() if i.last_seen_at else None,
            }
            for i in items
        ]
    }


# ---------- Digital Exposure ----------
@router.post("/exposure/check")
def run_exposure_check(
    payload: ExposureCheckRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return check_exposure(
        db=db,
        user_id=current_user.id,
        query_type=payload.query_type,
        query_value=payload.query_value,
        use_synthetic_fixture=payload.use_synthetic_fixture,
        website_id=payload.website_id,
    )


@router.get("/exposure/history")
def exposure_history(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    items = (
        db.query(ExposureRecord)
        .filter(ExposureRecord.user_id == current_user.id)
        .order_by(ExposureRecord.checked_at.desc())
        .limit(50)
        .all()
    )
    return {
        "live_provider_configured": bool(settings.HIBP_API_KEY),
        "records": [_serialize_exposure(r) for r in items],
    }


# ---------- Activity Log Monitoring ----------
@router.post("/logs/analyze")
def analyze_logs(
    payload: LogAnalyzeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.website_id is not None:
        _get_user_website(db, current_user.id, payload.website_id)
    return analyze_access_logs(db, current_user.id, payload.log_text, payload.website_id)


# ---------- Continuous Monitoring ----------
@router.get("/monitoring/schedules")
def list_monitoring_schedules(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sites = db.query(Website).filter(Website.user_id == current_user.id).all()
    out = []
    for s in sites:
        sched = s.monitoring_schedule
        out.append({
            "website": _serialize_website(s),
            "schedule": {
                "enabled": sched.enabled if sched else False,
                "interval_hours": sched.interval_hours if sched else 24,
                "last_run_at": sched.last_run_at.isoformat() if sched and sched.last_run_at else None,
                "next_run_at": sched.next_run_at.isoformat() if sched and sched.next_run_at else None,
                "last_change_summary": sched.last_change_summary if sched else {},
            },
            "assets_count": db.query(Asset).filter(Asset.website_id == s.id).count(),
            "alerts_count": db.query(Alert).filter(Alert.website_id == s.id, Alert.is_read.is_(False)).count(),
        })
    return {"items": out}


@router.post("/monitoring/schedules/{website_id}")
def update_monitoring_schedule(
    website_id: int,
    payload: MonitoringScheduleUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    site = _get_user_website(db, current_user.id, website_id)
    sched = db.query(MonitoringSchedule).filter(MonitoringSchedule.website_id == site.id).first()
    if not sched:
        sched = MonitoringSchedule(website_id=site.id, user_id=current_user.id)
        db.add(sched)
    sched.enabled = payload.enabled
    sched.interval_hours = payload.interval_hours
    sched.next_run_at = datetime.now(timezone.utc) + timedelta(hours=payload.interval_hours)
    db.commit()
    return {"enabled": sched.enabled, "interval_hours": sched.interval_hours}


@router.post("/monitoring/run-now/{website_id}")
def run_monitoring_now(
    website_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    site = _get_user_website(db, current_user.id, website_id)
    outcome = execute_and_persist_scan(db, site, current_user.id, ["tls", "headers", "dns", "subdomains", "misconfig"])
    sched = db.query(MonitoringSchedule).filter(MonitoringSchedule.website_id == site.id).first()
    if sched:
        sched.last_run_at = datetime.now(timezone.utc)
        sched.next_run_at = datetime.now(timezone.utc) + timedelta(hours=sched.interval_hours)
        sched.last_change_summary = outcome["comparison"]
        db.commit()
    return {"scan": _serialize_scan(outcome["scan"], include_details=True), "comparison": outcome["comparison"]}


# ---------- Correlations, Alerts & Reports ----------
@router.get("/correlations")
def list_correlations(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    corrs = db.query(Correlation).filter(Correlation.user_id == current_user.id).order_by(Correlation.risk_score.desc()).all()
    invs = db.query(Investigation).filter(Investigation.user_id == current_user.id).order_by(Investigation.created_at.desc()).all()
    return {
        "correlations": [
            {
                "id": c.id,
                "website_id": c.website_id,
                "title": c.title,
                "summary": c.summary,
                "severity": c.severity,
                "confidence": c.confidence,
                "risk_score": c.risk_score,
                "evidence_items": c.evidence_items or [],
                "sources": c.sources or [],
                "status": c.status,
                "updated_at": c.updated_at.isoformat() if c.updated_at else None,
            }
            for c in corrs
        ],
        "investigations": [
            {
                "id": i.id,
                "title": i.title,
                "status": i.status,
                "priority": i.priority,
                "notes": i.notes,
                "created_at": i.created_at.isoformat() if i.created_at else None,
            }
            for i in invs
        ],
    }


@router.get("/alerts")
def list_alerts(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    alerts = db.query(Alert).filter(Alert.user_id == current_user.id).order_by(Alert.created_at.desc()).limit(50).all()
    return {
        "alerts": [
            {
                "id": a.id,
                "website_id": a.website_id,
                "category": a.category,
                "severity": a.severity,
                "title": a.title,
                "message": a.message,
                "evidence": a.evidence or {},
                "is_read": a.is_read,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in alerts
        ]
    }


@router.post("/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.user_id == current_user.id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    alert.is_read = True
    db.commit()
    return {"is_read": True}


@router.get("/reports/overview")
def reports_overview(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scans = db.query(Scan).filter(Scan.user_id == current_user.id).order_by(Scan.started_at.desc()).limit(30).all()
    exposures = db.query(ExposureRecord).filter(ExposureRecord.user_id == current_user.id).order_by(ExposureRecord.checked_at.desc()).limit(30).all()
    corrs = db.query(Correlation).filter(Correlation.user_id == current_user.id).order_by(Correlation.updated_at.desc()).limit(30).all()
    return {
        "scans": [_serialize_scan(s) for s in scans],
        "exposures": [_serialize_exposure(e) for e in exposures],
        "correlations": [
            {
                "id": c.id,
                "title": c.title,
                "severity": c.severity,
                "confidence": c.confidence,
                "risk_score": c.risk_score,
                "updated_at": c.updated_at.isoformat() if c.updated_at else None,
            }
            for c in corrs
        ],
    }


@router.get("/reports/export")
def export_all_reports(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    findings = db.query(SecurityFinding).filter(SecurityFinding.user_id == current_user.id).order_by(SecurityFinding.detected_at.desc()).all()
    if format == "json":
        payload = {"exported_at": datetime.now(timezone.utc).isoformat(), "findings": [_serialize_finding(f) for f in findings]}
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="darkwatch-report.json"'},
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Title", "Severity", "Status", "Affected Asset", "Evidence", "Remediation", "Detected At"])
    for f in findings:
        writer.writerow([f.id, f.title, f.severity, f.status, f.affected_asset, f.evidence, f.remediation, f.detected_at.isoformat() if f.detected_at else ""])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="darkwatch-report.csv"'},
    )


# ---------- Settings ----------
@router.get("/settings")
def get_user_settings(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    prefs = current_user.preferences
    if not prefs:
        prefs = UserPreference(user_id=current_user.id, theme="dark")
        db.add(prefs)
        db.commit()
        db.refresh(prefs)
    return {
        "preferences": {
            "theme": prefs.theme,
            "email_alerts": prefs.email_alerts,
            "weekly_digest": prefs.weekly_digest,
            "default_monitoring_interval_hours": prefs.default_monitoring_interval_hours,
        },
        "integrations": {
            "hibp_configured": bool(settings.HIBP_API_KEY),
            "nvd_api_key_configured": bool(settings.NVD_API_KEY),
            "public_feeds": ["URLhaus", "ThreatFox", "Feodo Tracker", "CISA KEV", "NIST NVD"],
        },
    }


@router.patch("/settings")
def update_user_settings(
    payload: SettingsUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    prefs = current_user.preferences
    if not prefs:
        prefs = UserPreference(user_id=current_user.id, theme="dark")
        db.add(prefs)
    if payload.theme is not None:
        prefs.theme = payload.theme
    if payload.email_alerts is not None:
        prefs.email_alerts = payload.email_alerts
    if payload.weekly_digest is not None:
        prefs.weekly_digest = payload.weekly_digest
    if payload.default_monitoring_interval_hours is not None:
        prefs.default_monitoring_interval_hours = payload.default_monitoring_interval_hours
    db.commit()
    db.refresh(prefs)
    return {
        "preferences": {
            "theme": prefs.theme,
            "email_alerts": prefs.email_alerts,
            "weekly_digest": prefs.weekly_digest,
            "default_monitoring_interval_hours": prefs.default_monitoring_interval_hours,
        }
    }
