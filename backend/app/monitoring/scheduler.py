import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.assessment.scanner import run_website_assessment
from app.correlation.engine import run_correlation_for_website
from app.database.session import SessionLocal
from app.models.models import (
    Alert,
    Asset,
    MonitoringSchedule,
    Scan,
    ScanObservation,
    SecurityFinding,
    Website,
)

logger = logging.getLogger("darkwatch.monitoring")


def execute_and_persist_scan(
    db: Session,
    website: Website,
    user_id: int,
    categories: list[str],
) -> dict[str, Any]:
    """Execute a real security assessment, persist observations/findings, compare with previous scan, and trigger correlation."""
    previous_scan = (
        db.query(Scan)
        .filter(Scan.website_id == website.id, Scan.status == "completed")
        .order_by(Scan.completed_at.desc())
        .first()
    )
    previous_finding_keys = set()
    if previous_scan:
        previous_finding_keys = {f.finding_key for f in previous_scan.findings}

    existing_asset_values = {
        a.value for a in db.query(Asset).filter(Asset.website_id == website.id).all()
    }

    scan = Scan(
        website_id=website.id,
        user_id=user_id,
        status="running",
        categories=categories,
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        result = run_website_assessment(website.domain, categories)
    except Exception as exc:
        scan.status = "failed"
        scan.error_message = str(exc)
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        raise

    for obs in result["observations"]:
        db.add(
            ScanObservation(
                scan_id=scan.id,
                category=obs["category"],
                key=obs["key"],
                value=obs["value"],
            )
        )

    new_assets: list[str] = []
    for asset_data in result["assets"]:
        val = asset_data["value"]
        existing = (
            db.query(Asset)
            .filter(Asset.website_id == website.id, Asset.value == val)
            .first()
        )
        if existing:
            existing.last_seen_at = datetime.now(timezone.utc)
            if asset_data.get("resolved_ip"):
                existing.resolved_ip = asset_data["resolved_ip"]
        else:
            db.add(
                Asset(
                    website_id=website.id,
                    asset_type=asset_data["asset_type"],
                    value=val,
                    resolved_ip=asset_data.get("resolved_ip") or None,
                    source=asset_data.get("source", "discovery"),
                )
            )
            if val not in existing_asset_values:
                new_assets.append(val)

    new_findings: list[str] = []
    for fdata in result["findings"]:
        db.add(
            SecurityFinding(
                scan_id=scan.id,
                website_id=website.id,
                user_id=user_id,
                finding_key=fdata["finding_key"],
                title=fdata["title"],
                description=fdata["description"],
                severity=fdata["severity"],
                confidence=fdata["confidence"],
                evidence=fdata["evidence"],
                affected_asset=fdata["affected_asset"],
                why_it_matters=fdata["why_it_matters"],
                remediation=fdata["remediation"],
                example_config=fdata.get("example_config"),
                verification_steps=fdata.get("verification_steps"),
            )
        )
        if previous_scan and fdata["finding_key"] not in previous_finding_keys:
            new_findings.append(fdata["title"])

    scan.status = "completed"
    scan.security_score = result["security_score"]
    scan.overall_status = result["overall_status"]
    scan.summary = result["summary"]
    scan.completed_at = datetime.now(timezone.utc)

    website.last_score = result["security_score"]
    website.last_status = result["overall_status"]
    website.last_scanned_at = scan.completed_at

    # Compare with previous scan & create alerts for changes
    score_delta = None
    if previous_scan and previous_scan.security_score is not None:
        score_delta = result["security_score"] - previous_scan.security_score

    if new_findings:
        db.add(
            Alert(
                user_id=user_id,
                website_id=website.id,
                category="monitoring",
                severity="high",
                title=f"New Security Finding(s) on {website.domain}",
                message=f"Detected {len(new_findings)} new finding(s): {', '.join(new_findings[:3])}",
                evidence={"new_findings": new_findings, "scan_id": scan.id},
            )
        )

    if new_assets and previous_scan:
        db.add(
            Alert(
                user_id=user_id,
                website_id=website.id,
                category="monitoring",
                severity="info",
                title=f"New Asset(s) Discovered for {website.domain}",
                message=f"Discovered {len(new_assets)} new asset(s): {', '.join(new_assets[:5])}",
                evidence={"new_assets": new_assets},
            )
        )

    db.commit()
    db.refresh(scan)

    # Run correlation engine
    run_correlation_for_website(db, user_id, website)

    return {
        "scan": scan,
        "comparison": {
            "previous_scan_id": previous_scan.id if previous_scan else None,
            "score_delta": score_delta,
            "new_findings": new_findings,
            "new_assets": new_assets,
        },
    }


def run_due_monitoring_jobs(db: Session) -> int:
    """Run any enabled monitoring schedules whose next_run_at has passed."""
    now = datetime.now(timezone.utc)
    schedules = (
        db.query(MonitoringSchedule)
        .filter(MonitoringSchedule.enabled.is_(True))
        .all()
    )
    executed = 0
    for sched in schedules:
        next_run = sched.next_run_at
        if next_run and next_run.tzinfo is None:
            next_run = next_run.replace(tzinfo=timezone.utc)
        if next_run is not None and next_run > now:
            continue
        website = db.query(Website).filter(Website.id == sched.website_id).first()
        if not website:
            continue
        try:
            outcome = execute_and_persist_scan(
                db,
                website,
                sched.user_id,
                ["tls", "headers", "dns", "subdomains", "misconfig", "whois", "fingerprint", "uptime"],
            )
            sched.last_run_at = now
            sched.next_run_at = now + timedelta(hours=sched.interval_hours)
            sched.last_change_summary = outcome["comparison"]
            db.commit()
            executed += 1
        except Exception as exc:
            logger.warning("Scheduled scan failed for %s: %s", website.domain, exc)
    return executed


async def monitoring_background_loop(stop_event: asyncio.Event):
    """Lightweight in-process background scheduler (zero paid infrastructure)."""
    while not stop_event.is_set():
        try:
            db = SessionLocal()
            try:
                run_due_monitoring_jobs(db)
            finally:
                db.close()
        except Exception as exc:
            logger.error("Monitoring loop error: %s", exc)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=60.0)
        except asyncio.TimeoutError:
            pass
