from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.models import (
    Alert,
    Asset,
    Correlation,
    ExposureRecord,
    Investigation,
    SecurityFinding,
    ThreatIndicator,
    Website,
)


def run_correlation_for_website(db: Session, user_id: int, website: Website) -> list[Correlation]:
    """Correlate assets, scan findings, threat indicators, and exposure records without overclaiming compromise."""
    assets = db.query(Asset).filter(Asset.website_id == website.id).all()
    findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.website_id == website.id, SecurityFinding.status == "open")
        .all()
    )
    exposures = (
        db.query(ExposureRecord)
        .filter(ExposureRecord.user_id == user_id, ExposureRecord.query_value == website.domain)
        .all()
    )

    asset_values = {a.value.lower() for a in assets if a.value} | {a.resolved_ip.lower() for a in assets if a.resolved_ip}
    asset_values.add(website.domain.lower())

    matched_iocs = (
        db.query(ThreatIndicator)
        .filter(ThreatIndicator.indicator_value.in_(list(asset_values)))
        .all()
    )

    created_or_updated: list[Correlation] = []

    # Correlation 1: Asset IP/Subdomain matches Threat Intel + Open Security Finding
    if matched_iocs:
        high_or_crit_findings = [f for f in findings if f.severity in {"critical", "high", "medium"}]
        for ioc in matched_iocs:
            corr_key = f"ioc_{website.id}_{ioc.indicator_type}_{ioc.indicator_value}"
            evidence_items = [
                f"Threat feed '{ioc.source}' lists {ioc.indicator_type} '{ioc.indicator_value}' ({ioc.threat_type or 'indicator'})."
            ]
            sources = [ioc.source]
            confidence = round(min(0.95, float(ioc.confidence) * 0.85), 2)
            severity = ioc.severity
            if high_or_crit_findings:
                evidence_items.append(
                    f"Website also has {len(high_or_crit_findings)} open security finding(s), including '{high_or_crit_findings[0].title}'."
                )
                sources.append("website_scanner")
                risk_score = min(100, int(confidence * 60) + 30)
            else:
                risk_score = min(100, int(confidence * 55) + 15)

            title = f"Threat Indicator Association on {website.domain} ({ioc.indicator_value})"
            summary = (
                f"Associated {ioc.indicator_type} '{ioc.indicator_value}' appeared in {ioc.source}. "
                "This indicates an external threat association requiring investigation, not automatic proof of compromise."
            )
            corr = _upsert_correlation(
                db, user_id, website.id, corr_key, title, summary, severity, confidence, risk_score, evidence_items, sources
            )
            created_or_updated.append(corr)

    # Correlation 2: Multiple Critical/High Findings + Exposure
    if exposures and len([f for f in findings if f.severity in {"critical", "high"}]) > 0:
        corr_key = f"exposure_finding_{website.id}"
        evidence_items = [
            f"{len(exposures)} domain exposure record(s) recorded for {website.domain}.",
            f"{len([f for f in findings if f.severity in {'critical', 'high'}])} critical/high security finding(s) remain open.",
        ]
        corr = _upsert_correlation(
            db,
            user_id,
            website.id,
            corr_key,
            f"Combined Exposure and Security Weakness on {website.domain}",
            "Historical exposure records alongside open high-severity web weaknesses increase account and infrastructure risk.",
            "high",
            0.78,
            76,
            evidence_items,
            ["exposure_monitor", "website_scanner"],
        )
        created_or_updated.append(corr)

    db.commit()
    return created_or_updated


def _upsert_correlation(
    db: Session,
    user_id: int,
    website_id: int,
    corr_key: str,
    title: str,
    summary: str,
    severity: str,
    confidence: float,
    risk_score: int,
    evidence_items: list[str],
    sources: list[str],
) -> Correlation:
    existing = (
        db.query(Correlation)
        .filter(Correlation.user_id == user_id, Correlation.correlation_key == corr_key)
        .first()
    )
    if existing:
        existing.summary = summary
        existing.severity = severity
        existing.confidence = confidence
        existing.risk_score = risk_score
        existing.evidence_items = evidence_items
        existing.sources = list(set(sources))
        existing.updated_at = datetime.now(timezone.utc)
        return existing

    corr = Correlation(
        user_id=user_id,
        website_id=website_id,
        correlation_key=corr_key,
        title=title,
        summary=summary,
        severity=severity,
        confidence=confidence,
        risk_score=risk_score,
        evidence_items=evidence_items,
        sources=list(set(sources)),
    )
    db.add(corr)
    db.flush()

    inv = Investigation(
        user_id=user_id,
        website_id=website_id,
        correlation_id=corr.id,
        title=f"Investigate: {title}",
        priority=severity if severity in {"critical", "high", "medium", "low"} else "medium",
        notes=summary,
    )
    db.add(inv)

    alert = Alert(
        user_id=user_id,
        website_id=website_id,
        category="threat_intel",
        severity=severity,
        title=title,
        message=summary,
        evidence={"evidence": evidence_items, "confidence": confidence, "risk_score": risk_score},
    )
    db.add(alert)
    return corr
