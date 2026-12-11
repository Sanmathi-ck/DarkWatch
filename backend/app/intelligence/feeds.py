from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.models import Asset, ThreatIndicator, Website

settings = get_settings()

# Offline fixtures used ONLY when explicitly requested or in offline test mode (clearly labeled)
OFFLINE_DEMO_INDICATORS = [
    {
        "indicator_type": "ip",
        "indicator_value": "198.51.100.42",
        "source": "feodo_offline_fixture",
        "threat_type": "botnet_c2",
        "malware_family": "Emotet",
        "confidence": 0.90,
        "severity": "high",
        "reference_url": "https://feodotracker.abuse.ch/",
    },
    {
        "indicator_type": "domain",
        "indicator_value": "malware-test.invalid",
        "source": "urlhaus_offline_fixture",
        "threat_type": "malware_distribution",
        "malware_family": "AgentTesla",
        "confidence": 0.85,
        "severity": "high",
        "reference_url": "https://urlhaus.abuse.ch/",
    },
    {
        "indicator_type": "cve",
        "indicator_value": "CVE-2024-3094",
        "source": "cisa_kev_offline_fixture",
        "threat_type": "exploited_vulnerability",
        "malware_family": "XZ Utils Backdoor",
        "confidence": 0.99,
        "severity": "critical",
        "reference_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    },
]


def _upsert_indicator(db: Session, item: dict[str, Any]) -> bool:
    existing = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.indicator_type == item["indicator_type"],
            ThreatIndicator.indicator_value == item["indicator_value"],
            ThreatIndicator.source == item["source"],
        )
        .first()
    )
    now = datetime.now(timezone.utc)
    if existing:
        existing.last_seen_at = now
        existing.confidence = item.get("confidence", existing.confidence)
        existing.threat_type = item.get("threat_type", existing.threat_type)
        return False
    db.add(
        ThreatIndicator(
            indicator_type=item["indicator_type"],
            indicator_value=item["indicator_value"],
            source=item["source"],
            threat_type=item.get("threat_type"),
            malware_family=item.get("malware_family"),
            confidence=item.get("confidence", 0.8),
            severity=item.get("severity", "high"),
            reference_url=item.get("reference_url"),
            raw_metadata=item.get("raw_metadata", {}),
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    return True


def sync_public_threat_feeds(db: Session, timeout: float = 8.0) -> dict[str, Any]:
    """Fetch and normalize IOCs from public feeds (URLhaus, ThreatFox, Feodo Tracker, CISA KEV, NVD)."""
    feed_results: dict[str, Any] = {}
    added_total = 0

    with httpx.Client(timeout=timeout, headers={"User-Agent": "DarkWatch-ThreatIntel/1.0"}) as client:
        # 1. Feodo Tracker IP Blocklist
        try:
            r = client.get("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json")
            if r.status_code == 200:
                entries = r.json()[:50]
                added = 0
                for e in entries:
                    ip = e.get("ip_address")
                    if ip and _upsert_indicator(db, {
                        "indicator_type": "ip",
                        "indicator_value": ip.strip(),
                        "source": "feodo",
                        "threat_type": "botnet_c2",
                        "malware_family": e.get("malware"),
                        "confidence": 0.9,
                        "severity": "high",
                        "reference_url": "https://feodotracker.abuse.ch/",
                        "raw_metadata": {"port": e.get("port"), "country": e.get("country")},
                    }):
                        added += 1
                added_total += added
                feed_results["feodo"] = {"status": "ok", "fetched": len(entries), "added": added}
            else:
                feed_results["feodo"] = {"status": "unavailable", "http_status": r.status_code}
        except Exception as exc:
            feed_results["feodo"] = {"status": "unavailable", "error": str(exc)}

        # 2. URLhaus recent URLs
        try:
            r = client.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/40/")
            if r.status_code == 200:
                urls = r.json().get("urls", [])[:40]
                added = 0
                for u in urls:
                    url_val = u.get("url")
                    if url_val and _upsert_indicator(db, {
                        "indicator_type": "url",
                        "indicator_value": url_val[:500],
                        "source": "urlhaus",
                        "threat_type": u.get("threat") or "malware_download",
                        "malware_family": ",".join(u.get("tags") or []) or None,
                        "confidence": 0.85,
                        "severity": "high",
                        "reference_url": u.get("urlhaus_reference"),
                    }):
                        added += 1
                added_total += added
                feed_results["urlhaus"] = {"status": "ok", "fetched": len(urls), "added": added}
            else:
                feed_results["urlhaus"] = {"status": "unavailable", "http_status": r.status_code}
        except Exception as exc:
            feed_results["urlhaus"] = {"status": "unavailable", "error": str(exc)}

        # 3. ThreatFox recent IOCs
        try:
            r = client.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "get_iocs", "days": 1})
            if r.status_code == 200 and r.json().get("query_status") == "ok":
                iocs = r.json().get("data", [])[:40]
                added = 0
                for ioc in iocs:
                    val = ioc.get("ioc", "").split(":")[0]
                    itype = "ip" if ioc.get("ioc_type") == "ip:port" else ("domain" if ioc.get("ioc_type") == "domain" else "url")
                    if val and _upsert_indicator(db, {
                        "indicator_type": itype,
                        "indicator_value": val[:500],
                        "source": "threatfox",
                        "threat_type": ioc.get("threat_type"),
                        "malware_family": ioc.get("malware_printable"),
                        "confidence": float(ioc.get("confidence_level", 75)) / 100.0,
                        "severity": "high",
                        "reference_url": "https://threatfox.abuse.ch/",
                    }):
                        added += 1
                added_total += added
                feed_results["threatfox"] = {"status": "ok", "fetched": len(iocs), "added": added}
            else:
                feed_results["threatfox"] = {"status": "unavailable", "http_status": r.status_code}
        except Exception as exc:
            feed_results["threatfox"] = {"status": "unavailable", "error": str(exc)}

        # 4. CISA KEV
        try:
            r = client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            if r.status_code == 200:
                vulns = r.json().get("vulnerabilities", [])[-30:]
                added = 0
                for v in vulns:
                    cve_id = v.get("cveID")
                    if cve_id and _upsert_indicator(db, {
                        "indicator_type": "cve",
                        "indicator_value": cve_id,
                        "source": "cisa_kev",
                        "threat_type": "known_exploited_vulnerability",
                        "malware_family": v.get("product"),
                        "confidence": 0.99,
                        "severity": "critical",
                        "reference_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                        "raw_metadata": {"vendor": v.get("vendorProject"), "name": v.get("vulnerabilityName")},
                    }):
                        added += 1
                added_total += added
                feed_results["cisa_kev"] = {"status": "ok", "fetched": len(vulns), "added": added}
            else:
                feed_results["cisa_kev"] = {"status": "unavailable", "http_status": r.status_code}
        except Exception as exc:
            feed_results["cisa_kev"] = {"status": "unavailable", "error": str(exc)}

        # 5. NIST NVD (recent CVEs)
        try:
            headers = {"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else {}
            r = client.get("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=15", headers=headers)
            if r.status_code == 200:
                cves = r.json().get("vulnerabilities", [])
                added = 0
                for item in cves:
                    cve_obj = item.get("cve", {})
                    cve_id = cve_obj.get("id")
                    if cve_id and _upsert_indicator(db, {
                        "indicator_type": "cve",
                        "indicator_value": cve_id,
                        "source": "nvd",
                        "threat_type": "cve",
                        "confidence": 0.95,
                        "severity": "medium",
                        "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    }):
                        added += 1
                added_total += added
                feed_results["nvd"] = {"status": "ok", "fetched": len(cves), "added": added}
            else:
                feed_results["nvd"] = {"status": "unavailable", "http_status": r.status_code}
        except Exception as exc:
            feed_results["nvd"] = {"status": "unavailable", "error": str(exc)}

    db.commit()
    return {"added_total": added_total, "feeds": feed_results}


def load_offline_demo_indicators(db: Session) -> int:
    added = 0
    for item in OFFLINE_DEMO_INDICATORS:
        if _upsert_indicator(db, item):
            added += 1
    db.commit()
    return added


def lookup_indicator(db: Session, query: str, user_id: int) -> dict[str, Any]:
    cleaned = query.strip().lower()
    candidates = {cleaned}
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.hostname:
            candidates.add(parsed.hostname)

    exact_matches = (
        db.query(ThreatIndicator)
        .filter(ThreatIndicator.indicator_value.in_(list(candidates)))
        .all()
    )

    # Check if query matches any verified user assets
    user_websites = db.query(Website).filter(Website.user_id == user_id).all()
    website_ids = [w.id for w in user_websites]
    matched_assets = []
    if website_ids:
        assets = (
            db.query(Asset)
            .filter(Asset.website_id.in_(website_ids), (Asset.value.in_(list(candidates)) | Asset.resolved_ip.in_(list(candidates))))
            .all()
        )
        matched_assets = [{"asset_type": a.asset_type, "value": a.value, "resolved_ip": a.resolved_ip, "website_id": a.website_id} for a in assets]

    malicious_reports = len(exact_matches)
    reputation_score = max(0, 100 - (malicious_reports * 30))
    match_classification = "no_match"
    if malicious_reports > 0:
        has_exact_domain_or_url = any(m.indicator_value == cleaned for m in exact_matches)
        match_classification = "confirmed_indicator_match" if has_exact_domain_or_url else "unverified_association"

    sources_checked = ["URLhaus", "ThreatFox", "Feodo Tracker", "CISA KEV", "NIST NVD"]
    return {
        "query": query.strip(),
        "match_classification": match_classification,
        "threats_found": malicious_reports > 0,
        "reputation_score": reputation_score,
        "malicious_reports": malicious_reports,
        "sources_checked": sources_checked,
        "last_checked": datetime.now(timezone.utc).isoformat(),
        "matched_assets": matched_assets,
        "indicators": [
            {
                "id": m.id,
                "indicator_type": m.indicator_type,
                "indicator_value": m.indicator_value,
                "source": m.source,
                "threat_type": m.threat_type,
                "malware_family": m.malware_family,
                "confidence": m.confidence,
                "severity": m.severity,
                "reference_url": m.reference_url,
                "last_seen_at": m.last_seen_at.isoformat() if m.last_seen_at else None,
            }
            for m in exact_matches
        ],
    }
