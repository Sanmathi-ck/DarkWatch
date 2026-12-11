from datetime import datetime, timezone
from typing import Any

import dns.resolver
import httpx

from app.discovery.ssrf_guard import SSRFBlockedError, resolve_and_validate_host


def verify_domain_ownership(domain: str, token: str, method: str, timeout: float = 6.0) -> tuple[bool, str]:
    """Verify domain ownership via DNS TXT record or HTML well-known file."""
    try:
        resolve_and_validate_host(domain)
    except SSRFBlockedError as exc:
        return False, str(exc)

    expected_txt = f"darkwatch-verify={token}"

    if method == "dns_txt":
        candidates = [f"_darkwatch-verify.{domain}", domain]
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        for record_name in candidates:
            try:
                answers = resolver.resolve(record_name, "TXT")
                for rdata in answers:
                    txt_val = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in rdata.strings)
                    if expected_txt in txt_val or token in txt_val:
                        return True, f"Verified via DNS TXT record on {record_name}."
            except Exception:
                continue
        return False, f"DNS TXT record '{expected_txt}' not found on _darkwatch-verify.{domain} or {domain}."

    if method == "html_file":
        urls = [
            f"https://{domain}/.well-known/darkwatch-verify.txt",
            f"http://{domain}/.well-known/darkwatch-verify.txt",
        ]
        for url in urls:
            try:
                with httpx.Client(timeout=timeout, follow_redirects=False) as client:
                    resp = client.get(url, headers={"User-Agent": "DarkWatch-Verifier/1.0"})
                    if resp.status_code == 200 and token in resp.text:
                        return True, f"Verified via HTML verification file at {url}."
            except Exception:
                continue
        return False, f"Verification token not found at https://{domain}/.well-known/darkwatch-verify.txt."

    return False, f"Unsupported verification method: {method}"


def collect_dns_records(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    records: dict[str, list[str]] = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA"]:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [str(r).strip() for r in answers]
        except Exception:
            records[rtype] = []

    # Check DMARC separately
    try:
        dmarc_answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        records["DMARC"] = [str(r).strip() for r in dmarc_answers]
    except Exception:
        records["DMARC"] = []

    return records


def discover_ct_subdomains(domain: str, timeout: float = 8.0) -> list[str]:
    """Query crt.sh Certificate Transparency logs for subdomains."""
    subdomains: set[str] = set()
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                headers={"User-Agent": "DarkWatch-Scanner/1.0"},
            )
            if resp.status_code == 200:
                data = resp.json()
                for entry in data[:200]:
                    name_val = entry.get("name_value", "")
                    for line in name_val.splitlines():
                        sub = line.strip().lower().lstrip("*.")
                        if sub.endswith(f".{domain}") or sub == domain:
                            subdomains.add(sub)
    except Exception:
        pass
    return sorted(subdomains)[:50]
