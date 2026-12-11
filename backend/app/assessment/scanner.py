import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.discovery.ssrf_guard import SSRFBlockedError, resolve_and_validate_host, validate_http_url
from app.discovery.verifier import collect_dns_records, discover_ct_subdomains


SECURITY_HEADERS_SPEC = [
    (
        "strict-transport-security",
        "Missing Strict-Transport-Security (HSTS) Header",
        "medium",
        "HSTS enforces HTTPS connections and protects users against protocol downgrade attacks and cookie hijacking.",
        "Add the Strict-Transport-Security header to all HTTPS responses.",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    ),
    (
        "content-security-policy",
        "Missing Content Security Policy (CSP)",
        "high",
        "Without CSP, browsers cannot restrict where scripts, styles, and frames load from, increasing Cross-Site Scripting (XSS) risk.",
        "Define a Content-Security-Policy header restricting script-src, object-src, and frame-ancestors.",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';",
    ),
    (
        "x-frame-options",
        "X-Frame-Options Header Not Set",
        "medium",
        "Missing X-Frame-Options (or CSP frame-ancestors) allows attackers to embed your site in an invisible iframe for clickjacking.",
        "Set X-Frame-Options to DENY or SAMEORIGIN.",
        "X-Frame-Options: SAMEORIGIN",
    ),
    (
        "x-content-type-options",
        "Missing X-Content-Type-Options Header",
        "low",
        "Without nosniff, browsers may MIME-sniff responses away from declared content types.",
        "Set X-Content-Type-Options to nosniff.",
        "X-Content-Type-Options: nosniff",
    ),
    (
        "referrer-policy",
        "Missing Referrer-Policy Header",
        "low",
        "Lack of Referrer-Policy can leak sensitive URL query parameters to third-party sites.",
        "Configure Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
        "Referrer-Policy: strict-origin-when-cross-origin",
    ),
    (
        "permissions-policy",
        "Missing Permissions-Policy Header",
        "info",
        "Permissions-Policy restricts browser features such as camera, microphone, and geolocation.",
        "Add a Permissions-Policy header disabling unused browser APIs.",
        "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    ),
]


def _safe_http_get(url: str, timeout: float = 8.0, max_redirects: int = 4) -> tuple[httpx.Response | None, list[str], str | None]:
    """Perform a safe HTTP GET validating every redirect hop against SSRF rules."""
    current_url = url
    redirect_chain: list[str] = []
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            for _ in range(max_redirects + 1):
                validate_http_url(current_url)
                resp = client.get(current_url, headers={"User-Agent": "DarkWatch-SecurityScanner/1.0"})
                redirect_chain.append(f"{resp.status_code} {current_url}")
                if resp.is_redirect and resp.headers.get("location"):
                    next_loc = resp.headers["location"]
                    if next_loc.startswith("/"):
                        parsed = urlparse(current_url)
                        current_url = f"{parsed.scheme}://{parsed.netloc}{next_loc}"
                    else:
                        current_url = next_loc
                    continue
                return resp, redirect_chain, None
        return None, redirect_chain, "Too many redirects."
    except SSRFBlockedError as exc:
        return None, redirect_chain, f"SSRF Guard blocked request: {exc}"
    except Exception as exc:
        return None, redirect_chain, str(exc)


def inspect_tls_certificate(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    resolve_and_validate_host(domain)
    ctx = ssl.create_default_context()
    result: dict[str, Any] = {
        "https_available": False,
        "valid_cert": False,
        "hostname_valid": False,
        "tls_version": None,
        "cipher": None,
        "issuer": None,
        "subject": None,
        "expires_at": None,
        "days_until_expiry": None,
        "error": None,
    }
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                result["https_available"] = True
                result["valid_cert"] = True
                result["hostname_valid"] = True
                result["tls_version"] = ssock.version()
                cipher_info = ssock.cipher()
                result["cipher"] = cipher_info[0] if cipher_info else None
                if cert:
                    issuer_parts = dict(x[0] for x in cert.get("issuer", []))
                    subject_parts = dict(x[0] for x in cert.get("subject", []))
                    result["issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
                    result["subject"] = subject_parts.get("commonName")
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        result["expires_at"] = exp_dt.isoformat()
                        result["days_until_expiry"] = (exp_dt - datetime.now(timezone.utc)).days
    except ssl.SSLCertVerificationError as exc:
        result["https_available"] = True
        result["valid_cert"] = False
        result["error"] = f"TLS certificate verification failed: {exc}"
    except Exception as exc:
        result["error"] = str(exc)
    return result


def inspect_rdap_whois(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    """Query free public RDAP for domain expiration, registrar, and transfer lock status."""
    # Extract registrable root domain (last 2 labels for common TLDs)
    parts = domain.strip(".").split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    info: dict[str, Any] = {
        "domain": root_domain,
        "registrar": None,
        "expires_at": None,
        "days_until_expiry": None,
        "statuses": [],
        "transfer_locked": None,
        "error": None,
    }
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(
                f"https://rdap.org/domain/{root_domain}",
                headers={"User-Agent": "DarkWatch-RDAP/1.0"},
            )
            if resp.status_code != 200:
                info["error"] = f"RDAP lookup returned HTTP {resp.status_code}"
                return info
            data = resp.json()
            statuses = [str(s) for s in data.get("status", [])]
            info["statuses"] = statuses
            info["transfer_locked"] = any(
                "transferprohibited" in s.lower().replace(" ", "") for s in statuses
            )
            for ev in data.get("events", []):
                if ev.get("eventAction") == "expiration" and ev.get("eventDate"):
                    exp_str = ev["eventDate"].replace("Z", "+00:00")
                    info["expires_at"] = exp_str
                    try:
                        exp_dt = datetime.fromisoformat(exp_str)
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        info["days_until_expiry"] = (exp_dt - datetime.now(timezone.utc)).days
                    except Exception:
                        pass
            for ent in data.get("entities", []):
                if "registrar" in [r.lower() for r in ent.get("roles", [])]:
                    vcard = ent.get("vcardArray", [])
                    if isinstance(vcard, list) and len(vcard) > 1:
                        for item in vcard[1]:
                            if isinstance(item, list) and item[0] == "fn" and len(item) >= 4:
                                info["registrar"] = str(item[3])
                                break
    except Exception as exc:
        info["error"] = str(exc)
    return info


def fingerprint_cms_and_js(html_body: str, lower_headers: dict[str, str]) -> list[dict[str, Any]]:
    """Detect CMS, frameworks, and JS library versions from public HTML/headers and map known CVEs."""
    detected: list[dict[str, Any]] = []
    if not html_body:
        return detected

    # Meta generator
    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_body, re.I)
    if gen_match:
        gen_val = gen_match.group(1).strip()
        cves = []
        if "wordpress" in gen_val.lower():
            ver_m = re.search(r"(\d+\.\d+(?:\.\d+)?)", gen_val)
            if ver_m and tuple(int(x) for x in ver_m.group(1).split(".")[:2]) < (6, 0):
                cves = ["CVE-2022-21661", "CVE-2023-2745"]
        detected.append({"name": gen_val.split()[0], "version": gen_val, "source": "meta-generator", "cves": cves})

    # WordPress paths without generator
    if ("/wp-content/" in html_body or "/wp-includes/" in html_body) and not any(
        "wordpress" in d["name"].lower() for d in detected
    ):
        detected.append({"name": "WordPress", "version": "Detected", "source": "html-paths", "cves": []})

    # Drupal
    if "drupal" in lower_headers.get("x-generator", "").lower() or "/sites/default/files/" in html_body:
        detected.append({"name": "Drupal", "version": lower_headers.get("x-generator", "Detected"), "source": "headers/html", "cves": []})

    # jQuery version detection
    jq_matches = re.findall(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)", html_body, re.I)
    for m in jq_matches:
        ver = m[0] or m[1]
        if ver:
            parts = tuple(int(x) for x in ver.split(".")[:2])
            cves = ["CVE-2020-11022", "CVE-2020-11023"] if parts < (3, 5) else []
            detected.append({"name": "jQuery", "version": ver, "source": "script-src", "cves": cves})
            break

    # Bootstrap version detection
    bs_match = re.search(r"bootstrap[-./@](\d+\.\d+\.\d+)", html_body, re.I)
    if bs_match:
        ver = bs_match.group(1)
        parts = tuple(int(x) for x in ver.split(".")[:2])
        cves = ["CVE-2019-8331"] if parts < (4, 3) else []
        detected.append({"name": "Bootstrap", "version": ver, "source": "asset-url", "cves": cves})

    return detected


def compute_security_score(findings: list[dict[str, Any]]) -> tuple[int, str]:
    deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    score = 100
    for f in findings:
        score -= deductions.get(f["severity"], 0)
    score = max(0, min(100, score))
    if score >= 80:
        status = "Secure"
    elif score >= 55:
        status = "Needs Attention"
    else:
        status = "At Risk"
    return score, status


def run_website_assessment(domain: str, categories: list[str]) -> dict[str, Any]:
    """Run safe, authorized website security assessment across selected categories."""
    resolved_ips = resolve_and_validate_host(domain)
    observations: list[dict[str, Any]] = [
        {"category": "network", "key": "resolved_ips", "value": resolved_ips}
    ]
    findings: list[dict[str, Any]] = []
    discovered_assets: list[dict[str, str]] = [
        {"asset_type": "domain", "value": domain, "resolved_ip": resolved_ips[0], "source": "dns"}
    ]
    for ip in resolved_ips:
        discovered_assets.append({"asset_type": "ip", "value": ip, "resolved_ip": ip, "source": "dns"})

    # 1. TLS & HTTPS Checks
    tls_info = None
    if "tls" in categories:
        tls_info = inspect_tls_certificate(domain)
        observations.append({"category": "tls", "key": "certificate_inspection", "value": tls_info})
        if not tls_info["https_available"]:
            findings.append({
                "finding_key": "no_https",
                "title": "HTTPS Not Available on Port 443",
                "description": f"Unable to establish an HTTPS/TLS connection to {domain}:443.",
                "severity": "critical",
                "confidence": 0.95,
                "evidence": tls_info.get("error") or "Connection to port 443 failed.",
                "affected_asset": domain,
                "why_it_matters": "Traffic without HTTPS is transmitted in plaintext and vulnerable to interception and tampering.",
                "remediation": "Install a valid TLS certificate (e.g., Let's Encrypt) and enable HTTPS on port 443.",
                "example_config": "listen 443 ssl http2;\nssl_certificate /etc/letsencrypt/live/domain/fullchain.pem;",
                "verification_steps": "Re-run DarkWatch TLS check and verify HTTPS returns 200 OK with a valid certificate.",
            })
        else:
            if not tls_info["valid_cert"]:
                findings.append({
                    "finding_key": "invalid_tls_cert",
                    "title": "TLS Certificate Validation Failed",
                    "description": "The server presented an untrusted, expired, or hostname-mismatched TLS certificate.",
                    "severity": "critical",
                    "confidence": 0.95,
                    "evidence": tls_info.get("error") or "Certificate verification error.",
                    "affected_asset": domain,
                    "why_it_matters": "Browsers block users with security warnings and attackers can perform man-in-the-middle attacks.",
                    "remediation": "Renew or reissue the TLS certificate ensuring the Subject Alternative Name (SAN) matches the domain.",
                    "example_config": "certbot certonly --nginx -d " + domain,
                    "verification_steps": "Confirm certificate chain and SAN match via DarkWatch TLS scan.",
                })
            days = tls_info.get("days_until_expiry")
            if days is not None and days < 21:
                sev = "high" if days < 7 else "medium"
                findings.append({
                    "finding_key": "cert_expiring_soon",
                    "title": f"TLS Certificate Expiring in {days} Days",
                    "description": f"Certificate for {domain} expires at {tls_info.get('expires_at')}.",
                    "severity": sev,
                    "confidence": 0.99,
                    "evidence": f"notAfter={tls_info.get('expires_at')} ({days} days remaining)",
                    "affected_asset": domain,
                    "why_it_matters": "An expired certificate causes immediate service outages and browser trust failures.",
                    "remediation": "Enable automated certificate renewal (e.g., ACME/Certbot timer).",
                    "example_config": "certbot renew --dry-run",
                    "verification_steps": "Verify updated expiration date is > 60 days out.",
                })
            if tls_info.get("tls_version") in {"TLSv1", "TLSv1.1"}:
                findings.append({
                    "finding_key": "outdated_tls",
                    "title": "Outdated TLS Version Supported",
                    "description": f"Server negotiated {tls_info.get('tls_version')}, which is deprecated.",
                    "severity": "medium",
                    "confidence": 0.95,
                    "evidence": f"Negotiated protocol: {tls_info.get('tls_version')}",
                    "affected_asset": domain,
                    "why_it_matters": "TLS 1.0 and 1.1 have known cryptographic weaknesses and fail PCI-DSS compliance.",
                    "remediation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 and TLS 1.3 only.",
                    "example_config": "ssl_protocols TLSv1.2 TLSv1.3;",
                    "verification_steps": "Re-scan and confirm negotiated version is TLSv1.2 or TLSv1.3.",
                })

        # HTTP -> HTTPS redirect check
        http_resp, chain, http_err = _safe_http_get(f"http://{domain}/")
        observations.append({"category": "tls", "key": "http_redirect_chain", "value": {"chain": chain, "error": http_err}})
        if http_resp is not None and not str(http_resp.url).startswith("https://"):
            findings.append({
                "finding_key": "no_http_to_https_redirect",
                "title": "HTTP Does Not Redirect to HTTPS",
                "description": f"Requesting http://{domain}/ did not redirect to https://{domain}/.",
                "severity": "medium",
                "confidence": 0.9,
                "evidence": f"Final URL: {http_resp.url}, Redirect chain: {chain}",
                "affected_asset": f"http://{domain}/",
                "why_it_matters": "Users typing the domain without https:// may remain on an unencrypted connection.",
                "remediation": "Configure a 301 permanent redirect from port 80 (HTTP) to port 443 (HTTPS).",
                "example_config": "server { listen 80; return 301 https://$host$request_uri; }",
                "verification_steps": "Request http://" + domain + " and verify 301/308 redirect to https://.",
            })

    # 2. Security Headers, Banner, Uptime/Latency & CMS/JS Fingerprinting
    if "headers" in categories or "misconfig" in categories or "uptime" in categories or "fingerprint" in categories:
        t0 = time.perf_counter()
        https_resp, https_chain, https_err = _safe_http_get(f"https://{domain}/")
        if https_resp is None:
            t0 = time.perf_counter()
            https_resp, https_chain, https_err = _safe_http_get(f"http://{domain}/")
        latency_ms = round((time.perf_counter() - t0) * 1000)

        if https_resp is not None:
            lower_headers = {k.lower(): v for k, v in https_resp.headers.items()}
            observations.append({
                "category": "uptime",
                "key": "uptime_latency",
                "value": {
                    "status_code": https_resp.status_code,
                    "latency_ms": latency_ms,
                    "rating": "Fast" if latency_ms < 600 else ("Moderate" if latency_ms < 2000 else "Slow"),
                    "final_url": str(https_resp.url),
                },
            })
            if https_resp.status_code >= 500:
                findings.append({
                    "finding_key": "http_server_error",
                    "title": f"Website Returned HTTP {https_resp.status_code} Server Error",
                    "description": f"Requesting {https_resp.url} returned status {https_resp.status_code}.",
                    "severity": "high",
                    "confidence": 0.99,
                    "evidence": f"HTTP {https_resp.status_code} in {latency_ms}ms",
                    "affected_asset": str(https_resp.url),
                    "why_it_matters": "5xx responses indicate application outages or misconfigured upstream services.",
                    "remediation": "Inspect web server and application error logs to restore healthy 200 responses.",
                    "example_config": None,
                    "verification_steps": "Re-run DarkWatch scan and confirm HTTP 200 status.",
                })
            elif latency_ms > 2000:
                findings.append({
                    "finding_key": "high_response_latency",
                    "title": f"High Response Latency ({latency_ms} ms)",
                    "description": f"Initial response from {https_resp.url} took {latency_ms} ms.",
                    "severity": "low",
                    "confidence": 0.9,
                    "evidence": f"Measured response time: {latency_ms} ms (HTTP {https_resp.status_code})",
                    "affected_asset": str(https_resp.url),
                    "why_it_matters": "Slow TTFB degrades user experience and can make services more susceptible to resource exhaustion.",
                    "remediation": "Enable HTTP caching/CDN, optimize backend queries, and check origin server load.",
                    "example_config": None,
                    "verification_steps": "Re-scan and confirm response latency drops below 600 ms.",
                })

            # CMS & JS Library Fingerprinting
            tech_stack = fingerprint_cms_and_js(getattr(https_resp, "text", "") or "", lower_headers)
            observations.append({"category": "fingerprint", "key": "tech_fingerprint", "value": tech_stack})
            for tech in tech_stack:
                if tech.get("cves"):
                    findings.append({
                        "finding_key": f"outdated_{tech['name'].lower()}",
                        "title": f"Outdated {tech['name']} ({tech['version']}) Detected",
                        "description": f"Publicly visible {tech['name']} version {tech['version']} is associated with known CVEs: {', '.join(tech['cves'])}.",
                        "severity": "medium",
                        "confidence": 0.85,
                        "evidence": f"Detected via {tech['source']}: {tech['name']} {tech['version']}",
                        "affected_asset": str(https_resp.url),
                        "why_it_matters": "Known vulnerabilities in client-side libraries or CMS cores can enable XSS or remote exploitation.",
                        "remediation": f"Upgrade {tech['name']} to the latest supported stable release.",
                        "example_config": None,
                        "verification_steps": f"Verify updated {tech['name']} version in page source and re-scan.",
                    })

            observations.append({
                "category": "headers",
                "key": "response_headers",
                "value": {"status_code": https_resp.status_code, "headers": lower_headers},
            })
            if "headers" in categories:
                for header_name, title, sev, why, rem, ex in SECURITY_HEADERS_SPEC:
                    if header_name not in lower_headers:
                        findings.append({
                            "finding_key": f"missing_{header_name.replace('-', '_')}",
                            "title": title,
                            "description": f"The HTTP response from {domain} did not include the '{header_name}' security header.",
                            "severity": sev,
                            "confidence": 0.95,
                            "evidence": f"Header '{header_name}' absent in HTTP {https_resp.status_code} response.",
                            "affected_asset": str(https_resp.url),
                            "why_it_matters": why,
                            "remediation": rem,
                            "example_config": ex,
                            "verification_steps": f"Inspect response headers via curl -I https://{domain}/ or re-run DarkWatch.",
                        })

            if "misconfig" in categories:
                server_hdr = lower_headers.get("server")
                powered_by = lower_headers.get("x-powered-by")
                if server_hdr or powered_by:
                    findings.append({
                        "finding_key": "server_banner_disclosure",
                        "title": "Server Technology Banner Disclosed",
                        "description": "HTTP response headers reveal server or framework version details.",
                        "severity": "info",
                        "confidence": 0.9,
                        "evidence": f"Server={server_hdr}, X-Powered-By={powered_by}",
                        "affected_asset": str(https_resp.url),
                        "why_it_matters": "Version disclosure helps attackers fingerprint software for known CVEs.",
                        "remediation": "Suppress Server and X-Powered-By headers in your web server or reverse proxy.",
                        "example_config": "server_tokens off;\nproxy_hide_header X-Powered-By;",
                        "verification_steps": "Confirm Server version and X-Powered-By headers are omitted.",
                    })

                # Cookie security flags check
                set_cookies = []
                if hasattr(https_resp.headers, "get_list"):
                    set_cookies = https_resp.headers.get_list("set-cookie")
                elif "set-cookie" in lower_headers:
                    set_cookies = [lower_headers["set-cookie"]]
                for raw_cookie in set_cookies[:5]:
                    low_c = raw_cookie.lower()
                    missing_flags = [
                        flag for flag in ("httponly", "secure", "samesite") if flag not in low_c
                    ]
                    if missing_flags:
                        cookie_name = raw_cookie.split("=", 1)[0].strip()
                        findings.append({
                            "finding_key": f"insecure_cookie_{cookie_name.lower()}",
                            "title": f"Cookie '{cookie_name}' Missing Security Flags",
                            "description": f"Set-Cookie for '{cookie_name}' is missing: {', '.join(missing_flags)}.",
                            "severity": "medium",
                            "confidence": 0.92,
                            "evidence": raw_cookie[:160],
                            "affected_asset": str(https_resp.url),
                            "why_it_matters": "Missing HttpOnly/Secure/SameSite flags expose session cookies to XSS theft, interception, or CSRF.",
                            "remediation": "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all sensitive cookies.",
                            "example_config": f"Set-Cookie: {cookie_name}=...; Path=/; Secure; HttpOnly; SameSite=Lax",
                            "verification_steps": "Inspect Set-Cookie response headers and verify all three flags are present.",
                        })

                # CORS misconfiguration check
                acao = lower_headers.get("access-control-allow-origin", "")
                acac = lower_headers.get("access-control-allow-credentials", "")
                if acao == "*" and acac.lower() == "true":
                    findings.append({
                        "finding_key": "cors_wildcard_credentials",
                        "title": "Permissive CORS Policy with Credentials",
                        "description": "Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
                        "severity": "high",
                        "confidence": 0.95,
                        "evidence": f"ACAO={acao}, ACAC={acac}",
                        "affected_asset": str(https_resp.url),
                        "why_it_matters": "Overly permissive CORS can allow unauthorized origins to read sensitive authenticated responses.",
                        "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                        "example_config": "Access-Control-Allow-Origin: https://app.example.com",
                        "verification_steps": "Re-scan and confirm ACAO only reflects trusted origins.",
                    })

                # Mixed content / insecure form action check in HTML
                html_body = getattr(https_resp, "text", "") or ""
                if str(https_resp.url).startswith("https://") and html_body:
                    insecure_refs = re.findall(r'(?:src|action)=["\'](http://[^"\']+)["\']', html_body, re.IGNORECASE)
                    if insecure_refs:
                        findings.append({
                            "finding_key": "mixed_content_references",
                            "title": "Mixed Content or Insecure HTTP Form/Script References",
                            "description": f"HTTPS page references {len(insecure_refs)} insecure http:// script, image, or form target(s).",
                            "severity": "medium",
                            "confidence": 0.88,
                            "evidence": ", ".join(insecure_refs[:3]),
                            "affected_asset": str(https_resp.url),
                            "why_it_matters": "Loading scripts or submitting forms over HTTP on an HTTPS page weakens transport security.",
                            "remediation": "Update all embedded asset URLs and form actions to use https://.",
                            "example_config": '<form action="https://example.com/submit" method="post">',
                            "verification_steps": "Inspect page source and confirm no http:// subresources or form actions remain.",
                        })

                # Safe check for /.well-known/security.txt (RFC 9116)
                sec_txt_resp, _, _ = _safe_http_get(f"https://{domain}/.well-known/security.txt", timeout=4.0, max_redirects=1)
                observations.append({
                    "category": "misconfig",
                    "key": "security_txt",
                    "value": {"present": bool(sec_txt_resp and sec_txt_resp.status_code == 200)},
                })
                if not sec_txt_resp or sec_txt_resp.status_code != 200:
                    findings.append({
                        "finding_key": "missing_security_txt",
                        "title": "Missing /.well-known/security.txt",
                        "description": f"No RFC 9116 security.txt policy file was found at https://{domain}/.well-known/security.txt.",
                        "severity": "info",
                        "confidence": 0.9,
                        "evidence": f"HTTP {sec_txt_resp.status_code if sec_txt_resp else 'no response'} for /.well-known/security.txt",
                        "affected_asset": f"https://{domain}/.well-known/security.txt",
                        "why_it_matters": "A security.txt file helps security researchers responsibly report vulnerabilities to you.",
                        "remediation": "Publish a /.well-known/security.txt file with a Contact and Expires field.",
                        "example_config": f"Contact: mailto:security@{domain}\nExpires: 2027-12-31T23:59:00.000Z",
                        "verification_steps": f"Verify https://{domain}/.well-known/security.txt returns HTTP 200.",
                    })

                # Safe check for accidentally exposed sensitive files
                for probe_path, probe_title, probe_sev in [
                    ("/.git/HEAD", "Exposed Git Repository Metadata (/.git/HEAD)", "critical"),
                    ("/.env", "Exposed Environment Configuration File (/.env)", "critical"),
                ]:
                    probe_resp, _, _ = _safe_http_get(f"https://{domain}{probe_path}", timeout=4.0, max_redirects=1)
                    if probe_resp is not None and probe_resp.status_code == 200:
                        body_snippet = probe_resp.text[:120]
                        is_real = (probe_path == "/.git/HEAD" and "ref:" in body_snippet) or (
                            probe_path == "/.env" and "=" in body_snippet and "<html" not in body_snippet.lower()
                        )
                        if is_real:
                            findings.append({
                                "finding_key": f"exposed_{probe_path.strip('/.').replace('/', '_')}",
                                "title": probe_title,
                                "description": f"Sensitive file {probe_path} is publicly accessible over HTTPS.",
                                "severity": probe_sev,
                                "confidence": 0.95,
                                "evidence": f"HTTP 200 returned for {probe_path}",
                                "affected_asset": f"https://{domain}{probe_path}",
                                "why_it_matters": "Exposed .env or .git files can leak source code, API keys, and database credentials.",
                                "remediation": f"Block public access to {probe_path} immediately and rotate any exposed secrets.",
                                "example_config": "location ~ /\\.(?!well-known) { deny all; return 404; }",
                                "verification_steps": f"Verify https://{domain}{probe_path} returns 404 or 403.",
                            })
        else:
            observations.append({"category": "headers", "key": "http_fetch_error", "value": https_err})

    # 3. DNS Records & Email Security
    if "dns" in categories:
        dns_records = collect_dns_records(domain)
        observations.append({"category": "dns", "key": "records", "value": dns_records})
        txt_records = " ".join(dns_records.get("TXT", []))
        if "v=spf1" not in txt_records.lower():
            findings.append({
                "finding_key": "missing_spf",
                "title": "Missing SPF DNS Record",
                "description": f"No Sender Policy Framework (v=spf1) TXT record was found for {domain}.",
                "severity": "medium",
                "confidence": 0.92,
                "evidence": f"TXT records: {dns_records.get('TXT', [])}",
                "affected_asset": domain,
                "why_it_matters": "Without SPF, attackers can spoof emails appearing to come from your domain.",
                "remediation": "Publish a TXT record defining authorized mail servers.",
                "example_config": f'{domain}. IN TXT "v=spf1 include:_spf.google.com ~all"',
                "verification_steps": "Query TXT records for your domain and confirm v=spf1 is present.",
            })
        if not dns_records.get("DMARC"):
            findings.append({
                "finding_key": "missing_dmarc",
                "title": "Missing DMARC DNS Record",
                "description": f"No DMARC policy record was found at _dmarc.{domain}.",
                "severity": "low",
                "confidence": 0.92,
                "evidence": f"_dmarc.{domain} TXT returned empty.",
                "affected_asset": f"_dmarc.{domain}",
                "why_it_matters": "DMARC instructs receiving mail servers how to handle spoofed messages failing SPF/DKIM.",
                "remediation": "Add a _dmarc TXT record starting with p=quarantine or p=reject.",
                "example_config": f'_dmarc.{domain}. IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"',
                "verification_steps": f"Query TXT for _dmarc.{domain} and verify v=DMARC1.",
            })
        if not dns_records.get("CAA"):
            findings.append({
                "finding_key": "missing_caa_record",
                "title": "Missing DNS CAA Record",
                "description": f"No Certification Authority Authorization (CAA) record found for {domain}.",
                "severity": "info",
                "confidence": 0.9,
                "evidence": f"CAA query for {domain} returned empty.",
                "affected_asset": domain,
                "why_it_matters": "CAA records restrict which Certificate Authorities are allowed to issue TLS certificates for your domain.",
                "remediation": "Publish a CAA DNS record specifying your trusted Certificate Authority (e.g., letsencrypt.org).",
                "example_config": f'{domain}. IN CAA 0 issue "letsencrypt.org"',
                "verification_steps": f"Query CAA records for {domain} and confirm your CA is listed.",
            })

    # 4. Certificate Transparency Subdomain Discovery
    if "subdomains" in categories:
        subs = discover_ct_subdomains(domain)
        observations.append({"category": "subdomains", "key": "ct_subdomains", "value": subs})
        for sub in subs:
            if sub != domain:
                discovered_assets.append({"asset_type": "subdomain", "value": sub, "resolved_ip": "", "source": "crt.sh"})

    # 5. WHOIS / RDAP Domain Expiry & Registrar Lock Check
    if "whois" in categories or "dns" in categories:
        rdap = inspect_rdap_whois(domain)
        observations.append({"category": "whois", "key": "whois_rdap", "value": rdap})
        days_left = rdap.get("days_until_expiry")
        if days_left is not None and days_left < 30:
            findings.append({
                "finding_key": "domain_expiring_soon",
                "title": f"Domain Registration Expiring in {days_left} Days",
                "description": f"RDAP indicates {rdap['domain']} expires on {rdap.get('expires_at')}.",
                "severity": "high" if days_left < 10 else "medium",
                "confidence": 0.95,
                "evidence": f"Registrar={rdap.get('registrar')}, Expires={rdap.get('expires_at')}",
                "affected_asset": rdap["domain"],
                "why_it_matters": "An expired domain causes total site/email outage and risks domain hijacking.",
                "remediation": "Enable auto-renewal with your domain registrar immediately.",
                "example_config": None,
                "verification_steps": "Confirm updated expiration date via RDAP.",
            })
        if rdap.get("transfer_locked") is False and not rdap.get("error"):
            findings.append({
                "finding_key": "missing_registrar_lock",
                "title": "Domain Registrar Transfer Lock Not Enabled",
                "description": f"RDAP statuses for {rdap['domain']} do not include clientTransferProhibited.",
                "severity": "low",
                "confidence": 0.9,
                "evidence": f"RDAP statuses: {rdap.get('statuses')}",
                "affected_asset": rdap["domain"],
                "why_it_matters": "Without transfer lock, an unauthorized party with registrar access could more easily transfer the domain away.",
                "remediation": "Enable Domain Transfer Lock (clientTransferProhibited) in your registrar dashboard.",
                "example_config": None,
                "verification_steps": "Verify clientTransferProhibited appears in RDAP status.",
            })

    score, overall_status = compute_security_score(findings)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    return {
        "security_score": score,
        "overall_status": overall_status,
        "summary": {
            "total_findings": len(findings),
            "severity_counts": sev_counts,
            "resolved_ips": resolved_ips,
            "assets_discovered": len(discovered_assets),
        },
        "observations": observations,
        "findings": findings,
        "assets": discovered_assets,
    }
