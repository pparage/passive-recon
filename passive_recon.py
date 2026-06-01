#!/usr/bin/env python3
"""Passive, non-intrusive domain security assessment CLI."""

import argparse
import json as _json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

SEVERITY_WEIGHT = {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 1, "LOW": 0, "INFO": 0, "WARN": 0}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "WARN"]

@dataclass
class Finding:
    category: str
    severity: str
    title: str
    detail: str

def score_findings(findings):
    return sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)

REQUIRED_TOOLS = ["dig", "whois", "curl", "openssl", "nmap"]

def detect_tools():
    """Return {tool: bool present} for all tools the scanner may use."""
    return {t: shutil.which(t) is not None for t in REQUIRED_TOOLS}

def run(cmd, timeout=10, stdin=""):
    """Run a command, return (returncode, stdout, stderr); never raises."""
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 1, "", str(e)

def dig(name, rtype, timeout=10):
    """Return list of answer strings via `dig +short`."""
    rc, out, _ = run(["dig", "+short", name, rtype], timeout=timeout)
    return [line.strip() for line in out.splitlines() if line.strip()]

def _dig_txt(name, timeout=8):
    _, out, _ = run(["dig", "+short", name, "TXT"], timeout=timeout)
    return parse_txt_records(out)

def parse_txt_records(raw):
    """Split dig +short TXT output into records, concatenating split quoted chunks."""
    records = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        # join all "quoted" chunks on the line into one string
        chunks = re.findall(r'"([^"]*)"', line)
        records.append("".join(chunks) if chunks else line.strip('"'))
    return records

SPF_LOOKUP_MECHANISMS = ("include:", "a:", "mx:", "ptr:", "exists:", "redirect=")

def count_spf_lookups(record):
    """Count DNS-lookup-incurring mechanisms in a single SPF record (non-recursive)."""
    tokens = record.split()
    count = 0
    for t in tokens:
        tl = t.lower().lstrip("+-~?")
        if tl in ("a", "mx", "ptr"):
            count += 1
        elif any(tl.startswith(m) for m in SPF_LOOKUP_MECHANISMS):
            count += 1
    return count

def parse_spf(domain, txt_records):
    findings = []
    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    if not spf:
        return [Finding("dns", "HIGH", "SPF missing",
                        "No SPF record — sender can be spoofed in email.")]
    rec = spf[0]
    if "+all" in rec:
        findings.append(Finding("dns", "CRITICAL", "SPF +all",
                                 f"SPF allows any sender (+all): {rec}"))
    elif "?all" in rec:
        findings.append(Finding("dns", "HIGH", "SPF ?all (neutral)",
                                 f"SPF neutral (?all) — no protection: {rec}"))
    elif "~all" in rec:
        findings.append(Finding("dns", "MEDIUM", "SPF ~all (softfail)",
                                 f"SPF softfail (~all) — not strictly enforced: {rec}"))
    elif "-all" in rec:
        findings.append(Finding("dns", "INFO", "SPF -all (hardfail)",
                                 f"SPF properly enforced with -all: {rec}"))
    n = count_spf_lookups(rec)
    if n > 10:
        findings.append(Finding("dns", "HIGH", "SPF exceeds 10 DNS lookups",
                                 f"{n} lookups (top-level) — receivers may permerror, "
                                 f"disabling SPF: {rec}"))
    return findings

def parse_dmarc(txt_records):
    findings = []
    dmarc = [r for r in txt_records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return [Finding("dns", "HIGH", "DMARC missing",
                        "No DMARC record — domain can be spoofed freely.")]
    rec = dmarc[0]
    tags = dict(
        kv.strip().split("=", 1) for kv in rec.split(";")
        if "=" in kv and len(kv.strip().split("=", 1)) == 2)
    p = tags.get("p", "").strip().lower()
    if p == "none":
        findings.append(Finding("dns", "MEDIUM", "DMARC p=none",
                                 f"DMARC is monitor-only (p=none), no enforcement: {rec}"))
    elif p == "quarantine":
        findings.append(Finding("dns", "LOW", "DMARC p=quarantine",
                                 f"DMARC quarantine: {rec}"))
    elif p == "reject":
        findings.append(Finding("dns", "INFO", "DMARC p=reject",
                                 f"DMARC reject (strong): {rec}"))
    if "sp" not in tags:
        findings.append(Finding("dns", "MEDIUM", "DMARC missing subdomain policy",
                                 "No sp= tag — subdomains may be spoofable even if the "
                                 "root domain is protected."))
    if "rua" not in tags:
        findings.append(Finding("dns", "LOW", "DMARC no aggregate reporting",
                                 "No rua= tag — owner receives no aggregate reports "
                                 "(no spoofing visibility)."))
    return findings

MAIL_PROVIDERS = [
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"),
    ("protection.outlook.com", "Microsoft 365"),
    ("pphosted.com", "Proofpoint"),
    ("ppe-hosted.com", "Proofpoint"),
    ("mimecast", "Mimecast"),
    ("cf-emailsecurity.net", "Cloudflare"),
]

def detect_mail_provider(mx_records):
    hosts = " ".join(mx_records).lower()
    for needle, name in MAIL_PROVIDERS:
        if needle in hosts:
            return name
    return None

def parse_email_aux(mta_sts, tlsrpt, bimi, dane):
    findings = []
    findings.append(Finding("dns", "INFO" if mta_sts else "LOW",
                            "MTA-STS " + ("present" if mta_sts else "absent"),
                            "MTA-STS enforces TLS for inbound mail." if not mta_sts
                            else f"MTA-STS record: {mta_sts[0]}"))
    findings.append(Finding("dns", "INFO" if tlsrpt else "LOW",
                            "TLS-RPT " + ("present" if tlsrpt else "absent"),
                            "TLS-RPT reports mail-TLS failures." if not tlsrpt
                            else f"TLS-RPT record: {tlsrpt[0]}"))
    findings.append(Finding("dns", "INFO",
                            "BIMI " + ("present" if bimi else "absent"),
                            f"BIMI record: {bimi[0]}" if bimi else "No BIMI record."))
    findings.append(Finding("dns", "INFO",
                            "DANE/TLSA " + ("present" if dane else "absent"),
                            f"TLSA record present." if dane else "No DANE/TLSA record."))
    return findings

def check_mx(domain, ctx):
    findings = []
    mx = ctx.get("mx", [])
    if not mx:
        findings.append(Finding("dns", "MEDIUM", "No MX records",
                                 "Domain has no mail servers configured."))
        return findings
    provider = detect_mail_provider(mx)
    findings.append(Finding("dns", "INFO", "Mail provider",
                            f"{provider or 'Unknown'} — MX: {', '.join(mx)}"))
    return findings

def check_email_aux(domain, ctx):
    return parse_email_aux(ctx.get("mta_sts", []), ctx.get("tlsrpt", []),
                           ctx.get("bimi", []), ctx.get("tlsa", []))

def check_dmarc(domain, ctx):
    return parse_dmarc(ctx.get("dmarc_txt", []))

COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "dkim", "mail"]

def parse_caa(caa_records):
    if not caa_records:
        return [Finding("dns", "LOW", "CAA absent",
                        "No CAA record — any CA may issue certs for this domain.")]
    return [Finding("dns", "INFO", "CAA present", f"CAA: {', '.join(caa_records)}")]

def parse_dnssec(ds_records, has_rrsig):
    if ds_records or has_rrsig:
        return [Finding("dns", "INFO", "DNSSEC signed",
                        "Zone appears DNSSEC-signed (DS/RRSIG present).")]
    return [Finding("dns", "LOW", "DNSSEC not enabled",
                    "No DS/RRSIG — zone is not DNSSEC-signed.")]

def check_dkim(domain, ctx):
    found = []
    for sel in COMMON_DKIM_SELECTORS:
        recs = dig(f"{sel}._domainkey.{domain}", "TXT")
        if any("v=dkim1" in r.lower() or "k=" in r.lower() for r in parse_txt_records("\n".join(recs))):
            found.append(sel)
    if found:
        return [Finding("dns", "INFO", "DKIM selectors found",
                        f"Selectors: {', '.join(found)}")]
    return [Finding("dns", "LOW", "DKIM not found",
                    "No DKIM found via common selectors (not conclusive — selector "
                    "names are guessed).")]

def check_caa(domain, ctx):
    return parse_caa(ctx.get("caa", []))

def check_dnssec(domain, ctx):
    return parse_dnssec(ctx.get("ds", []), ctx.get("has_rrsig", False))

def check_spf(domain, ctx):
    findings = parse_spf(domain, ctx.get("txt", []))
    # dangling include detection (light DNS reads)
    spf = [r for r in ctx.get("txt", []) if r.lower().startswith("v=spf1")]
    if spf:
        for tok in spf[0].split():
            if tok.lower().startswith("include:"):
                target = tok.split(":", 1)[1]
                if not dig(target, "TXT") and not dig(target, "A"):
                    findings.append(Finding(
                        "dns", "MEDIUM", "Dangling SPF include",
                        f"include:{target} does not resolve — if the SaaS is "
                        f"deprovisioned an attacker could re-register it to send "
                        f"authenticated mail as {domain}."))
    return findings


def _grep_first(raw, *labels):
    for line in raw.splitlines():
        low = line.lower()
        for lab in labels:
            if low.strip().startswith(lab.lower()):
                return line.split(":", 1)[1].strip() if ":" in line else None
    return None


def _parse_date(s):
    if not s:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d", "%d-%b-%Y"):
        try:
            d = datetime.strptime(s.strip(), fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_whois(raw, domain):
    info = {"registrar": None, "created": None, "expiry": None, "tld_note": None}
    if domain.lower().endswith(".lu"):
        info["tld_note"] = (".lu registry (RESTENA) does not expose registrar/date "
                            "fields via WHOIS; using DNS-derived signals only.")
        return info
    info["registrar"] = _grep_first(raw, "Registrar:")
    info["created"] = _parse_date(_grep_first(raw, "Creation Date:", "created:"))
    info["expiry"] = _parse_date(_grep_first(
        raw, "Registry Expiry Date:", "Expiry Date:", "Expiration Date:"))
    return info


SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "HIGH"),
    "content-security-policy": ("CSP", "MEDIUM"),
    "x-frame-options": ("X-Frame-Options", "MEDIUM"),
    "x-content-type-options": ("X-Content-Type-Options", "LOW"),
    "referrer-policy": ("Referrer-Policy", "LOW"),
    "permissions-policy": ("Permissions-Policy", "LOW"),
}

def parse_security_headers(raw):
    low = raw.lower()
    findings = []
    for header, (name, sev) in SECURITY_HEADERS.items():
        if header not in low:
            findings.append(Finding("web", sev, f"{name} missing",
                                     f"Response lacks {name} header."))
    for line in raw.splitlines():
        if line.lower().startswith("strict-transport-security"):
            val = line.split(":", 1)[1].strip().lower()
            issues = []
            m = re.search(r"max-age=(\d+)", val)
            if m and int(m.group(1)) < 31536000:
                issues.append(f"short max-age ({m.group(1)})")
            if "includesubdomains" not in val:
                issues.append("missing includeSubDomains")
            if issues:
                findings.append(Finding("web", "LOW", "HSTS quality",
                                         f"HSTS present but weak: {', '.join(issues)}."))
    return findings

def parse_cookies(raw):
    findings = []
    for line in raw.splitlines():
        if line.lower().startswith("set-cookie:"):
            val = line.split(":", 1)[1]
            low = val.lower()
            missing = [flag for flag, key in
                       (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite"))
                       if key not in low]
            if missing:
                name = val.strip().split("=", 1)[0]
                findings.append(Finding("web", "LOW", "Cookie missing flags",
                                         f"Cookie '{name}' missing: {', '.join(missing)}."))
    return findings

FINGERPRINTS = [
    ("wp-content", "WordPress"), ("wp-includes", "WordPress"),
    ("drupal", "Drupal"), ("joomla", "Joomla"),
    ("cloudflare", "Cloudflare"), ("x-shopify", "Shopify"),
]

def fingerprint(headers, body):
    tech = set()
    blob = (headers + " " + body).lower()
    for needle, name in FINGERPRINTS:
        if needle in blob:
            tech.add(name)
    m = re.search(r'<meta name="generator" content="([^"]+)"', body, re.I)
    if m:
        tech.add(m.group(1).split()[0])
    for line in headers.splitlines():
        ll = line.lower()
        if ll.startswith("server:") or ll.startswith("x-powered-by:"):
            tech.add(line.split(":", 1)[1].strip())
    return sorted(tech)

UA = "Mozilla/5.0 (compatible; passive-recon/1.0; +https://github.com/pparage/passive-recon)"

def fetch_headers(domain, timeout=10):
    rc, out, _ = run(["curl", "-sI", "-L", "-A", UA, "-m", str(timeout),
                      f"https://{domain}"], timeout=timeout + 5)
    return out

def fetch_body(domain, timeout=10):
    rc, out, _ = run(["curl", "-s", "-A", UA, "-m", str(timeout),
                      f"https://{domain}"], timeout=timeout + 5)
    return out[:200000]

def check_web(domain, ctx):
    headers = ctx.get("http_headers") or fetch_headers(domain)
    body = ctx.get("http_body") or fetch_body(domain)
    findings = parse_security_headers(headers) + parse_cookies(headers)
    tech = fingerprint(headers, body)
    if tech:
        findings.append(Finding("web", "INFO", "Tech fingerprint", ", ".join(tech)))
    rc, out, _ = run(["curl", "-sI", "-m", "8", "-A", UA, f"http://{domain}"], timeout=12)
    if "301" not in out.split("\n")[0] and "302" not in out.split("\n")[0] \
            and "location: https://" not in out.lower():
        findings.append(Finding("web", "MEDIUM", "No HTTP->HTTPS redirect",
                                 "Plain HTTP does not redirect to HTTPS."))
    return findings


def backup_candidates(domain):
    base = domain.split(".")[0]
    return [
        f"/{base}.zip", f"/{base}.sql", f"/{base}.tar.gz", f"/{base}.bak",
        "/backup.zip", "/backup.sql", "/backup.tar.gz", "/db.sql", "/dump.sql",
        "/database.sql", "/.DS_Store", "/wp-config.php.bak", "/wp-config.php~",
        "/.env.bak", "/config.php.bak", "/web.config.bak",
    ]


EOL_SOFTWARE = [
    (r"php/?5\.", "PHP 5.x", "PHP 5.x is end-of-life (since 2019) — unpatched security bugs."),
    (r"php/?7\.[0-3]\b", "PHP 7.0-7.3", "PHP 7.0-7.3 are end-of-life — no security patches."),
    (r"apache/2\.2\.", "Apache 2.2", "Apache 2.2 is end-of-life (since 2017)."),
    (r"apache/2\.0\.", "Apache 2.0", "Apache 2.0 is long end-of-life."),
    (r"nginx/0\.", "nginx 0.x", "Ancient nginx 0.x."),
    (r"nginx/1\.[0-9]\b", "nginx 1.0-1.9", "Very old nginx (1.0-1.9 series)."),
    (r"openssl/1\.0", "OpenSSL 1.0.x", "OpenSSL 1.0.x is end-of-life."),
    (r"iis/[1-6]\.", "IIS <=6", "Legacy end-of-life IIS version."),
]


def parse_outdated(headers, body):
    blob = (headers + " " + body).lower()
    findings = []
    for pat, name, msg in EOL_SOFTWARE:
        if re.search(pat, blob):
            findings.append(Finding("web", "MEDIUM", f"Outdated software: {name}", msg))
    return findings


def parse_cors(headers, test_origin):
    low = headers.lower()
    acao = None
    for line in headers.splitlines():
        if line.lower().startswith("access-control-allow-origin:"):
            acao = line.split(":", 1)[1].strip()
    if not acao:
        return []
    creds = "access-control-allow-credentials: true" in low
    if acao == test_origin and creds:
        return [Finding("web", "HIGH", "CORS reflects arbitrary origin with credentials",
                        "Access-Control-Allow-Origin reflects any Origin AND "
                        "Allow-Credentials:true — enables cross-origin data theft.")]
    if acao == "*" and creds:
        return [Finding("web", "MEDIUM", "CORS wildcard with credentials",
                        "ACAO:* combined with Allow-Credentials:true (invalid but risky).")]
    if acao == test_origin:
        return [Finding("web", "LOW", "CORS reflects arbitrary origin",
                        "ACAO reflects any Origin (no credentials) — limited risk.")]
    return []


def is_dir_listing(body):
    return "<title>Index of /" in body or ">Index of /<" in body


DIR_LISTING_PATHS = ["/uploads/", "/images/", "/files/", "/backup/", "/assets/", "/.git/"]


def is_wordpress(headers, body):
    blob = (headers + " " + body).lower()
    return ("wp-content" in blob or "wp-includes" in blob or "wp-json" in blob
            or 'content="wordpress' in blob)


def parse_wp_version(body):
    m = re.search(r'name="generator"\s+content="WordPress ([0-9.]+)"', body, re.I)
    return m.group(1) if m else None


def check_wordpress(domain, ctx):
    headers = ctx.get("http_headers") or fetch_headers(domain)
    body = ctx.get("http_body") or fetch_body(domain)
    if not is_wordpress(headers, body):
        return [Finding("wordpress", "INFO", "Not WordPress",
                        "Site does not appear to run WordPress; WP checks skipped.")]
    findings = [Finding("wordpress", "INFO", "WordPress detected", "Site runs WordPress.")]
    ver = parse_wp_version(body)
    if ver:
        findings.append(Finding("wordpress", "LOW", "WordPress version disclosed",
                                f"Version {ver} disclosed via generator meta — aids targeted exploits."))
    # readme.html (leaks version)
    rc, code, _ = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "6",
                       f"https://{domain}/readme.html"], timeout=9)
    if code.strip() == "200":
        findings.append(Finding("wordpress", "LOW", "readme.html accessible",
                                "/readme.html is exposed — discloses the WordPress version."))
    # xmlrpc.php enabled
    rc, out, _ = run(["curl", "-s", "-m", "6", "-A", UA, f"https://{domain}/xmlrpc.php"], timeout=9)
    if "XML-RPC server accepts POST requests only" in out:
        findings.append(Finding("wordpress", "MEDIUM", "xmlrpc.php enabled",
                                "/xmlrpc.php is enabled — enables credential brute-force "
                                "amplification and pingback DDoS/SSRF."))
    # exposed debug log
    rc, code, _ = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "6",
                       f"https://{domain}/wp-content/debug.log"], timeout=9)
    if code.strip() == "200":
        findings.append(Finding("wordpress", "HIGH", "wp-content/debug.log exposed",
                                "/wp-content/debug.log is publicly readable — leaks paths, "
                                "errors, and sometimes secrets."))
    # user enumeration via REST API
    rc, out, _ = run(["curl", "-s", "-m", "6", "-A", UA,
                      f"https://{domain}/wp-json/wp/v2/users"], timeout=9)
    if out.strip().startswith("[") and '"slug"' in out:
        users = re.findall(r'"slug":"([^"]+)"', out)
        if users:
            findings.append(Finding("wordpress", "MEDIUM", "User enumeration (REST API)",
                                    f"/wp-json/wp/v2/users leaks usernames: {', '.join(users[:10])}"))
    # author enumeration via ?author=1 redirect
    rc, out, _ = run(["curl", "-s", "-I", "-m", "6", "-A", UA,
                      f"https://{domain}/?author=1"], timeout=9)
    m = re.search(r"location:.*?/author/([^/\s]+)", out, re.I)
    if m:
        findings.append(Finding("wordpress", "LOW", "Author enumeration (?author=1)",
                                f"?author=1 redirects to author slug '{m.group(1)}'."))
    return findings


def _size_baseline(domain):
    """Byte size of a known-missing path, for soft-404 comparison."""
    rc, base, _ = run(["curl", "-s", "-o", "/dev/null", "-w", "%{size_download}",
                       "-m", "8", f"https://{domain}/zz-nonexistent-{os.getpid()}"], timeout=10)
    return base.strip()

def check_backup_files(domain, ctx):
    findings = []
    baseline = _size_baseline(domain)
    for path in backup_candidates(domain):
        rc, out, _ = run(["curl", "-s", "-o", "/dev/null",
                          "-w", "%{http_code}|%{size_download}", "-m", "6",
                          f"https://{domain}{path}"], timeout=9)
        parts = out.split("|")
        code, size = (parts + ["000", "0"])[:2]
        if code == "200" and size != baseline and size != "0":
            sev = "CRITICAL" if any(path.endswith(e) for e in
                                    (".sql", ".bak", ".env.bak", "config.php.bak")) else "HIGH"
            findings.append(Finding("exposure", sev, f"Exposed backup/sensitive file: {path}",
                                     f"HTTP 200, {size} bytes — may leak source, credentials, or data."))
    return findings


def check_dir_listing(domain, ctx):
    findings = []
    for path in DIR_LISTING_PATHS:
        rc, body, _ = run(["curl", "-s", "-m", "6", "-A", UA, f"https://{domain}{path}"], timeout=9)
        if is_dir_listing(body):
            findings.append(Finding("exposure", "MEDIUM", f"Directory listing: {path}",
                                     f"{path} returns an open 'Index of' directory listing."))
    return findings


def check_outdated_software(domain, ctx):
    headers = ctx.get("http_headers") or fetch_headers(domain)
    body = ctx.get("http_body") or fetch_body(domain)
    return parse_outdated(headers, body)


def check_cors(domain, ctx):
    origin = "https://evil.example.com"
    rc, out, _ = run(["curl", "-s", "-I", "-m", "8", "-A", UA,
                      "-H", f"Origin: {origin}", f"https://{domain}"], timeout=12)
    return parse_cors(out, origin)


def parse_cert_dates(raw):
    findings = []
    m = re.search(r"notAfter=(.+)", raw)
    if m:
        try:
            exp = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            exp = exp.replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(Finding("tls", "CRITICAL", "Certificate expired",
                                         f"Cert expired {-days} days ago ({exp.date()})."))
            elif days < 30:
                findings.append(Finding("tls", "HIGH", "Certificate expiring soon",
                                         f"Cert expires in {days} days ({exp.date()})."))
            else:
                findings.append(Finding("tls", "INFO", "Certificate validity",
                                         f"Cert valid until {exp.date()} ({days} days)."))
        except ValueError:
            pass
    return findings


def parse_nmap_ciphers(out):
    findings = []
    for proto, label in (("TLSv1.0", "TLS 1.0"), ("TLSv1.1", "TLS 1.1")):
        if re.search(rf"^\|\s+{re.escape(proto)}:", out, re.M):
            findings.append(Finding("tls", "HIGH", f"Deprecated {label}",
                                     f"Server accepts deprecated {label}."))
    return findings


def check_tls(domain, ctx):
    findings = []
    rc, out, _ = run(["bash", "-c",
        f"echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null "
        f"| openssl x509 -noout -dates -issuer -subject"], timeout=15)
    findings += parse_cert_dates(out)
    issuer = _grep_first(out, "issuer=")
    subject = _grep_first(out, "subject=")
    if issuer and subject and issuer == subject:
        findings.append(Finding("tls", "HIGH", "Self-signed certificate",
                                 f"Issuer equals subject: {issuer}"))
    rc, nout, _ = run(["nmap", "--script", "ssl-enum-ciphers", "-p", "443",
                       domain], timeout=120)
    findings += parse_nmap_ciphers(nout)
    return findings


def check_whois(domain, ctx):
    rc, out, _ = run(["whois", domain], timeout=20)
    info = parse_whois(out, domain)
    findings = []
    if info["tld_note"]:
        findings.append(Finding("whois", "INFO", "WHOIS (.lu)", info["tld_note"]))
        return findings
    if info["registrar"]:
        findings.append(Finding("whois", "INFO", "Registrar", info["registrar"]))
    if info["created"]:
        age_days = (datetime.now(timezone.utc) - info["created"]).days
        findings.append(Finding("whois", "INFO", "Domain age",
                                f"Created {info['created'].date()} ({age_days} days old)."))
    if info["expiry"]:
        days_left = (info["expiry"] - datetime.now(timezone.utc)).days
        sev = "HIGH" if days_left < 30 else "INFO"
        findings.append(Finding("whois", sev, "Domain expiry",
                                f"Expires {info['expiry'].date()} ({days_left} days)."))
    return findings


SENSITIVE_PATHS = [
    "/.env", "/.git/config", "/robots.txt", "/sitemap.xml",
    "/wp-admin", "/wp-json/wp/v2/users", "/wp-json",
    "/admin", "/api", "/swagger", "/graphql",
    "/.well-known/security.txt", "/server-status", "/server-info",
]
TAKEOVER_FINGERPRINTS = [
    "there isn't a github pages site here", "nosuchbucket",
    "no such app", "herokucdn.com/error-pages/no-such-app.html",
    "the specified bucket does not exist", "fastly error: unknown domain",
]


def path_severity(path, code):
    if path in ("/.env", "/.git/config") and code == "200":
        return "CRITICAL"
    if path in ("/wp-json/wp/v2/users", "/graphql", "/swagger", "/server-status") and code == "200":
        return "HIGH"
    if path in ("/wp-admin", "/admin") and code in ("200", "301", "302"):
        return "MEDIUM"
    return "INFO"


def takeover_match(body):
    low = body.lower()
    return any(fp in low for fp in TAKEOVER_FINGERPRINTS)


def check_exposure(domain, ctx, opts):
    findings = []
    baseline = _size_baseline(domain)
    for path in SENSITIVE_PATHS:
        rc, out, _ = run(["curl", "-s", "-o", "/dev/null",
                          "-w", "%{http_code}|%{size_download}", "-m", "6",
                          f"https://{domain}{path}"], timeout=9)
        parts = out.split("|")
        code, size = (parts + ["000", "0"])[:2]
        if code in ("200", "301", "302", "403"):
            if code == "200" and size == baseline:
                continue
            findings.append(Finding("exposure", path_severity(path, code),
                                     f"Path accessible: {path}",
                                     f"HTTP {code}, {size} bytes."))
    for ns in ctx.get("ns", []):
        rc, out, _ = run(["dig", "AXFR", domain, f"@{ns.rstrip('.')}"], timeout=12)
        if "XFR size" in out or re.search(r"\bIN\s+SOA\b.*\n.*\bIN\b", out):
            findings.append(Finding("exposure", "HIGH", "Zone transfer allowed",
                                     f"Nameserver {ns} permits AXFR — full DNS zone dump."))
    if opts.get("buckets"):
        findings += check_buckets(domain, ctx)
    return findings


RISKY_PORTS = {3389: "RDP", 445: "SMB", 3306: "MySQL", 27017: "MongoDB",
               9200: "Elasticsearch", 5432: "PostgreSQL", 23: "Telnet"}


def parse_shodan(raw, ip):
    findings = []
    try:
        data = _json.loads(raw)
    except Exception:
        return findings
    for port in data.get("ports", []):
        if port in RISKY_PORTS:
            findings.append(Finding("passive-dns", "HIGH", f"Exposed {RISKY_PORTS[port]}",
                                     f"{ip}: port {port} ({RISKY_PORTS[port]}) indexed by "
                                     f"Shodan (as last seen — verify)."))
    return findings


def check_shodan(domain, ctx, key):
    findings = []
    for ip in ctx.get("ips", []):
        rc, out, _ = run(["curl", "-s", "-m", "15",
                          f"https://api.shodan.io/shodan/host/{ip}?key={key}"], timeout=20)
        findings += parse_shodan(out, ip)
    return findings


def check_buckets(domain, ctx):
    findings = []
    base = domain.split(".")[0]
    candidates = {base, f"{base}-backup", f"{base}-assets", f"{base}-static"}
    for name in candidates:
        url = f"https://{name}.s3.amazonaws.com"
        rc, out, _ = run(["curl", "-s", "-m", "6", url], timeout=9)
        if "<ListBucketResult" in out:
            findings.append(Finding("exposure", "HIGH", "Public S3 bucket",
                                     f"{url} lists contents publicly."))
        elif "NoSuchBucket" not in out and "AccessDenied" in out:
            findings.append(Finding("exposure", "INFO", "S3 bucket exists (private)",
                                     f"{url} exists but access denied."))
    return findings


def check_takeover(domain, ctx):
    findings = []
    for sub in ctx.get("subdomains", [])[:50]:
        cname = dig(sub, "CNAME")
        if not cname:
            continue
        target = cname[0].rstrip(".")
        rc, ans, _ = run(["dig", "+noall", "+comments", target, "A"], timeout=8)
        if "status: NXDOMAIN" in ans:
            findings.append(Finding("exposure", "HIGH", "Dangling CNAME (takeover risk)",
                                     f"{sub} -> {target} (NXDOMAIN)."))
            continue
        rc, body, _ = run(["curl", "-s", "-m", "6", "-A", UA, f"https://{sub}"], timeout=9)
        if takeover_match(body):
            findings.append(Finding("exposure", "HIGH", "Subdomain takeover fingerprint",
                                     f"{sub} -> {target} returns unclaimed-service page."))
    return findings


DEV_LEAK_PATTERNS = {"dev", "staging", "stage", "test", "uat", "qa", "preprod",
                     "internal", "intranet", "vpn", "jenkins", "gitlab", "git",
                     "jira", "backup", "old", "demo", "sandbox", "beta"}


def parse_dev_leak(subdomains):
    hits = []
    for sub in subdomains:
        first = sub.split(".")[0]
        tokens = re.split(r"[-_]", first)
        if any(t in DEV_LEAK_PATTERNS for t in tokens):
            hits.append(sub)
    hits = sorted(set(hits))
    if hits:
        return [Finding("recon", "MEDIUM", "Non-production hostnames exposed",
                        f"{len(hits)} dev/staging/internal-looking subdomains in CT logs: "
                        f"{', '.join(hits[:15])}{' ...' if len(hits) > 15 else ''} — "
                        f"these are often less hardened and a common entry point.")]
    return []


def check_dev_leak(domain, ctx):
    return parse_dev_leak(ctx.get("subdomains", []))


TYPO_TLDS = ["com", "net", "org", "co", "io", "info", "biz", "online", "site", "app", "xyz"]


def typo_candidates(domain):
    parts = domain.split(".")
    name = parts[0]
    tld = ".".join(parts[1:]) if len(parts) > 1 else "com"
    cands = set()
    # character omission
    for i in range(len(name)):
        c = name[:i] + name[i+1:]
        if c:
            cands.add(f"{c}.{tld}")
    # adjacent transposition
    for i in range(len(name) - 1):
        cands.add(f"{name[:i]}{name[i+1]}{name[i]}{name[i+2:]}.{tld}")
    # character doubling
    for i in range(len(name)):
        cands.add(f"{name[:i]}{name[i]}{name[i:]}.{tld}")
    # hyphen insertion
    for i in range(1, len(name)):
        cands.add(f"{name[:i]}-{name[i:]}.{tld}")
    # TLD swaps (keep same name, alternate TLD)
    for alt in TYPO_TLDS:
        cands.add(f"{name}.{alt}")
    cands.discard(domain)
    return sorted(cands)[:100]


def _is_registered(candidate):
    return bool(dig(candidate, "A", timeout=5) or dig(candidate, "NS", timeout=5))


def check_typosquat(domain, ctx):
    cands = typo_candidates(domain)
    registered = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        for cand, reg in zip(cands, ex.map(_is_registered, cands)):
            if reg:
                registered.append(cand)
    registered.sort()
    if registered:
        return [Finding("typosquat", "MEDIUM", "Registered lookalike domains",
                        f"{len(registered)} typosquat/lookalike domains are registered: "
                        f"{', '.join(registered[:15])}{' ...' if len(registered) > 15 else ''} — "
                        f"potential phishing infrastructure targeting your brand.")]
    return [Finding("typosquat", "INFO", "Typosquat scan",
                    f"No registered lookalike domains found among {len(cands)} generated candidates.")]


PASSIVE_GROUPS = ["dns", "whois", "crtsh", "typosquat"]
ACTIVE_GROUPS = ["web", "tls", "exposure", "wordpress"]
ALL_GROUPS = PASSIVE_GROUPS + ACTIVE_GROUPS


def enabled_groups(opts):
    groups = PASSIVE_GROUPS[:] if opts.get("passive_only") else ALL_GROUPS[:]
    if opts.get("no_crtsh") and "crtsh" in groups:
        groups.remove("crtsh")
    if opts.get("only"):
        wanted = set(opts["only"].split(","))
        groups = [g for g in groups if g in wanted]
    return groups


def bucket_by_severity(findings):
    buckets = {s: [] for s in SEVERITY_ORDER}
    for f in findings:
        buckets.setdefault(f.severity, []).append(f)
    return buckets


def gather_context(domain, opts):
    """Fetch shared raw data once, so checks don't re-query."""
    ctx = {}
    ctx["txt"] = _dig_txt(domain, timeout=10)
    ctx["dmarc_txt"] = _dig_txt(f"_dmarc.{domain}", timeout=10)
    ctx["ips"] = dig(domain, "A")
    ctx["mx"] = dig(domain, "MX")
    ctx["ns"] = dig(domain, "NS")
    ctx["caa"] = dig(domain, "CAA")
    ctx["ds"] = dig(domain, "DS")
    _, full, _ = run(["dig", "+dnssec", domain, "A"], timeout=10)
    ctx["has_rrsig"] = "RRSIG" in full
    ctx["mta_sts"] = _dig_txt(f"_mta-sts.{domain}")
    ctx["tlsrpt"] = _dig_txt(f"_smtp._tls.{domain}")
    ctx["bimi"] = _dig_txt(f"default._bimi.{domain}")
    ctx["tlsa"] = dig(f"_443._tcp.{domain}", "TLSA")
    _http_groups = ("web", "exposure", "wordpress")
    if not opts.get("passive_only") and any(g in opts.get("_groups", ALL_GROUPS) for g in _http_groups):
        ctx["http_headers"] = fetch_headers(domain)
        ctx["http_body"] = fetch_body(domain)
    return ctx


GROUP_CHECKS = {
    "dns": ["check_spf", "check_dmarc", "check_mx", "check_email_aux",
            "check_dkim", "check_caa", "check_dnssec"],
    "whois": ["check_whois"],
    "crtsh": ["check_crtsh", "check_dev_leak"],
    "web": ["check_web", "check_outdated_software", "check_cors"],
    "tls": ["check_tls"],
    "exposure": ["check_exposure_wrapper", "check_takeover", "check_backup_files", "check_dir_listing"],
    "wordpress": ["check_wordpress"],
    "typosquat": ["check_typosquat"],
}


def check_exposure_wrapper(domain, ctx, opts=None):
    return check_exposure(domain, ctx, opts or {})


def scan_domain(domain, description, opts):
    groups = enabled_groups(opts)
    opts = {**opts, "_groups": groups}
    ctx = gather_context(domain, opts)
    findings = []
    # ALL_GROUPS order guarantees crtsh runs before exposure (check_takeover reads
    # ctx["subdomains"] populated by check_crtsh).
    ordered = [g for g in ALL_GROUPS if g in groups]
    for g in ordered:
        for fn_name in GROUP_CHECKS[g]:
            fn = globals()[fn_name]
            try:
                if fn_name in ("check_exposure_wrapper",):
                    findings += fn(domain, ctx, opts)
                else:
                    findings += fn(domain, ctx)
            except Exception as e:
                findings.append(Finding(g, "WARN", f"{fn_name} errored", str(e)))
    return {
        "domain": domain, "description": description,
        "score": score_findings(findings),
        "findings": [asdict(f) for f in findings],
        "subdomains": ctx.get("subdomains", []),
        "meta": {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "mode": "passive-only" if opts.get("passive_only") else "non-intrusive",
            "groups": groups,
        },
    }


def parse_crtsh(raw, domain):
    subs = set()
    try:
        for entry in _json.loads(raw):
            for n in entry.get("name_value", "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n and n != domain and n.endswith(domain):
                    subs.add(n)
    except Exception:
        pass
    return sorted(subs)


def check_crtsh(domain, ctx):
    rc, out, _ = run(["curl", "-s", "-m", "30",
                      f"https://crt.sh/?q=%25.{domain}&output=json"], timeout=35)
    subs = parse_crtsh(out, domain)
    ctx["subdomains"] = subs
    if subs:
        return [Finding("recon", "INFO", "Subdomains (crt.sh)",
                        f"{len(subs)} subdomains in CT logs: "
                        f"{', '.join(subs[:10])}{' ...' if len(subs) > 10 else ''}")]
    return [Finding("recon", "INFO", "Subdomains (crt.sh)", "No CT-log subdomains found.")]


SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "⚪", "INFO": "ℹ️", "WARN": "⚠️"}


def print_domain_report(result):
    print(f"\n{'#'*64}")
    print(f"# {result['domain']} — Risk Score: {result['score']}")
    if result.get("description"):
        print(f"# {result['description']}")
    print(f"{'#'*64}")
    findings = [Finding(**f) for f in result["findings"]]
    buckets = bucket_by_severity(findings)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        if buckets[sev]:
            print(f"\n  {SEV_ICON[sev]} {sev}:")
            for f in buckets[sev]:
                print(f"     - [{f.title}] {f.detail}")
    if buckets["INFO"]:
        print(f"\n  {len(buckets['INFO'])} INFO findings (see JSON).")
    if buckets["WARN"]:
        print(f"  {len(buckets['WARN'])} checks errored (WARN).")
    subs = result.get("subdomains", [])
    if subs:
        print(f"\n  Subdomains: {len(subs)}")


def print_ranking(results):
    results = sorted(results, key=lambda r: r["score"], reverse=True)
    print(f"\n{'='*72}\nFINAL RANKING — by risk score\n{'='*72}")
    print(f"{'Rank':<5}{'Score':<7}{'Domain':<28}{'C/H/M':<10}Description")
    print("-" * 72)
    for i, r in enumerate(results, 1):
        b = bucket_by_severity([Finding(**f) for f in r["findings"]])
        chm = f"{len(b['CRITICAL'])}/{len(b['HIGH'])}/{len(b['MEDIUM'])}"
        print(f"{i:<5}{r['score']:<7}{r['domain']:<28}{chm:<10}{r.get('description','')}")


def write_json(result, json_dir):
    os.makedirs(json_dir, exist_ok=True)
    path = os.path.join(json_dir, f"{result['domain']}.json")
    with open(path, "w") as f:
        _json.dump(result, f, indent=2, default=str)
    return path


def collect_targets(domains, file_path):
    targets = []
    for d in domains:
        targets.append((d.strip().lower(), ""))
    if file_path:
        with open(file_path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "|" in line:
                    dom, desc = line.split("|", 1)
                    targets.append((dom.strip().lower(), desc.strip()))
                else:
                    targets.append((line.lower(), ""))
    return targets


def build_parser():
    p = argparse.ArgumentParser(
        description="Passive, non-intrusive domain security assessment CLI.")
    p.add_argument("domains", nargs="*", help="domains to scan")
    p.add_argument("--file", help="file of targets ('domain' or 'domain | description')")
    p.add_argument("--passive-only", action="store_true",
                   help="packet-free OSINT only (no HTTP/TLS/nmap/AXFR)")
    p.add_argument("--only", help="comma-separated groups: dns,whois,crtsh,web,tls,exposure,wordpress")
    p.add_argument("--buckets", action="store_true", help="enable cloud-bucket existence check")
    p.add_argument("--no-crtsh", action="store_true", help="skip crt.sh enumeration")
    p.add_argument("--json-dir", default="./recon_results", help="output dir for JSON")
    p.add_argument("--timeout", type=int, default=10, help="per-probe timeout seconds")
    p.add_argument("--shodan-key", help="optional Shodan API key for passive port data")
    p.add_argument("--user-agent", default=UA,
                   help="Override the HTTP User-Agent sent on web/TLS probes.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    global UA
    UA = args.user_agent
    targets = collect_targets(args.domains, args.file)
    if not targets:
        build_parser().error("no targets given (positional domains or --file)")
    if args.only:
        unknown = set(args.only.split(",")) - set(ALL_GROUPS)
        if unknown:
            build_parser().error(
                f"--only: unknown group(s) {', '.join(sorted(unknown))}; "
                f"valid groups: {', '.join(ALL_GROUPS)}")
    tools = detect_tools()
    missing = [t for t, present in tools.items() if not present]
    if missing:
        print(f"⚠️  Missing tools (some checks skipped): {', '.join(missing)}")
    opts = {"passive_only": args.passive_only, "buckets": args.buckets,
            "only": args.only, "no_crtsh": args.no_crtsh}
    results = []
    for domain, desc in targets:
        print(f"\n=== Scanning {domain} ===")
        try:
            result = scan_domain(domain, desc, dict(opts))
            if args.shodan_key:
                import socket
                try:
                    ips = socket.gethostbyname_ex(domain)[2]
                except Exception:
                    ips = []
                extra = check_shodan(domain, {"ips": ips}, args.shodan_key)
                result["findings"].extend(asdict(f) for f in extra)
                result["score"] = score_findings([Finding(**f) for f in result["findings"]])
            results.append(result)
            print_domain_report(result)
            write_json(result, args.json_dir)
        except Exception as e:
            print(f"ERROR scanning {domain}: {e}")
    if len(results) > 1:
        print_ranking(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
