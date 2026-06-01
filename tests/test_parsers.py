# tests/test_parsers.py
import datetime, importlib.util, pathlib
spec = importlib.util.spec_from_file_location(
    "pr", pathlib.Path(__file__).parent.parent / "passive_recon.py")
pr = importlib.util.module_from_spec(spec); spec.loader.exec_module(pr)

FIX = pathlib.Path(__file__).parent / "fixtures"

def test_finding_and_weight():
    f = pr.Finding(category="dns", severity="HIGH", title="t", detail="d")
    assert f.severity == "HIGH"
    assert pr.SEVERITY_WEIGHT["CRITICAL"] == 5
    assert pr.score_findings([f, pr.Finding("dns", "CRITICAL", "x", "y")]) == 8

def test_clean_txt_records():
    raw = '"v=spf1 include:_spf.google.com " "~all"\n"google-site-verification=abc"'
    recs = pr.parse_txt_records(raw)
    assert "v=spf1 include:_spf.google.com ~all" in recs
    assert "google-site-verification=abc" in recs

def test_spf_missing():
    fs = pr.parse_spf("example.com", [])
    assert any(f.severity == "HIGH" and "SPF" in f.title for f in fs)

def test_spf_softfail():
    fs = pr.parse_spf("example.com", ["v=spf1 include:_spf.google.com ~all"])
    assert any(f.severity == "MEDIUM" for f in fs)

def test_spf_plus_all_critical():
    fs = pr.parse_spf("example.com", ["v=spf1 +all"])
    assert any(f.severity == "CRITICAL" for f in fs)

def test_spf_lookup_count():
    rec = "v=spf1 " + " ".join(f"include:h{i}.com" for i in range(11)) + " -all"
    n = pr.count_spf_lookups(rec)
    assert n == 11

def test_dmarc_missing():
    fs = pr.parse_dmarc([])
    assert any(f.severity == "HIGH" for f in fs)

def test_dmarc_p_none():
    fs = pr.parse_dmarc(["v=DMARC1; p=none; rua=mailto:r@x.com"])
    assert any(f.severity == "MEDIUM" and "p=none" in f.detail for f in fs)

def test_dmarc_reject_no_subpolicy():
    fs = pr.parse_dmarc(["v=DMARC1; p=reject"])
    assert any("sp=" in f.detail for f in fs)
    assert any("rua" in f.detail.lower() for f in fs)

def test_mail_provider_detection():
    assert pr.detect_mail_provider(["10 aspmx.l.google.com."]) == "Google Workspace"
    assert pr.detect_mail_provider(["0 x-com.mail.protection.outlook.com."]) == "Microsoft 365"
    assert pr.detect_mail_provider(["10 mx.pphosted.com."]) == "Proofpoint"
    assert pr.detect_mail_provider(["5 mail.unknownhost.net."]) is None

def test_email_aux_records():
    fs = pr.parse_email_aux(mta_sts=[], tlsrpt=[], bimi=[], dane=[])
    assert all(f.severity in ("INFO", "LOW") for f in fs)

def test_caa_absent():
    fs = pr.parse_caa([])
    assert any(f.severity == "LOW" for f in fs)

def test_dnssec_signed():
    fs = pr.parse_dnssec(ds_records=["12345 13 2 ABCD"], has_rrsig=True)
    assert any(f.severity == "INFO" and "signed" in f.detail.lower() for f in fs)

def test_dnssec_unsigned():
    fs = pr.parse_dnssec(ds_records=[], has_rrsig=False)
    assert any(f.severity == "LOW" for f in fs)

def test_whois_com_parse():
    raw = (FIX / "whois_com.txt").read_text()
    info = pr.parse_whois(raw, "github.com")
    assert info["registrar"]
    assert info["created"] is not None
    assert info["expiry"] is not None

def test_whois_lu_returns_note():
    raw = (FIX / "whois_lu.txt").read_text()
    info = pr.parse_whois(raw, "luxembourg.lu")
    assert info["tld_note"]

def test_security_headers_missing():
    raw = "HTTP/2 200\nserver: nginx\n"
    fs = pr.parse_security_headers(raw)
    titles = [f.title for f in fs]
    assert "HSTS missing" in titles
    assert "CSP missing" in titles

def test_hsts_quality():
    raw = "HTTP/2 200\nstrict-transport-security: max-age=300\n"
    fs = pr.parse_security_headers(raw)
    assert any("includeSubDomains" in f.detail for f in fs if f.title.startswith("HSTS"))

def test_cookie_flags():
    raw = "HTTP/2 200\nset-cookie: id=abc; Path=/\n"
    fs = pr.parse_cookies(raw)
    assert any("HttpOnly" in f.detail and f.severity in ("LOW", "MEDIUM") for f in fs)

def test_fingerprint():
    headers = "server: Apache\nx-powered-by: PHP/7.4\n"
    body = '<meta name="generator" content="WordPress 6.1"> wp-content/themes'
    tech = pr.fingerprint(headers, body)
    assert "WordPress" in tech and "PHP/7.4" in " ".join(tech)

def test_cert_expiry_parse():
    raw = "notBefore=Jan  1 00:00:00 2025 GMT\nnotAfter=Jan  1 00:00:00 2020 GMT\n"
    fs = pr.parse_cert_dates(raw)
    assert any(f.severity in ("HIGH", "CRITICAL") for f in fs)

def test_nmap_legacy_tls():
    nmap_out = """
| ssl-enum-ciphers:
|   TLSv1.0:
|     ciphers:
|   TLSv1.2:
|     ciphers:
"""
    fs = pr.parse_nmap_ciphers(nmap_out)
    assert any("TLS 1.0" in f.detail and f.severity == "HIGH" for f in fs)

def test_path_severity():
    assert pr.path_severity("/.env", "200") == "CRITICAL"
    assert pr.path_severity("/.git/config", "200") == "CRITICAL"
    assert pr.path_severity("/wp-admin", "301") == "MEDIUM"
    assert pr.path_severity("/robots.txt", "200") == "INFO"

def test_takeover_fingerprint():
    assert pr.takeover_match("There isn't a GitHub Pages site here.")
    assert pr.takeover_match("NoSuchBucket")
    assert not pr.takeover_match("welcome to our homepage")

def test_crtsh_parse():
    data = '[{"name_value":"*.example.com\\nwww.example.com"},{"name_value":"example.com"}]'
    subs = pr.parse_crtsh(data, "example.com")
    assert "www.example.com" in subs
    assert "*.example.com" not in subs
    assert "example.com" not in subs

def test_bucket_by_severity():
    fs = [pr.Finding("dns", "HIGH", "a", "x"), pr.Finding("dns", "INFO", "b", "y"),
          pr.Finding("tls", "CRITICAL", "c", "z")]
    buckets = pr.bucket_by_severity(fs)
    assert len(buckets["CRITICAL"]) == 1
    assert len(buckets["HIGH"]) == 1

def test_passive_only_excludes_active_groups():
    groups = pr.enabled_groups({"passive_only": True, "only": None, "buckets": False})
    assert "web" not in groups and "tls" not in groups and "exposure" not in groups
    assert "dns" in groups and "crtsh" in groups and "whois" in groups

def test_only_filters_groups():
    groups = pr.enabled_groups({"passive_only": False, "only": "dns,tls"})
    assert set(groups) == {"dns", "tls"}

def test_terminal_report_contains_severities(capsys):
    result = {"domain": "x.com", "description": "d", "score": 8,
              "findings": [{"category": "dns", "severity": "CRITICAL", "title": "c", "detail": "y"},
                           {"category": "dns", "severity": "LOW", "title": "lowtitle", "detail": "lowdetail"},
                           {"category": "dns", "severity": "INFO", "title": "infotitle", "detail": "infodetail"}],
              "subdomains": ["a.x.com"]}
    pr.print_domain_report(result)
    out = capsys.readouterr().out
    assert "x.com" in out and "CRITICAL" in out and "8" in out
    # LOW findings print in full; INFO is only summarized
    assert "LOW" in out and "lowtitle" in out
    assert "infotitle" not in out and "1 INFO findings" in out

def test_json_written(tmp_path):
    result = {"domain": "x.com", "description": "", "score": 0, "findings": [], "subdomains": []}
    path = pr.write_json(result, str(tmp_path))
    assert pathlib.Path(path).exists()

def test_parse_targets_from_args():
    targets = pr.collect_targets(["a.com", "b.lu"], None)
    assert ("a.com", "") in targets and ("b.lu", "") in targets

def test_parse_targets_from_file(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("a.com | shop\n# comment\nb.lu\n")
    targets = pr.collect_targets([], str(f))
    assert ("a.com", "shop") in targets and ("b.lu", "") in targets
    assert all(not d.startswith("#") for d, _ in targets)

def test_shodan_parse():
    data = '{"ports":[3389,443],"data":[{"port":3389,"product":"RDP"}]}'
    fs = pr.parse_shodan(data, "1.2.3.4")
    assert any("3389" in f.detail and f.severity in ("HIGH", "MEDIUM") for f in fs)

def test_only_rejects_unknown_group():
    import pytest
    with pytest.raises(SystemExit):
        pr.main(["example.com", "--only", "wbe"])

def test_backup_candidates():
    cands = pr.backup_candidates("example.com")
    assert "/example.sql" in cands and "/backup.zip" in cands and "/.DS_Store" in cands

def test_parse_outdated():
    fs = pr.parse_outdated("server: Apache/2.2.15\nx-powered-by: PHP/5.6.40\n", "")
    titles = " ".join(f.title for f in fs)
    assert "Apache 2.2" in titles and "PHP 5" in titles

def test_parse_outdated_modern_clean():
    fs = pr.parse_outdated("server: nginx/1.24.0\nx-powered-by: PHP/8.2\n", "")
    assert fs == []

def test_parse_cors_reflect_creds():
    headers = "HTTP/2 200\naccess-control-allow-origin: https://evil.example.com\naccess-control-allow-credentials: true\n"
    fs = pr.parse_cors(headers, "https://evil.example.com")
    assert any(f.severity == "HIGH" for f in fs)

def test_parse_cors_clean():
    fs = pr.parse_cors("HTTP/2 200\n", "https://evil.example.com")
    assert fs == []

def test_parse_dir_listing():
    body = "<html><head><title>Index of /uploads</title></head><body>Index of /uploads</body></html>"
    assert pr.is_dir_listing(body) is True
    assert pr.is_dir_listing("<html>welcome</html>") is False

def test_is_wordpress():
    assert pr.is_wordpress("server: nginx\n", '<link href="/wp-content/themes/x/style.css">') is True
    assert pr.is_wordpress("", '<meta name="generator" content="WordPress 6.4.2">') is True
    assert pr.is_wordpress("server: nginx\n", "<html>plain site</html>") is False

def test_parse_wp_version():
    assert pr.parse_wp_version('<meta name="generator" content="WordPress 6.4.2" />') == "6.4.2"
    assert pr.parse_wp_version("<html>no version</html>") is None

def test_parse_dev_leak():
    subs = ["www.example.com", "dev.example.com", "staging.example.com",
            "digital.example.com", "vpn.example.com"]
    fs = pr.parse_dev_leak(subs)
    assert any(f.severity == "MEDIUM" for f in fs)
    detail = " ".join(f.detail for f in fs)
    assert "dev.example.com" in detail and "staging.example.com" in detail and "vpn.example.com" in detail
    # 'digital' must NOT be flagged as a 'git'/'dev' hit (token match, not substring)
    assert "digital.example.com" not in detail

def test_parse_dev_leak_none():
    assert pr.parse_dev_leak(["www.example.com", "shop.example.com"]) == []

def test_typo_candidates():
    cands = pr.typo_candidates("example.com")
    assert "example.com" not in cands          # apex excluded
    assert "example.net" in cands              # TLD swap
    assert "exmple.com" in cands               # omission
    assert len(cands) <= 100                   # bounded
    assert all(isinstance(c, str) for c in cands)
