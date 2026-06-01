# passive-recon

![CI](https://github.com/pparage/passive-recon/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

Passive, non-intrusive domain security assessment CLI.

## Usage

    ./passive_recon.py example.com
    ./passive_recon.py a.com b.lu c.com
    ./passive_recon.py --file targets.txt
    ./passive_recon.py example.com --passive-only      # packet-free OSINT
    ./passive_recon.py example.com --only dns,tls,wordpress
    ./passive_recon.py example.com --buckets           # opt-in bucket check

Targets file lines: `domain` or `domain | description`. Output: ranked terminal
report + per-domain JSON in `./recon_results/`. Terminal shows CRITICAL/HIGH/MEDIUM/LOW
in full; INFO is summarized (full detail in JSON).

Check groups (for `--only`): `dns whois crtsh typosquat web tls exposure wordpress`.
`--passive-only` keeps the packet-free groups (dns, whois, crtsh, typosquat).

## Checks
- **DNS/email:** SPF/DMARC quality, DKIM, MTA-STS/TLS-RPT/BIMI/DANE, CAA, DNSSEC, dangling SPF includes.
- **WHOIS:** registrar, age, expiry (with `.lu` branch).
- **Web:** HTTP headers/HSTS/cookies/fingerprint/redirect, CORS misconfig, outdated-software (EOL) flagging.
- **TLS:** cert expiry/SAN/self-signed + nmap cipher/protocol enumeration.
- **Exposure:** sensitive paths, backup/sensitive files, directory listing, AXFR, subdomain takeover, opt-in cloud buckets (`--buckets`).
- **WordPress** (auto-detected): version disclosure, `xmlrpc.php`, `readme.html`, exposed `wp-content/debug.log`, REST/`?author` user enumeration.
- **Recon:** crt.sh subdomains, dev/staging/internal hostname leak detection.
- **Typosquat:** registered lookalike-domain detection (~100 generated candidates).
- **Optional:** Shodan passive port data (`--shodan-key`).

## Requirements
Python 3, and system tools: dig, whois, curl, openssl, nmap.

## Authorized use only

This tool actively sends probes to the targets you specify — DNS queries, HTTP
and TLS requests, and (when not in passive mode) optional `nmap` scans and DNS
zone-transfer (AXFR) attempts. Sending such traffic to systems you do not own or
are not explicitly authorized to assess may be illegal in your jurisdiction.

- **Only scan assets you own or have written authorization to assess.**
- Use `--passive-only` for a packet-free OSINT run that does not send HTTP, TLS,
  nmap, or AXFR traffic to the target (it relies on third-party data sources
  such as DNS resolvers, WHOIS, and crt.sh).
- You are solely responsible for how you use this software and for complying
  with all applicable laws and the policies of any networks involved.

This software is provided "as is", without warranty of any kind. The authors
accept no liability for any damage, loss, or legal consequence arising from its
use or misuse. See `LICENSE` for full terms.
