# Security Policy

## Reporting a vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/pparage/passive-recon/security/advisories/new). Do not open public issues for vulnerabilities. We aim to acknowledge reports within a few business days.

## Authorized use

`passive-recon` performs network probes (DNS, HTTP, TLS, and optionally `nmap`) against the domains you provide. **Only scan assets you own or are explicitly authorized in writing to test.** Some checks generate traffic to the target; use `--passive-only` for packet-free OSINT. You are responsible for complying with all applicable laws and acceptable-use policies. The authors accept no liability for misuse.
