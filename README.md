# Eugyne-Conextion

**Eugyne-Conextion** is a terminal reconnaissance and asset-intelligence tool for
**authorized** security research on Kali Linux. It is a single Python file with a
modular, class-based internal architecture, a Rich interactive dashboard, and a
SQLite store that keeps historical scans and the relationships between assets.

> **Responsible use.** Use Eugyne-Conextion only against assets you own or are
> explicitly authorized to assess in writing. Scope is default-deny: nothing is
> contacted until the target is on the allowlist. The tool performs no
> exploitation, credential attacks, brute-forcing of logins, or destructive
> operations, and it does not collect personal, patient, or customer data.

![Screenshot placeholder](docs/screenshot-dashboard.png)

---

## Features

| Area | What it does |
|---|---|
| Subdomain discovery | Passive: Certificate Transparency (crt.sh) and HackerTarget host search. Active (after passive): controlled wordlist resolution. Results are deduplicated and each host records its sources. |
| DNS intelligence | A, AAAA, CNAME, MX, NS, TXT, SOA and PTR (reverse) records. |
| IP intelligence | IPv4 and IPv6, ASN, AS name (used as ISP/organization), prefix, country, registry, hosting and CDN indicators, reverse DNS. Non-public addresses are flagged. |
| HTTP/HTTPS intelligence | Status, redirect chain, final URL, response time, size, `Server`, `X-Powered-By`, security headers, Content-Type, page title, API heuristics. |
| Technology fingerprinting | Nginx, Apache, IIS, Tomcat, PHP, ASP.NET, Node.js/Express, Next.js, Laravel, Django, WordPress, Drupal, Joomla, Shopify, React, Vue, Angular, jQuery, Bootstrap, Cloudflare, Varnish and more. Every finding includes evidence and a confidence level. |
| TLS intelligence | Issuer, subject, SANs, validity window, days remaining, SHA-256 fingerprint and negotiated TLS version. Standard certificate verification is always enabled. |
| Asset correlation | Links domains, subdomains, IPs, CNAMEs, PTRs, ASNs, technologies and certificates; reports IPs shared by several hosts. |
| Reporting | JSON, per-table CSV, and a Markdown summary, including certificate-expiry warnings. |

## Architecture

All components live in `eugyne_conextion.py`:

- **AppPaths / Settings** — storage locations and persisted tunables (clamped to safe ranges).
- **ScopeManager** — allowlist and denylist, default-deny, strict subdomain boundary checks, and URL validation applied to every redirect hop.
- **RateLimiter / NetContext** — global request spacing, timeouts, and `Retry-After` handling for HTTP 429.
- **Store (SQLite manager)** — schema with foreign keys, indexes, timestamps, and per-scan history.
- **DiscoveryEngine, DNSEngine, IPIntelligence, HTTPEngine, FingerprintEngine, TLSEngine** — one class per capability.
- **AssetCorrelation** — derives relationships from stored evidence (no network).
- **Orchestrator** — runs the stages with bounded concurrency and graceful interruption.
- **ReportingEngine** — writes reports.
- **EugyneApp / CLI** — dashboard, menus, and command-line entry points.

## Installation (Kali Linux)

Python 3.10 or newer is required. No root privileges are needed.

```bash
sudo apt update
sudo apt install -y python3 python3-pip
pip3 install --break-system-packages rich requests beautifulsoup4 dnspython cryptography pyfiglet
```

Then place `eugyne_conextion.py` anywhere you like and run it:

```bash
python3 eugyne_conextion.py
```

## Usage

```bash
python3 eugyne_conextion.py                       # interactive dashboard
python3 eugyne_conextion.py --help
python3 eugyne_conextion.py --version
python3 eugyne_conextion.py --no-animation        # skip the startup animation
python3 eugyne_conextion.py --target example.com  # full recon on an allowlisted target, then exit
python3 eugyne_conextion.py --self-test           # offline checks (scope, SQLite, parsing, reports)
```

Dashboard menu: 1 New Reconnaissance · 2 Subdomain Discovery · 3 DNS Intelligence ·
4 IP Intelligence · 5 HTTP Analysis · 6 Technology Fingerprinting · 7 TLS Analysis ·
8 Asset Explorer · 9 Scan History · 10 Generate Reports · 11 Settings · 12 Exit.

## Scope configuration

Scope lives in `~/.config/eugyne-conextion/scope.json`:

```json
{
  "allowlist": ["example.com"],
  "denylist": ["admin.example.com"]
}
```

- Only hosts equal to, or strictly under, an allowlisted entry are in scope.
  `example.com` covers `api.example.com`, but `evilexample.com` does not.
- The denylist always wins over the allowlist.
- Exact IP addresses may be allowlisted; CIDR ranges are not supported.
- Redirects are followed only if every hop is http/https, on port 80 or 443,
  without embedded credentials, and in scope.
- Allowlisting can also be done interactively from the dashboard (Settings, or
  when you start a scan against an unlisted target and confirm authorization).

## Storage locations

| Item | Location |
|---|---|
| Configuration | `~/.config/eugyne-conextion/` (`config.json`, `scope.json`) |
| Database | `~/.local/share/eugyne-conextion/eugyne.sqlite3` |
| Reports | `~/Desktop/Eugyne-Conextion/<target>_scan<ID>_<timestamp>/` |

Set the environment variable `EUGYNE_HOME` to relocate all three under one directory
(the self-test uses this to run in a temporary folder).

## Tests

`--self-test` runs offline checks for host normalization, scope enforcement,
boundary filtering, redirect validation, SQLite operations and foreign-key cascades,
fingerprinting, settings clamping, rate-limit spacing, `Retry-After` parsing, and
report generation.

## Limitations

- Passive providers (crt.sh, HackerTarget) are third-party services with their own
  rate limits and availability; results depend on them.
- ASN and AS-name data come from Team Cymru DNS origin records. "ISP" and
  "organization" are both derived from the AS name, so they are not separate sources.
- Fingerprinting is signature-based. It is a strong hint, not proof; confidence levels
  reflect that.
- API detection is heuristic and based on the response of the root path only.
- SOA is queried on the host name, so it is meaningful mainly at zone apex names.
- Global request spacing (default 2 s) makes large scans slow by design.
- TLS certificates that fail verification are reported as errors, not inspected.
- Only ports 80 and 443 are contacted; no port scanning is performed.

## Roadmap

- Pluggable passive providers with API-key configuration.
- Export to HTML and SARIF.
- Scheduled re-scans with diff reports.
- CIDR allowlist entries.

## License and responsible-use policy

Use is limited to authorized assessments. You are responsible for holding written
permission for every target. Do not use this tool to access systems, data, or
accounts you are not authorized to test.
