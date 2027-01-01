# External tools (optional but recommended)

WRAITH's core DAST engine is **pure-Python stdlib** and needs nothing extra. When
external OSS tools are present on `PATH`, the Architect automatically wires them in
as attacker/recon workers (discovered via `shutil.which`, gated by
`enable_external_tools`). The binaries are **not committed** (they are large and
platform-specific) — install whichever you want and put them on `PATH`.

Check what WRAITH currently sees:

```bash
python -m wraith tools        # or GET /api/tools when the server is running
```

## Recon / discovery (fed into the Analyst)
| Tool | Purpose | Install |
|------|---------|---------|
| httpx | HTTP prober / fingerprinter | ProjectDiscovery release, or `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| subfinder | passive subdomain enum | ProjectDiscovery release |
| amass | attack-surface mapping | OWASP Amass release |
| dnsx | DNS resolver toolkit | ProjectDiscovery release |
| katana | crawler (finds endpoints + params) | ProjectDiscovery release |
| gau | fetch known URLs (wayback/otx) | `github.com/lc/gau` release |
| arjun | hidden HTTP parameter discovery | `pip install arjun` |

## Assessment (attacker workers)
| Tool | Purpose | Install |
|------|---------|---------|
| nuclei | template vuln scanner | ProjectDiscovery release; then `nuclei -update-templates` |
| ffuf | content/parameter fuzzer | `github.com/ffuf/ffuf` release |
| gobuster | dir/dns/vhost brute-forcer | `github.com/OJ/gobuster` release |
| sqlmap | automated SQL injection | `pip install sqlmap` |
| dalfox | XSS scanner | `github.com/hahwul/dalfox` release |
| sslyze | TLS configuration analyzer | `pip install sslyze` |
| nmap | port/service scanner | nmap.org (needs admin + Npcap on Windows) |

> Windows + GitHub downloads: if `curl` fails with `CRYPT_E_REVOCATION_OFFLINE`,
> add `--ssl-no-revoke`. Go-built binaries' own TLS is unaffected.

## Intensity gating (safety)
- **safe** — read-only checks only.
- **active** — adds nuclei, ffuf, gobuster, endpoint discovery. Requires `--authorize`.
- **aggressive** — adds sqlmap, dalfox (injection/fuzzing). Requires `--authorize`.

`sqlmap`/`dalfox` only dispatch when the recon phase actually discovered request
parameters (crawl/katana/arjun). All external runs are scope-checked and audit-logged;
credentials are never written to the audit log.
