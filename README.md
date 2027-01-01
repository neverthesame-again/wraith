# WRAITH

**Web Reconnaissance, Assessment & Intelligent Threat Hunter** — a self-building,
multi-agent security-assessment framework with a hacker-themed Three.js command
center.

Point it at an app **you own or are authorized to test**. It reads the site,
fingerprints the stack, and *synthesises a roster of specialist agents at runtime*
based on what it actually finds — then runs the assessment and writes you a report.

```
            ┌──────────┐
            │ OVERSEER │  validates scope · caps intensity · coordinates
            └────┬─────┘
       ┌─────────┼───────────────┐
   ┌───▼───┐ ┌───▼────┐      ┌────▼────┐
   │ANALYST│ │ARCHITECT│      │REPORTER │
   │ recon │ │  plan   │      │ scribe  │
   └───┬───┘ └───┬─────┘      └─────────┘
  scouts │   derives roster from fingerprints  (self-building)
         │       ├──────────┬──────────┬───────────┐
         │   ┌───▼───┐ ┌────▼───┐ ┌────▼────┐  ┌────▼────┐
         │   │ATTACKER│ │ATTACKER│ │ATTACKER │  │ATTACKER │
         │   │transport│ exposure│ │wordpress│  │  cors   │ ...
         │   └───┬────┘ └───┬────┘ └────┬────┘  └─────────┘
      (http/dns/ │   each spawns delegated WORKERS (one per check / tool)
       crawl)    └── workers ── workers ── workers ──►  findings
```

## The hard rule: scope first, always

Every packet that leaves the engine passes a **default-deny `ScopeGuard`**:

- A target not matching a registered scope rule is **never contacted**. There is no
  "scan the internet" mode by design.
- **Active / aggressive** testing additionally requires an **authorized** scope entry
  — you attest you own the target or hold written permission. The attestation and a
  full request/tool audit trail are written to `wraith-out/audit-<id>.jsonl`.
- Without authorization, WRAITH silently caps itself to safe, read-only checks.

This is enforced in one place (`tools/native.py` / `tools/registry.py`), so it holds
no matter which agent initiates traffic.

## Install

```bash
pip install -r requirements.txt     # all optional — see the file
```

The engine runs with **zero** dependencies (pure-stdlib fallback). Each package just
adds capability (nicer HTTP, richer TLS parsing, DNS records, YAML, the web UI).

## Quick start

**1 — Try it safely against the bundled vulnerable lab (localhost, nothing external):**

```bash
python scripts/target_lab.py            # terminal 1: starts http://127.0.0.1:8099
python -m wraith scan http://127.0.0.1:8099 --authorize --intensity active   # terminal 2
```

**2 — Assess your own app:**

```bash
python -m wraith scan https://your-app.example --authorize --intensity active
# safe (read-only) is the default and needs no --authorize:
python -m wraith scan https://your-app.example
```

**3 — Launch the Three.js command center:**

```bash
python -m wraith serve --port 8787      # then open http://127.0.0.1:8787
```

Fill the **scope gate** (target, optional scope glob/CIDR, intensity, and the
ownership checkbox), hit **launch**, and watch the agent graph build itself live.
Open `ui/index.html` directly with no server and it runs a full **simulation** so you
can see the interface in action immediately.

**See which OSS tools are wired in:**

```bash
python -m wraith tools
```

## Intensity levels

| level        | what runs                                                                        | needs auth |
|--------------|----------------------------------------------------------------------------------|:----------:|
| `safe`       | read-only: headers, TLS, cookies, CORS, info-disclosure, robots, security.txt, JWT analysis | no         |
| `active`     | + exposure probing, endpoint discovery, GraphQL/OpenAPI, WP, redirects, reflection, SSTI, Host-header | **yes**    |
| `aggressive` | + external injection/fuzz tools (sqlmap, dalfox, ffuf, nuclei, …)                 | **yes**    |

## Authenticated scanning

Test behind a login so the crawler and every check run inside a real session.
WRAITH authenticates **before** recon; all authed requests still pass the scope
gate, and credentials are never written to the audit log or echoed in findings.

```bash
# bearer token / API key / basic / raw cookie
python -m wraith scan https://app.example --authorize --intensity active --auth-bearer "$TOKEN"
python -m wraith scan https://app.example --authorize --auth-header "X-API-Key: $KEY"
python -m wraith scan https://app.example --authorize --auth-cookie "sid=abc; csrf=def"
python -m wraith scan https://app.example --authorize --auth-basic user:pass

# real form login (CSRF/hidden fields are picked up automatically) + session verify
python -m wraith scan https://app.example --authorize --intensity active \
    --login-url https://app.example/login --login-user you --login-pass "$PW" \
    --auth-verify-url https://app.example/dashboard --auth-verify "Sign out"
```

Everything is also expressible under an `auth:` block in the YAML config.

## Pluggable OSS tools

Installed binaries on your `PATH` are auto-detected and used by the matching agent;
missing ones are skipped. Supported adapters: **nmap, httpx, subfinder, nuclei,
wpscan, ffuf, gobuster, sqlmap, dalfox, sslyze/testssl.sh** (plus amass, dnsx,
whatweb, katana, gau, waybackurls, nikto, arjun in the registry).

## What you get

`wraith-out/` after a run:

- `report-<id>.html` — themed, standalone report (exec summary, risk grade, findings)
- `report-<id>.md` — Markdown report
- `report-<id>.json` — machine-readable findings (with CWE + OWASP Top-10 mapping)
- `report-<id>.sarif` — SARIF 2.1.0 for GitHub code scanning / any CI
- `audit-<id>.jsonl` — every request, tool invocation, and finding, timestamped

## CI integration

`--fail-on <severity>` makes the scan exit **3** when a finding at or above that
severity is present (exit 2 = engine error, 0 = clean), so a pipeline can gate on it:

```bash
python -m wraith scan https://staging.example --authorize --intensity active --fail-on high
```

The SARIF file uploads straight to GitHub code scanning. A ready-to-copy workflow is
in [`ci/github/wraith-scan.yml`](ci/github/wraith-scan.yml) (manual + weekly, uploads
SARIF to the Security tab, archives the full report).

## Project layout

```
wraith/
  core/        models · events · scope guard · audit · config · authn · agent base · orchestrator
  agents/      analyst · architect · attacker · reporter
  tools/       native (stdlib HTTP/TLS/DNS/crawler) · registry · external adapters
  knowledge/   fingerprints · playbook (architect brain) · native checks · wordlists
  reporting/   report assembly + JSON/MD/HTML/SARIF renderers
  api/         FastAPI control plane + WebSocket live feed
ui/index.html  the Three.js command center
scripts/       target_lab.py (safe local test target)
ci/github/     wraith-scan.yml (GitHub Actions template)
```

## Extending

- **Add a check:** write `fn(ctx, target) -> list[Finding]` in `knowledge/checks.py`
  and register it in `MODULES`; reference it from a spec in `knowledge/playbook.py`.
- **Add a tool:** add it to `CATALOG` in `tools/registry.py`, write a parser in
  `tools/external.py`, register it in `ADAPTERS`, and wire it into the playbook.

## Legal / ethics

WRAITH is for assessing systems you own or are explicitly authorized to test.
Unauthorized scanning or exploitation is illegal in most jurisdictions. The scope
gate and audit log exist to keep usage accountable — don't try to route around them.
