# Manual API Security Testing — OWASP API Security Top 10 (2023, still current)

> [!IMPORTANT]
> **Not run by `swarmrecon.sh`.** The pipeline defers Step 17 (API testing).
> Run `./api/api-testing.sh` yourself when you want manual API security testing.

`./api/api-testing.sh` is a standalone, stdlib-only Python + bash manual API
security testing driver: preflight/DNS/WAF detection → OpenAPI/GraphQL/debug
endpoint discovery → bundled API wordlist + recon seed ingestion → CORS, auth,
JWT alg:none, BOLA/BFLA cross-account probing, business-logic/SSRF/shadow-API/
unsafe-consumption surface candidates → bounded optional rate-limit test →
classified reports, all under `api-results/<host>/` at the repo root.

No blind brute force, no DoS flooding, no automatic write/mass-assignment/SSRF
exploitation. Findings are split into **confirmed** (objective behaviour only)
and **candidates** (need manual verification). Credentials are never written to
logs, evidence, or reports.

## Interactive mode

```bash
./api/api-testing.sh
```

Prompts for `Target URL:`, then a numbered profile menu (`1` light / `2`
standard / `3` deep, `l` re-lists), then **conditional** auth header prompts:

- **Discovery-only stages (1.x)** — auth prompts are **skipped** entirely; the
  scan runs unauthenticated.
- **Auth-requiring stages (2.1 BOLA, 2.3 BOPLA, 2.5 BFLA)** — prompts for
  account A, account B (BOLA/BFLA cross-account), and admin (BFLA compare).
- **`all`** — auth prompts shown (includes all stages).

Auth tokens are typed visibly but **never logged or written to disk** — they are
redacted from `requests.log`, evidence, and reports. Press Enter to skip each.

Profile numbers select both the request **budget** and the allowed **stage
category**:

| Profile | Budget | Allowed stages |
|---------|--------|----------------|
| `1` light | 400 | `1.x` only |
| `2` standard | 1,500 | `2.x` only |
| `3` deep | 5,000 | `3.x` only |

`all` runs every stage across all categories for any profile. Entering a stage
that doesn't match the chosen profile (e.g. `1.1` under profile `2`) is
rejected with a message like:

```
Stage 1.1 doesn't match profile standard (2.x) — use 2.x stages
```

Scripted mode (`--url`, `--plan`) does **not** gate stages by profile — use
`--stages` to select specific stages there.

## Scripted mode

Single host:

```bash
./api/api-testing.sh --url https://api.example.com --profile standard
```

With auth for BOLA/BFLA cross-account testing:

```bash
./api/api-testing.sh --url https://api.example.com \
  --auth-header 'Authorization: Bearer <token-a>' \
  --auth-header-b 'Authorization: Bearer <token-b>' \
  --admin-header 'Authorization: Bearer <token-admin>' \
  --profile deep
```

Batch plan (`plans[]` with host, intent, profile, confidence; entries under
0.5 confidence are skipped):

```bash
./api/api-testing.sh --plan scan.json --profile light
```

## Example workflows

Discovery-only (no auth prompts, no credentials needed):

```bash
# Interactive — profile 1, stage 1.1, skips auth entirely
./api/api-testing.sh
# → Target URL: http://api.example.com
# → Profile: 1
# → Stage: 1.1
# → (auth prompts skipped — discovery-only)

# Scripted
./api/api-testing.sh --url https://api.example.com --profile light --stages 1.1
```

Auth-requiring stages (BOLA/BFLA):

```bash
# Interactive — profile 2, stage 2.1, prompts for A and B tokens
./api/api-testing.sh
# → Target URL: https://api.example.com
# → Profile: 2
# → Stage: 2.1
# → Auth header A (your account, blank=skip): Authorization: Bearer <token-a>
# → Auth header B (second account, blank=skip): Authorization: Bearer <token-b>
# → Admin auth header (privileged, blank=skip): <Enter to skip>

# Scripted with BOLA tokens
./api/api-testing.sh --url https://api.example.com \
  --profile standard \
  --stages 2.1 \
  --auth-header 'Authorization: Bearer <token-a>' \
  --auth-header-b 'Authorization: Bearer <token-b>'
```

Full deep scan (all stages, auth shown):

```bash
./api/api-testing.sh --url https://api.example.com --profile deep --stages all \
  --auth-header 'Authorization: Bearer <token-a>' \
  --auth-header-b 'Authorization: Bearer <token-b>' \
  --admin-header 'Authorization: Bearer <token-admin>'
```

Dry run before scanning:

```bash
./api/api-testing.sh --url https://api.example.com --profile deep --dry-run
```

Aggregate multiple hosts under `api-results/<domain>/`:

```bash
./api/api-testing.sh --url https://api.example.com --target example.com --fresh-aggregate
```

Seed discovery from an existing recon directory (auto-detected by hostname
suffix when omitted):

```bash
./api/api-testing.sh --url https://api.example.com --recon-dir recon/example.com/
```

Auto-detected recon files ingested as seeds (API-looking paths only):
- `recon/<domain>/https-subs.txt`
- `recon/<domain>/api-endpoints.txt`
- `recon/<domain>/check/api-candidates.txt`
- `recon/<domain>/check/crawledurls.txt`
- `recon/<domain>/check/livejslinks.txt`
- `recon/<domain>/merged-crawl.txt`

## Modes and profiles

| Mode | Command | Behavior |
|---|---|---|
| Interactive | `./api/api-testing.sh` | numbered profile menu; hidden auth prompts |
| Single host | `--url <url> [--profile <name>]` | scripted API scan |
| Batch plan | `--plan <scan.json> [--profile <name>]` | walks `plans[]` |
| Report only | `--report-only` | re-renders reports from existing `scan-results.json` |
| Dry run | `--dry-run` | prints host, budget, profile; scans nothing |

| Profile | Request budget |
|---|---|
| `light` | 400 |
| `standard` | 1,500 |
| `deep` | 5,000 |

Delay defaults to 50 ms between requests (sequential, low-rate).

## Scan stages

Scan stages covered:

1. API Discovery & Reconnaissance
   1.1 REST API Endpoint Discovery — bundled API wordlists plus recon seeds
       (`recon/<domain>/https-subs.txt`, `api-endpoints.txt`, `check/*`,
       `merged-crawl.txt`) probed against the target.
   1.2 OpenAPI/Swagger Documentation Detection — probes `/swagger.json`,
       `/openapi.json`, `/api-docs`, etc.; parses JSON and YAML specs; classifies
       exposed docs as confirmed findings.
   1.3 JavaScript Analysis for Hidden API Endpoints — ingests JS endpoint files
       from recon seeds; no auto wordlist generation.
   1.4 Hidden Parameter Discovery with Arjun — optional `--arjun` stage runs
       Arjun on discovered endpoints (explicit flag only; binary on PATH).

2. API Vulnerability Testing by OWASP Categories
   2.1 Broken Object Level Authorization (BOLA/IDOR) — cross-account A/B probing
       mutates object IDs in paths/params; confirmed only when the response
       contains a structured B-only identity marker that the unauthenticated
       request does not.
   2.2 Broken Authentication — missing-auth candidates on private paths; `alg:none`
       JWT acceptance confirmed when a forged unsigned token is accepted while
       the unauthenticated request is rejected (401/403); expired JWT confirmed
       if the supplied token is already expired.
   2.3 Broken Object Property Level Authorization (BOPLA) — sensitive JSON field
       leads flagged as candidates requiring manual two-account field-level
       authorization verification.
   2.4 Unrestricted Resource Consumption (Rate-Limit Testing) — opt-in bounded
       probe (max 30 requests) via `--rate-test`; header-bypass candidate only
       after observing a 429/503 baseline.
   2.5 Broken Function Level Authorization — admin-path access tested with user
       token vs admin token.
   2.6 Security Misconfiguration — WAF fingerprinting, soft-shell/control-path
       comparison, verbose-error detection, debug endpoint surface candidates.

3. GraphQL-Specific Testing
   3.1 GraphQL Endpoint Discovery — probes common GraphQL paths and detects
       GraphQL endpoints.
   3.2 GraphQL Introspection & Enumeration — attempts introspection, extracts
       schema saved to `evidence/graphql-introspection.json` for
       `graphql-path-enum`.
   3.3 GraphQL Injection & Over-fetching — GraphQL endpoint and field surface
       candidates flagged for manual review.

Optional external stages (explicit flags only): Kiterunner, Dalfox,
`graphql-path-enum` (`-i` introspection file + `-t` type).

## Kiterunner — Context-Aware Fuzzing (manual, optional)

Kiterunner is **not** installed by `./install.sh` — download it manually if you
want to use `--kiterunner`. Examples:

```bash
# Smart API Route Brute-forcing
kr scan https://api.target.com -w $HOME/wordlists/routes-large.kite \
  --delay 200ms -x 4 -j 1 --max-redirects 5 \
  --wildcard-detection=false --quarantine-threshold 0 \
  --fail-status-codes 403,429,500,502,503 \
  --ignore-length 0-500 --ignore-length 10000-50000 \
  --verbose info -o pretty | tee kr-hidden.txt

# Kiterunner for API endpoint discovery
kr scan https://target.com -w $HOME/wordlists/routes-large.kite \
  -x 20 -j 1 -o kr-results.json

# Replay discovered routes
kr brute https://target.com -w $HOME/wordlists/routes-large.kite -d 0
```

Replace `$HOME/wordlists/routes-large.kite` with your kitebuilder wordlist path.
Run these outside the pipeline against in-scope targets only.

## Nuclei API Scanning (Step 16 — manual, not in this script)

Nuclei API scanning is **not** run by `./api/api-testing.sh`. Run it manually as a
separate Step 16 pass. See `docs/nuclei.md` → **API Security Scan** for the full commands:

```bash
# Pipe live API endpoints through httpx, then Nuclei DAST vulnerability templates
cat api-endpoints.txt | httpx -silent -mc 200,201,401,403 | nuclei -t dast/vulnerabilities/ -H "Content-Type: application/json" -rl 20 -c 5 -o api-nuclei-results.txt

# Specific API exposure templates against the endpoint list
nuclei -l api-endpoints.txt -t http/exposures/apis/ -o api-specific-scans.txt
```

## False-positive filtering

- Control-path comparison: responses matching the random control probe's
  status/length/hash are treated as soft-shell and dropped.
- BOLA requires a structured JSON-field identity match (short numeric IDs are
  never matched by raw substring) and an unauthenticated control check that
  must not return the same marker.
- CORS confirmed findings require both `Access-Control-Allow-Origin: <reflected>`
  and `Access-Control-Allow-Credentials: true`.
- JWT `alg:none` requires the forged token to be accepted while the unauth
  request is rejected (401/403) with a similar response body.
- Auth header values and sensitive query parameters are redacted from
  `requests.log`, evidence, and reports.

## Output

```text
api-results/
└── <host>/
    ├── endpoints.txt                  # discovered API surface
    ├── openapi-paths.txt              # OpenAPI operation inventory
    ├── confirmed-findings.txt         # confirmed observations only
    ├── candidates.txt                 # leads needing manual verification
    ├── manual-review.txt              # manual follow-up leads
    ├── candidates/                    # per-category candidate reports (API1–API10)
    ├── confirmed/                     # per-category confirmed reports (API1–API10)
    └── evidence/
        ├── scan-meta.json             # run_id · budget · profile · stopped_reason · WAF
        ├── scan-results.json          # full machine-readable scan state
        ├── requests.log               # redacted request log (no credentials)
        └── graphql-introspection.json # (when GraphQL introspection succeeds)
```

`--target <domain>` merges `endpoints.txt`, `confirmed-findings.txt`,
`candidates.txt`, `manual-review.txt`, and `openapi-paths.txt` from every
scanned host into `api-results/<domain>/` with `# source: <host>` separators.
`--fresh-aggregate` truncates that root once at the start of a batch.

## Flags

| Flag | Meaning |
|---|---|
| `--url <url>` | Target base URL (`https://` added if missing) |
| `--plan <file>` | Batch plan JSON with `plans[]` entries |
| `--profile <name>` | `light` (400) / `standard` (1,500) / `deep` (5,000) request budget |
| `--wordlist <file>` | Discovery wordlist — repeatable; bare names resolve under `wordlists/` |
| `--endpoint <url>` | Additional endpoint/URL to test — repeatable |
| `--endpoint-file <file>` | File with one endpoint URL/path per line |
| `--openapi <file-or-url>` | Explicit OpenAPI/Swagger document to parse |
| `--graphql <url>` | Explicit GraphQL endpoint |
| `--recon-dir <dir>` | Seed discovery from an existing recon output dir |
| `--auth-header <header>` | Account A header (hidden in interactive mode) |
| `--auth-file <file>` | Read account A header from first non-comment line |
| `--auth-header-b <header>` | Account B header (enables BOLA/BFLA correlation) |
| `--auth-file-b <file>` | Read account B header from file |
| `--admin-header <header>` | Optional admin/privileged header for BFLA compare |
| `--admin-file <file>` | Read admin header from file |
| `--delay <ms>` | Delay between requests (default: 50) |
| `--timeout <sec>` | Per-request timeout (default: 10) |
| `--max-requests <n>` | Override profile request budget |
| `--rate-test` | Bounded rate-limit probe (opt-in, explicit flag) |
| `--rate-url <url>` | URL for rate-limit probe (default: target base) |
| `--rate-requests <n>` | Probe count 1–30 (default: 15) |
| `--force` | Wipe existing `api-results/<host>/` before scanning |
| `--report-only` | Re-render reports from existing evidence (no network) |
| `--dry-run` | Print plan/budget without network requests |
| `--target <domain>` | Merge host reports into `api-results/<domain>/` |
| `--fresh-aggregate` | Truncate `--target` aggregate files once before batch |
| `--list-wordlists` | List bundled wordlists and exit |
| `--kiterunner` | Run Kiterunner route scan (explicit flag only) |
| `--kite-wordlist <file>` | Kiterunner kite wordlist |
| `--arjun` | Run Arjun hidden-parameter discovery (uses `-i` target file) |
| `--dalfox` | Run Dalfox on parameterized endpoints |
| `--graphql-path-enum` | Run graphql-path-enum on detected GraphQL endpoints (uses `-i`/`-t`) |

Back to the main guide: [`../README.md`](../README.md).
