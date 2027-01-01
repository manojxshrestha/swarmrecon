# Directory Bruteforce — Manual (Step 11)

> [!IMPORTANT]
> **Not run by `swarmrecon.sh`.** The pipeline only records a *skip* row and
> prints the pointer to `./bruteforce/dir-bruteforce.sh`. Run it yourself when
> you want path discovery.

`./bruteforce/dir-bruteforce.sh` is a standalone ffuf driver: preflight →
WAF fingerprint → robots harvest → budgeted ffuf loop → false-positive kill
layer → classified reports, all under `directories/<host>/` at the repo root.

## Interactive mode

```bash
./bruteforce/dir-bruteforce.sh
```

Prompts for `Target URL:`, then shows a numbered wordlist menu. Enter a menu
number (`l` re-lists). Interactive runs scan the **whole selected list — no
budget cap**.

Show the menu without starting a scan:

```bash
./bruteforce/dir-bruteforce.sh --list-wordlists
```

## Scripted mode

Single host (`--wordlist` is repeatable and required):

```bash
./bruteforce/dir-bruteforce.sh --url https://example.com --wordlist raft-medium-directories.txt
```

Batch plan (`plans[]` with host, intent, profile, confidence; entries under
0.5 confidence are skipped):

```bash
./bruteforce/dir-bruteforce.sh --plan scan.json --wordlist raft-medium-directories.txt
```

Aggregate multiple hosts under `directories/<domain>/`:

```bash
./bruteforce/dir-bruteforce.sh --url https://example.com --wordlist raft-medium-directories.txt --target example.com
```

## Modes and profiles

| Mode | Command | Behavior |
|---|---|---|
| Interactive | `./bruteforce/dir-bruteforce.sh` | numbered wordlist menu; uncapped |
| Single host | `--url <url> --wordlist <path>` | scripted ffuf scan |
| Batch plan | `--plan <scan.json> --wordlist <path>` | walks `plans[]` |
| Report only | `--report-only` | re-runs classifier on existing raw JSON evidence |
| Dry run | `--dry-run` | prints host, budget, wordlist sizes; scans nothing |

| Profile | Request budget |
|---|---|
| `light` | 5 000 |
| `standard` | 50 000 |
| `deep` | 150 000 |

`--ext-profile php|java|dotnet|generic` adds a deep-profile extension pass over
`raft-medium-files.txt`, sharing the same budget.

## Scan stages

1. **Pre-flight** — `getent` DNS check and HTTP probe; dead hosts are skipped
   before budget is spent.
2. **WAF fingerprint** — root-page probe for DataDome, Cloudflare, Akamai, AWS
   WAF.
3. **robots.txt / sitemap harvest** — 5 doc paths saved to
   `evidence/robots.txt`.
4. **Budgeted ffuf loop** — one pass per wordlist with `-ac`, matched statuses
   `200-299,301,302,401,403,405,429,500,502,503`, JSON output, and per-run
   timeout. `429` responses are counted but never stored as findings.
5. **Extension scan** — deep profile only.
6. **Evidence write** — `scan-meta.json` plus temporary `results.json` and
   raw `ffuf-*.json`.
7. **Reports + URL extraction** — false-positive kill layer, regex
   classification, and unique URLs written to `urls.txt`. Temporary result JSON
   is removed afterward; `scan-meta.json` and `robots.txt` remain.

Stop conditions: request budget exhausted, >30% `429` responses, WAF suspected
with 2+ consecutive zero-hit lists, per-ffuf timeout, or Ctrl+C escalation.

## False-positive filtering

- random control probe (`<base>/fp-control-<random-hex>/`), dropping findings
  matching its status/length tolerance;
- identical `(status, words, lines, length)` signature clusters seen ≥5×
  dropped as SPA shell or WAF block page;
- `429` responses excluded from findings;
- exact-URL deduplication.

Surviving URLs are classified into critical (`.git/`, `.env`, `heapdump`,
`dump.sql`, `web.config`, `id_rsa`, `.aws/credentials`, …) and interesting
(`/admin`, `/graphql`, `/swagger`, `/actuator`, `/oauth/`, `/login`, `/api/`, …)
reports.

## Output

```text
directories/
└── <host>/
    ├── evidence/
    │   ├── scan-meta.json          # run_id · budget · stopped_reason · WAF verdict
    │   └── robots.txt              # harvested doc paths
    ├── urls.txt                    # unique URLs surviving FP filtering
    ├── critical-exposure.txt
    └── interesting-surface.txt
```

`--target <domain>` merges `critical-exposure.txt`, `interesting-surface.txt`,
and `urls.txt` from every scanned host into `directories/<domain>/` with
`# source: <host>` separators for the two report files; `urls.txt` stays a plain
URL list. `--fresh-aggregate` truncates that root once at the start of a batch.

## Flags

| Flag | Meaning |
|---|---|
| `--wordlist <path>` | wordlist file — repeatable, **required** outside interactive mode (bare names resolve under `wordlists/`) |
| `--profile <name>` | `light` 5 000 / `standard` 50 000 / `deep` 150 000 request budget |
| `--ext-profile <name>` | `php` `java` `dotnet` `generic` — extension list for the deep-profile second pass |
| `--threads <n>` | ffuf concurrency (default 500) |
| `--rate <ms>` | inter-request delay (default 2 ms ≈ 500 req/s) |
| `--target <domain>` | aggregate reports into `directories/<domain>/` |
| `--plan <file>` | batch mode: every host in a JSON scan plan |
| `--dry-run` | print host, budget, wordlist sizes and output path — scan nothing |
| `--force` | wipe existing evidence first |
| `--report-only` | re-run the classifier on existing raw JSON evidence (before URL-extraction cleanup) — no ffuf, no `--wordlist` needed |
| `--fresh-aggregate` | truncate the `--target` aggregate files once before a batch |
| `--list-wordlists` | print the numbered wordlist menu and exit |

Back to the main guide: [`../README.md`](../README.md).
