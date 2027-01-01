# Tools Used by swarmrecon

`swarmrecon` combines system utilities, Python packages, Go binaries, and
purpose-built helper scripts to run its 16-step reconnaissance pipeline.
Missing tools are handled fail-soft: the affected step is skipped or marked
failed in the summary while the rest of the pipeline continues.

## 1. System Packages and Prerequisites

These packages provide the base runtime and build environment used by
`install.sh` and `swarmrecon.sh`.

| Tool | Purpose | Used by |
| --- | --- | --- |
| Bash 5+ | Shell runtime for the install and recon scripts | `install.sh`, `swarmrecon.sh` |
| Python 3 | Python runtime for helper scripts and tooling | All steps |
| Python 3.14 venv | Virtual-environment support for Python tools | `install.sh`, Steps 3, 6, 13, 15 |
| Git | Cloning tool repositories and repositories that ship with isolated installs | `install.sh` |
| cURL | HTTP requests, public-file fetching, and downloads | Core prerequisite, Steps 9, 12 |
| wget | Optional download fallback/primary client used when installing Go | `install.sh` |
| APT (`apt-get`) + sudo | System package installation and removal | `install.sh` |
| Nmap | Network and service scanning | Step 5 |
| Masscan | High-speed port scanning and source-build fallback | Manual port-discovery workflow |
| GCC | C compiler required to build source-based tools | Masscan / build dependencies |
| Make | Build utility for source-based tools | Masscan, MassDNS |
| pipx | Isolated Python CLI installation | Wappalyzer, Uro, Playwright |
| Go | Building and installing Go-based CLI tools | `install.sh` (Go tools are then used in Steps 1, 3, 6–9, 13–14) |

> **Note:** Python 3, Git, and cURL are checked as core prerequisites rather
> than installed unconditionally. GCC and Make are required when Masscan or
> MassDNS must be built from source.

## 2. Technology Discovery

| Tool | Purpose | Used by |
| --- | --- | --- |
| Wappalyzer | Website technology fingerprinting | Step 1 |
| Playwright Chromium | Browser backend for Wappalyzer | Step 1 |
| Playwright system libraries | OS dependencies needed to launch Chromium (`playwright install-deps chromium`) | Step 1 |

## 3. Subdomain Enumeration and DNS

| Tool | Purpose | Used by |
| --- | --- | --- |
| CTFR | Certificate Transparency subdomain discovery | Step 6 |
| PureDNS | Fast DNS bruteforce resolution with wildcard filtering | Step 8 |
| MassDNS | High-performance DNS resolver backend for PureDNS | Step 8 |
| Subenum | Subdomain enumeration | Step 7 |
| DNSx | DNS probing and resolution | Step 13 |
| dig | DNS queries for A, AAAA, NS, MX, TXT, CAA, SOA, DMARC, and AXFR records | Steps 2, 10 |
| whois | Domain and IP registration lookups | Steps 2, 3 |
| nslookup | Alternative DNS lookups and nameserver discovery | Steps 2, 10 |

## 4. Network and HTTP Probing

| Tool | Purpose | Used by |
| --- | --- | --- |
| ProjectDiscovery httpx | HTTP probing and live web-server discovery | Steps 6, 13 |
| Nmap | Port scanning and service/version detection | Step 5 |
| Masscan | High-speed port scanning | Manual port-discovery workflow |
| FFUF | Vhost and high-value path/content fuzzing | Steps 9, 14 |
| Nuclei | DAST, CVE, and AI vulnerability scanning (manual) | Step 16 (manual) |
| nuclei-templates | DAST/CVE/AI template set in `~/nuclei-templates/dast/` | Step 16 (manual) |

> **httpx note:** `swarmrecon.sh` detects the ProjectDiscovery Go binary and
> prefers it over an unrelated `python3-httpx` CLI that may be installed by pip.

## 5. URL Discovery and Crawling

| Tool | Purpose | Used by |
| --- | --- | --- |
| Gau | Fetch known URLs from web archives | Step 13 |
| Katana | Web crawling and URL discovery | Step 13 |
| GoSpider | Web spider and URL discovery | Step 13 |
| Waymore | Historical URL discovery | Step 13 |
| Unfurl | URL/company-name parsing and extraction | Step 3 |
| Uro | URL deduplication and filtering | Step 13 |
| GF | URL pattern matching and classification | Step 13 |
| anew | Append-only deduplication helper (must be available on `PATH`) | Steps 3, 13 |

## 6. JavaScript Analysis

| Tool | Purpose | Used by |
| --- | --- | --- |
| LinkFinder | JavaScript endpoint extraction from local files | Step 15 |
| jsbeautifier | JavaScript beautification dependency for LinkFinder | Step 15 |
| js-scripts | Repository helper scripts for JS link filtering, download, analysis, and endpoint resolution | Step 15 |

## 7. OSINT and Intelligence Gathering

| Tool | Purpose | Used by |
| --- | --- | --- |
| MSFTRecon | Microsoft-related OSINT and tenant domain discovery | Step 3 |
| Scopify | Organization and scope intelligence | Step 3 |
| Spoofy | Email spoofing and domain security checks | Step 3 |
| cloud_enum | AWS, Azure, and GCP cloud resource enumeration | Step 3 |
| theHarvester | Email, domain, and subdomain OSINT | Step 4 |

## 8. Supporting Tools and Configurations

| Component | Purpose |
| --- | --- |
| uv | Python package and virtual-environment management used by the intel and OSINT tools |
| GF patterns | Predefined URL-search patterns synced to `~/.gf` |
| Gau configuration | Archive provider configuration stored in `~/.gau.toml` |
| Python virtual environments | Isolated dependencies for CTFR, Waymore, LinkFinder, and intel/OSINT tools |
| pipx environments | Isolated Python application installs such as Wappalyzer and Uro |
| Go modules | Installation and version management for Go CLI tools |
| Bundled wordlists | Repo-provided lists such as `common.txt`, `high-value-paths.txt`, DNS wordlists, and resolvers |
| `jq` | Optional JSON processing in vhost and high-value result steps |
| `flock` | Optional per-target run locking to prevent concurrent scans |
| `timeout` | Optional runtime cap for external modules such as `msftrecon` |

## 9. Repository Helper Scripts

| Component | Purpose | Used by |
| --- | --- | --- |
| `merge/merge-sources.sh` | Forward candidate hosts from Steps 4, 8, 9, and 12 into crawl/high-value target lists | Steps 13, 14 |
| `url-tools/extracturls.sh` | Extract and probe live URLs from GoSpider output | Step 13 |
| `url-tools/filter.sh` | Filter crawled URLs and classify parameters/API/IDOR candidates | Step 13 |
| `gf-scripts/gf-extract.sh` | Apply GF patterns to filtered parameter URLs | Step 13 |
| `gf-scripts/sync-gf-patterns.sh` | Sync bundled GF patterns into `~/.gf` | `install.sh` |
| `js-scripts/js-links.sh` | Extract in-scope JavaScript URLs from crawled URLs | Step 15 |
| `js-scripts/downloadjs.py` | Scope-filtered JavaScript downloader and manifest writer | Step 15 |
| `js-scripts/analyzejs.py` | Offline JavaScript lead/analysis report generator | Step 15 |
| `js-scripts/linkfinder.sh` | Run LinkFinder against downloaded local JavaScript files | Step 15 |
| `js-scripts/js-endpoints.py` | Resolve and normalize extracted JavaScript endpoints | Step 15 |
| `bruteforce/dir-bruteforce.sh` | Manual interactive directory bruteforce workflow | Step 11 (manual) |
| `api/api-testing.sh` | Manual API security testing (OWASP API Security Top 10, 2023 edition) | Step 17 (manual, deferred) |
| `api/api-scan.py` | Core stdlib-only API scanner used by `api-testing.sh` | Step 17 (manual, deferred) |
| `docs/nuclei.md` | Manual nuclei command reference | Step 16 (manual) |
| `docs/portscan.md` | Manual port discovery and service brute-forcing command reference | After Step 5 (manual) |
| `docs/dir-bruteforce.md` | Manual directory bruteforce command reference | Step 11 (manual) |
| `docs/api-testing.md` | Manual API security testing command reference | Step 17 (manual, deferred) |
| `portscan/portscan.sh` | Manual post-Step-5 port discovery and service brute-forcing workflow | Manual |

## Installation and Runtime Behaviour

- `./install.sh` checks for existing tools before installing anything and skips
  components that are already present.
- Go-based tools are installed into `~/.local/bin` or `~/go/bin`, while Python
  tools use isolated environments or `pipx`.
- `swarmrecon.sh` records skipped or failed steps in the final summary instead
  of aborting the whole scan when a tool is unavailable.
- Step 11 (directory bruteforce) and Step 16 (vulnerability scan) are
  intentionally manual and are not executed by the pipeline.
