# Port Discovery & Service Brute-Forcing — Manual (After Step 5)

> [!IMPORTANT]
> **Not run by `swarmrecon.sh`.** This is an optional manual extension after
> Step 5. Only run `brutespray` against systems you own or have **explicit
> written authorization** to test — credential guessing is a deliberate
> decision.

The workflow chains three stages:

```text
./portscan/portscan.sh
  → dnmasscan --top-ports 1000
  → nmap -Pn -sV
  → brutespray (optional, after confirmation)
```

## Install prerequisites

```bash
./portscan/install.sh
```

Idempotent setup for `nmap`, `masscan`, `dnmasscan`, `brutespray`, and `dig`.

## Run

Auto-detect the newest `recon/<domain>/alive-domains.txt` and copy it to
`portscan/alive-domains.txt`:

```bash
./portscan/portscan.sh
```

Or name the target explicitly:

```bash
./portscan/portscan.sh -d example.com
```

Or point at merged host list:

```bash
./portscan/portscan.sh -f /path/to/alive-domains.txt
```

Common variants:

```bash
./portscan/portscan.sh -d example.com --dry-run      # print commands only
./portscan/portscan.sh -d example.com --no-brute     # port + service inventory only
./portscan/portscan.sh -d example.com --yes          # authorized, skip prompts
./portscan/portscan.sh -d example.com -o /tmp/example-ports --top-ports 2000
```

## Stages

### 1. dnMasscan

```bash
sudo ./dnmasscan recon/<domain>/alive-domains.txt recon/<domain>/05b-ports/dns.log --top-ports 1000 -oG recon/<domain>/05b-ports/masscan.log
```

### 2. nmap service detection

```bash
nmap -Pn -sV -iL recon/<domain>/05b-ports/ips.txt -p "$(cat recon/<domain>/05b-ports/ports.txt)" -oG recon/<domain>/05b-ports/nmap-scan.gnmap
```

### 3. brutespray (credential testing)

```bash
brutespray -f recon/<domain>/05b-ports/nmap-scan.gnmap -o recon/<domain>/05b-ports/scan-results
```

Only runs after the second confirmation (or with `--yes`). Use `--no-brute` to
stop at the inventory stage.

## Output

```text
recon/<domain>/05b-ports/
  dns.log
  masscan.log
  ips.txt
  ports.txt
  nmap-scan.gnmap
  scan-results/            # only when brutespray runs

portscan/alive-domains.txt # snapshot of the selected merged input
```

## Flags

| Flag | Meaning |
|---|---|
| `-d, --domain <domain>` | Use `recon/<domain>/alive-domains.txt` |
| `-f, --domains-file <file>` | Use an explicit merged domains file |
| `-o, --out <dir>` | Output directory (default: `recon/<domain>/05b-ports`) |
| `--top-ports <n>` | dnMasscan `--top-ports` value (default `1000`) |
| `--max-rate <n>` | Optional dnMasscan `--max-rate` |
| `--dnmasscan <path>` | dnMasscan script path |
| `--nmap <path>` | nmap binary path |
| `--brutespray <path>` | brutespray binary path |
| `--no-brute` | Stop after nmap; never run credential testing |
| `--yes` | Skip both confirmation prompts (authorized runs only); sudo still asks for your password |
| `--dry-run` | Print commands; execute nothing |
| `--no-sudo` | Do not prefix dnMasscan with `sudo` |
| `-h, --help` | Show help |

Full guide: [`../portscan/README.md`](../portscan/README.md).
Back to the main guide: [`../README.md`](../README.md).
