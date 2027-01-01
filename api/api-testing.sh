#!/usr/bin/env bash
# =============================================================================
# Manual API security testing — OWASP API Security Top 10 (+2025–2026 focus areas)
#
# Usage:
#   ./api/api-testing.sh                     Interactive mode
#   ./api/api-testing.sh --url <url>         Single target scan
#   ./api/api-testing.sh --plan <file>       Batch plan (JSON plans[])
#
# Safety:
#   * Manual invocation only; never run by swarmrecon.sh.
#   * Bounded request budget + delay; no DoS-style flooding.
#   * Write/mass-assignment/SSRF/business-logic checks are candidates for
#     manual verification; only objective behaviour is marked confirmed.
#   * Credentials are read from files (or hidden prompts) and never logged.
#   * Output: api-results/<host>/ (gitignored target data).
# =============================================================================
set -euo pipefail

on_interrupt() {
  trap - INT TERM
  printf '\n' >&2
  echo "WARN  Interrupted (Ctrl+C) — terminating child processes..." >&2
  [ -n "${ACTIVE_CONFIG_FILE:-}" ] && rm -f "$ACTIVE_CONFIG_FILE" 2>/dev/null || true
  if [ "$(ps -o pgid= -p $$ 2>/dev/null | tr -d ' ')" = "$$" ]; then
    kill -INT -$$ 2>/dev/null || true
  fi
  pkill -INT -P $$ 2>/dev/null || true
  sleep 1
  kill -TERM -$$ 2>/dev/null || true
  pkill -TERM -P $$ 2>/dev/null || true
  exit 130
}
trap on_interrupt INT
trap on_interrupt TERM

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
API_SCAN_PY="$SCRIPT_DIR/api-scan.py"
API_RESULTS_BASE="$BASE_DIR/api-results"
WL_DIR="$BASE_DIR/wordlists"

# =============================================================================
#  UI — ANSI colours (auto-off when output is piped or NO_COLOR set)
# =============================================================================
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_RED=$'\033[31m'
    C_GREEN=$'\033[32m'
    C_YELLOW=$'\033[33m'
    C_BLUE=$'\033[34m'
    C_MAGENTA=$'\033[35m'
    C_CYAN=$'\033[36m'
else
    C_RESET='' C_BOLD='' C_DIM=''
    C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_MAGENTA='' C_CYAN=''
fi

log_ok()   { printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
log_err()  { printf '%s[-]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
log_warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
log_info() { printf '%s[*]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }

BASE_WORDLISTS=(
  api-endpoints.txt
  swagger-paths.txt
  graphql-paths.txt
  auth-endpoints.txt
  business-logic-paths.txt
  oauth.txt
)
DEEP_WORDLISTS=(
  admin-PATHS.txt
  high-value-paths.txt
)

usage() {
  printf '%sUsage:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s%s%s                                Interactive: target URL, profile, credentials\n' "$C_DIM" "$0" "$C_RESET"
  printf '  %s%s --url <url> [options]%s          Single target scan\n' "$C_DIM" "$0" "$C_RESET"
  printf '  %s%s --plan <file> [options]%s        Execute scan plan (JSON plans[])\n' "$C_DIM" "$0" "$C_RESET"
  printf '  %s%s --url <url> --report-only%s      Regenerate reports from existing evidence\n' "$C_DIM" "$0" "$C_RESET"
  printf '\n%sCore options:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s--url <url>%s                 Target base URL (https:// added if missing)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--plan <file>%s               Batch plan JSON with plans[] entries\n' "$C_CYAN" "$C_RESET"
  printf '  %s--profile <name>%s            light|standard|deep (default: light)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--wordlist <file>%s           Discovery wordlist (repeatable; bare names resolve\n' "$C_CYAN" "$C_RESET"
  printf '                                  under wordlists/; defaults to bundled API lists)\n'
  printf '  %s--endpoint <url>%s            Additional endpoint/URL to test (repeatable)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--endpoint-file <file>%s      File with one endpoint URL/path per line\n' "$C_CYAN" "$C_RESET"
  printf '  %s--openapi <file-or-url>%s     Explicit OpenAPI/Swagger document to parse\n' "$C_CYAN" "$C_RESET"
  printf '  %s--graphql <url>%s             Explicit GraphQL endpoint\n' "$C_CYAN" "$C_RESET"
  printf '  %s--recon-dir <dir>%s           Seed discovery from an existing recon output dir\n' "$C_CYAN" "$C_RESET"
  printf '                                  (default: auto-detect recon/<domain>/ for host)\n'
  printf '\n%sAuthentication / cross-account checks:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s--auth-header <header>%s      Account A header, e.g. '"'"'Authorization: Bearer ...'"'"'\n' "$C_CYAN" "$C_RESET"
  printf '  %s--auth-file <file>%s          Read account A header from first non-comment line\n' "$C_CYAN" "$C_RESET"
  printf '  %s--auth-header-b <header>%s    Account B header (enables BOLA/BFLA correlation)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--auth-file-b <file>%s        Read account B header from file\n' "$C_CYAN" "$C_RESET"
  printf '  %s--admin-header <header>%s     Optional admin/privileged header for BFLA compare\n' "$C_CYAN" "$C_RESET"
  printf '  %s--admin-file <file>%s         Read admin header from file\n' "$C_CYAN" "$C_RESET"
  printf '\n%sScan / safety options:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s--delay <ms>%s                Delay between requests (default: 50)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--timeout <sec>%s             Per-request timeout (default: 10)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--max-requests <n>%s          Override profile request budget\n' "$C_CYAN" "$C_RESET"
  printf '  %s--rate-test%s                 Bounded rate-limit probe (requires explicit flag)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--rate-url <url>%s            URL for rate-limit probe (default: target base)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--rate-requests <n>%s         Probe count 1-30 (default: 15)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--force%s                     Wipe existing api-results/<host>/ before scanning\n' "$C_CYAN" "$C_RESET"
  printf '  %s--report-only%s               Re-render reports from existing scan-results.json\n' "$C_CYAN" "$C_RESET"
  printf '  %s--dry-run%s                   Print plan/budget without network requests\n' "$C_CYAN" "$C_RESET"
  printf '  %s--list-wordlists%s            List bundled wordlists and exit\n' "$C_CYAN" "$C_RESET"
  printf '\n%sOptional external stages (only with explicit flags; binaries must be on PATH):%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s--kiterunner%s                Run Kiterunner route scan (needs routes .kite list)\n' "$C_CYAN" "$C_RESET"
  printf '  %s--kite-wordlist <file>%s      Kiterunner kite wordlist\n' "$C_CYAN" "$C_RESET"
  printf '  %s--arjun%s                     Run Arjun hidden-parameter discovery on discovered\n' "$C_CYAN" "$C_RESET"
  printf '                                  endpoints (light: 3, standard/deep: 5)\n'
  printf '  %s--dalfox%s                    Run Dalfox on up to 5 parameterized URLs\n' "$C_CYAN" "$C_RESET"
  printf '  %s--graphql-path-enum%s         Run graphql-path-enum on detected GraphQL endpoints\n' "$C_CYAN" "$C_RESET"
  printf '  %s--stages <list>%s             Scan stages to run (comma-separated N or N.N, or '"'"'all'"'"')\n' "$C_CYAN" "$C_RESET"
  printf '\n%sAggregation:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s--target <domain>%s           Merge host reports into api-results/<domain>/\n' "$C_CYAN" "$C_RESET"
  printf '  %s--fresh-aggregate%s           Truncate --target aggregate files once before batch\n' "$C_CYAN" "$C_RESET"
  printf '\n%sProfiles:%s light=400 requests, %sstandard%s=1500 requests, %sdeep%s=5000 requests.\n' "$C_BOLD" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_CYAN" "$C_RESET"
  printf '%sOutput:%s    api-results/<host>/ (endpoints.txt, confirmed-findings.txt,\n' "$C_BOLD" "$C_RESET"
  printf '           candidates.txt, manual-review.txt, candidates/, confirmed/, evidence/)\n'
  exit "${1:-0}"
}

need_value() {
  if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
    log_err "Option $1 requires a value"
    usage 1
  fi
}

is_uint() { [[ "${1:-}" =~ ^[0-9]+$ ]]; }

list_wordlists() {
  local f i=1 lines
  echo
  printf '%sAvailable wordlists (%s):%s\n' "$C_BOLD" "$WL_DIR" "$C_RESET"
  if [ ! -d "$WL_DIR" ]; then
    log_warn "Wordlist dir not found: $WL_DIR"
    return 1
  fi
  while IFS= read -r f; do
    case "$(basename "$f")" in
      resolvers.txt|subdomains-top1million-20000.txt) continue ;;
    esac
    [ -f "$f" ] || continue
    lines=$(wc -l < "$f" 2>/dev/null | tr -d ' ')
    printf '  %s%2d)%s %-32s %8s lines\n' "$C_CYAN" "$i" "$C_RESET" "$(basename "$f")" "${lines:-?}"
    i=$((i + 1))
  done < <(find "$WL_DIR" -maxdepth 1 -type f -printf '%p\n' 2>/dev/null | sort)
  echo
}

list_profiles() {
  printf '\n%sScan profiles:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s1)%s light     400 requests   (quick API surface + docs/GraphQL + conservative checks)\n' "$C_CYAN" "$C_RESET"
  printf '  %s2)%s standard  1500 requests  (full bundled API lists, more auth/CORS/BOLA coverage)\n' "$C_CYAN" "$C_RESET"
  printf '  %s3)%s deep      5000 requests  (also admin/high-value paths + deeper checks)\n' "$C_CYAN" "$C_RESET"
  printf '\n%sScan stages covered:%s\n' "$C_BOLD" "$C_RESET"
  printf ' %s1.%s API Discovery & Reconnaissance\n' "$C_DIM" "$C_RESET"
  printf '    %s1.1%s REST API Endpoint Discovery\n' "$C_DIM" "$C_RESET"
  printf '    %s1.2%s OpenAPI/Swagger Documentation Detection\n' "$C_DIM" "$C_RESET"
  printf '    %s1.3%s JavaScript Analysis for Hidden API Endpoints\n' "$C_DIM" "$C_RESET"
  printf '    %s1.4%s Hidden Parameter Discovery with Arjun\n' "$C_DIM" "$C_RESET"
  printf '\n %s2.%s API Vulnerability Testing by OWASP Categories\n' "$C_DIM" "$C_RESET"
  printf '    %s2.1%s Broken Object Level Authorization (BOLA/IDOR)\n' "$C_DIM" "$C_RESET"
  printf '    %s2.2%s Broken Authentication\n' "$C_DIM" "$C_RESET"
  printf '    %s2.3%s Broken Object Property Level Authorization (BOPLA)\n' "$C_DIM" "$C_RESET"
  printf '    %s2.4%s Unrestricted Resource Consumption (Rate-Limit Testing)\n' "$C_DIM" "$C_RESET"
  printf '    %s2.5%s Broken Function Level Authorization\n' "$C_DIM" "$C_RESET"
  printf '    %s2.6%s Security Misconfiguration\n' "$C_DIM" "$C_RESET"
  printf '\n %s3.%s GraphQL-Specific Testing\n' "$C_DIM" "$C_RESET"
  printf '    %s3.1%s GraphQL Endpoint Discovery\n' "$C_DIM" "$C_RESET"
  printf '    %s3.2%s GraphQL Introspection & Enumeration\n' "$C_DIM" "$C_RESET"
  printf '    %s3.3%s GraphQL Injection & Over-fetching\n' "$C_DIM" "$C_RESET"
}

list_stages() {
  printf '\n%sAvailable scan stages:%s\n' "$C_BOLD" "$C_RESET"
  printf ' %s1.%s API Discovery & Reconnaissance\n' "$C_DIM" "$C_RESET"
  printf '    %s1.1%s REST API Endpoint Discovery\n' "$C_DIM" "$C_RESET"
  printf '    %s1.2%s OpenAPI/Swagger Documentation Detection\n' "$C_DIM" "$C_RESET"
  printf '    %s1.3%s JavaScript Analysis for Hidden API Endpoints\n' "$C_DIM" "$C_RESET"
  printf '    %s1.4%s Hidden Parameter Discovery with Arjun\n' "$C_DIM" "$C_RESET"
  printf '\n %s2.%s API Vulnerability Testing by OWASP Categories\n' "$C_DIM" "$C_RESET"
  printf '    %s2.1%s Broken Object Level Authorization (BOLA/IDOR)\n' "$C_DIM" "$C_RESET"
  printf '    %s2.2%s Broken Authentication\n' "$C_DIM" "$C_RESET"
  printf '    %s2.3%s Broken Object Property Level Authorization (BOPLA)\n' "$C_DIM" "$C_RESET"
  printf '    %s2.4%s Unrestricted Resource Consumption (Rate-Limit Testing)\n' "$C_DIM" "$C_RESET"
  printf '    %s2.5%s Broken Function Level Authorization\n' "$C_DIM" "$C_RESET"
  printf '    %s2.6%s Security Misconfiguration\n' "$C_DIM" "$C_RESET"
  printf '\n %s3.%s GraphQL-Specific Testing\n' "$C_DIM" "$C_RESET"
  printf '    %s3.1%s GraphQL Endpoint Discovery\n' "$C_DIM" "$C_RESET"
  printf '    %s3.2%s GraphQL Introspection & Enumeration\n' "$C_DIM" "$C_RESET"
  printf '    %s3.3%s GraphQL Injection & Over-fetching\n' "$C_DIM" "$C_RESET"
  printf '\nEnter %sall%s to run every stage, or comma-separated numbers (e.g. %s1.1%s, %s2.4%s, %s3.2%s).\n' "$C_CYAN" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_CYAN" "$C_RESET"
}

normalize_url() {
  local u="$1"
  case "$u" in
    http://*|https://*) ;;
    *) u="https://$u" ;;
  esac
  u="${u%/}"
  printf '%s' "$u"
}

host_key_for() {
  printf '%s' "$1" | sed -E 's|https?://||' | sed 's|/.*$||' | tr '[:upper:]' '[:lower:]' | tr ':' '_' | tr -d '[]'
}

hostname_for() {
  printf '%s' "$1" | sed -E 's|^https?://||; s|[/:].*$||' | tr '[:upper:]' '[:lower:]'
}

find_recon_dir_for_host() {
  local host="$1" d name best=""
  [ -d "$BASE_DIR/recon" ] || return 0
  for d in "$BASE_DIR"/recon/*; do
    [ -d "$d" ] || continue
    name="$(basename "$d")"
    if [ "$host" = "$name" ] || [[ "$host" == *".$name" ]]; then
      if [ ${#name} -gt ${#best} ]; then
        best="$name"
      fi
    fi
  done
  if [ -n "$best" ]; then
    printf '%s' "$BASE_DIR/recon/$best"
  fi
}

RESOLVED_WL=()
resolve_wordlists() {
  local profile="$1"
  local wl full
  local candidates=()
  RESOLVED_WL=()
  if [ ${#CUSTOM_WORDLISTS[@]} -gt 0 ]; then
    candidates=("${CUSTOM_WORDLISTS[@]}")
  else
    candidates=("${BASE_WORDLISTS[@]}")
    if [ "$profile" = "deep" ]; then
      candidates+=("${DEEP_WORDLISTS[@]}")
    fi
  fi
  for wl in "${candidates[@]}"; do
    if [ -f "$wl" ]; then
      full="$wl"
    elif [ -f "$WL_DIR/$wl" ]; then
      full="$WL_DIR/$wl"
    else
      log_err "Wordlist not found: $wl (tried as given and under $WL_DIR/)"
      continue
    fi
    RESOLVED_WL+=("$full")
  done
  if [ ${#RESOLVED_WL[@]} -eq 0 ]; then
    log_err "No usable wordlists resolved"
    return 1
  fi
  return 0
}

read_header_file() {
  local file="$1" line
  if [ ! -r "$file" ]; then
    log_err "Cannot read header file: $file"
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    HEADER_VALUE="$line"
    return 0
  done < "$file"
  log_err "No non-comment header line found in: $file"
  return 1
}

write_config() {
  local cfg="$1" mode="$2" base_url="$3" host_key="$4" profile="$5" budget="$6"
  local wl_text="" ep_text=""
  local wl ep
  for wl in "${RESOLVED_WL[@]}"; do
    wl_text+="$wl"$'\n'
  done
  for ep in "${EXTRA_ENDPOINTS[@]}"; do
    ep_text+="$ep"$'\n'
  done
  API_CFG_MODE="$mode" \
  API_CFG_BASE_URL="$base_url" \
  API_CFG_HOST_KEY="$host_key" \
  API_CFG_OUT_ROOT="$API_RESULTS_BASE" \
  API_CFG_PROFILE="$profile" \
  API_CFG_BUDGET="$budget" \
  API_CFG_DELAY_MS="$DELAY_MS" \
  API_CFG_TIMEOUT="$TIMEOUT_SEC" \
  API_CFG_WORDLISTS="$wl_text" \
  API_CFG_ENDPOINTS="$ep_text" \
  API_CFG_ENDPOINT_FILE="$ENDPOINT_FILE" \
  API_CFG_OPENAPI="$OPENAPI_PATH" \
  API_CFG_GRAPHQL="$GRAPHQL_URL" \
  API_CFG_AUTH_A="$AUTH_A" \
  API_CFG_AUTH_B="$AUTH_B" \
  API_CFG_AUTH_ADMIN="$AUTH_ADMIN" \
  API_CFG_RUN_ID="$RUN_ID" \
  API_CFG_FORCE="$FORCE" \
  API_CFG_RECON_DIR="${ACTIVE_RECON_DIR:-}" \
  API_CFG_RATE_TEST="$RATE_TEST" \
  API_CFG_RATE_URL="$RATE_URL" \
  API_CFG_RATE_REQUESTS="$RATE_REQUESTS" \
  API_CFG_KITERUNNER="$OPT_KITERUNNER" \
  API_CFG_KITE_WORDLIST="$KITE_WORDLIST" \
  API_CFG_ARJUN="$OPT_ARJUN" \
  API_CFG_DALFOX="$OPT_DALFOX" \
  API_CFG_GRAPHQL_PATH_ENUM="$OPT_GRAPHQL_PATH_ENUM" \
  API_CFG_SELECTED_STAGES="$SELECTED_STAGES" \
  python3 - "$cfg" <<'PYEOF'
import json
import os
import sys

def env(name, default=""):
    return os.environ.get(name, default)

def bool_env(name):
    return env(name, "").lower() in ("1", "true", "yes")

def lines(name):
    return [x for x in env(name, "").splitlines() if x.strip()]

cfg = {
    "mode": env("API_CFG_MODE", "scan"),
    "base_url": env("API_CFG_BASE_URL"),
    "host_key": env("API_CFG_HOST_KEY"),
    "out_root": env("API_CFG_OUT_ROOT"),
    "profile": env("API_CFG_PROFILE", "light"),
    "budget": int(env("API_CFG_BUDGET", "400") or "400"),
    "delay_ms": int(env("API_CFG_DELAY_MS", "50") or "0"),
    "timeout": int(env("API_CFG_TIMEOUT", "10") or "10"),
    "wordlists": lines("API_CFG_WORDLISTS"),
    "endpoints": lines("API_CFG_ENDPOINTS"),
    "endpoint_file": env("API_CFG_ENDPOINT_FILE"),
    "openapi": env("API_CFG_OPENAPI"),
    "graphql": env("API_CFG_GRAPHQL"),
    "auth_a": env("API_CFG_AUTH_A"),
    "auth_b": env("API_CFG_AUTH_B"),
    "auth_admin": env("API_CFG_AUTH_ADMIN"),
    "run_id": env("API_CFG_RUN_ID"),
    "force": bool_env("API_CFG_FORCE"),
    "recon_dir": env("API_CFG_RECON_DIR"),
    "selected_stages": env("API_CFG_SELECTED_STAGES"),
    "optional": {
        "rate_test": bool_env("API_CFG_RATE_TEST"),
        "rate_url": env("API_CFG_RATE_URL"),
        "rate_requests": int(env("API_CFG_RATE_REQUESTS", "15") or "15"),
        "kiterunner": bool_env("API_CFG_KITERUNNER"),
        "kite_wordlist": env("API_CFG_KITE_WORDLIST"),
        "arjun": bool_env("API_CFG_ARJUN"),
        "dalfox": bool_env("API_CFG_DALFOX"),
        "graphql_path_enum": bool_env("API_CFG_GRAPHQL_PATH_ENUM"),
    },
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
os.chmod(sys.argv[1], 0o600)
PYEOF
}

print_dry_run() {
  local base_url="$1" host_key="$2" profile="$3" budget="$4"
  local wl
  echo ""
  printf '%s=== Dry Run ===%s\n' "$C_BOLD" "$C_RESET"
  printf ' %sTarget:%s        %s\n' "$C_DIM" "$C_RESET" "$base_url"
  printf ' %sHost key:%s      %s\n' "$C_DIM" "$C_RESET" "$host_key"
  printf ' %sProfile:%s       %s\n' "$C_DIM" "$C_RESET" "$profile"
  printf ' %sBudget:%s        %s requests\n' "$C_DIM" "$C_RESET" "$budget"
  printf ' %sDelay:%s         %sms\n' "$C_DIM" "$C_RESET" "$DELAY_MS"
  printf ' %sTimeout:%s       %ss\n' "$C_DIM" "$C_RESET" "$TIMEOUT_SEC"
  printf ' %sAuth A:%s        %s\n' "$C_DIM" "$C_RESET" "$([ -n "$AUTH_A" ] && echo provided || echo none)"
  printf ' %sAuth B:%s        %s\n' "$C_DIM" "$C_RESET" "$([ -n "$AUTH_B" ] && echo provided || echo none)"
  printf ' %sAdmin header:%s  %s\n' "$C_DIM" "$C_RESET" "$([ -n "$AUTH_ADMIN" ] && echo provided || echo none)"
  printf ' %sOptional:%s      rate-test=%s kiterunner=%s arjun=%s dalfox=%s graphql-path-enum=%s\n' "$C_DIM" "$C_RESET" "$RATE_TEST" "$OPT_KITERUNNER" "$OPT_ARJUN" "$OPT_DALFOX" "$OPT_GRAPHQL_PATH_ENUM"
  printf ' %sWordlists:%s\n' "$C_DIM" "$C_RESET"
  for wl in "${RESOLVED_WL[@]}"; do
    printf '   - %s (%s entries)\n' "$(basename "$wl")" "$(grep -cEv '^\s*(#|$)' "$wl" 2>/dev/null || true)"
  done
  printf ' %sOpenAPI:%s       %s\n' "$C_DIM" "$C_RESET" "${OPENAPI_PATH:-auto-discover}"
  printf ' %sGraphQL:%s       %s\n' "$C_DIM" "$C_RESET" "${GRAPHQL_URL:-auto-discover}"
  printf ' %sRecon seeds:%s   %s\n' "$C_DIM" "$C_RESET" "${ACTIVE_RECON_DIR:-none}"
  printf ' %sOutput:%s        %s/%s/\n' "$C_DIM" "$C_RESET" "$API_RESULTS_BASE" "$host_key"
  printf ' %sTarget agg:%s    %s\n' "$C_DIM" "$C_RESET" "${TARGET_DOMAIN:-none (per-host output only)}"
  echo ""
}

profile_budget() {
  case "$1" in
    light) echo 400 ;;
    standard) echo 1500 ;;
    deep) echo 5000 ;;
    *) return 1 ;;
  esac
}

plan_entries() {
  local plan="$1"
  python3 - "$plan" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
plans = data.get("plans", [])
if not isinstance(plans, list) or not plans:
    print("NONE\t\t\t\t")
else:
    for p in plans:
        if not isinstance(p, dict):
            continue
        host = str(p.get("host") or p.get("url") or "").strip()
        intent = str(p.get("intent") or "default").replace("\t", " ").replace("\n", " ")
        profile = str(p.get("profile") or "").strip()
        try:
            conf = float(p.get("confidence", 1.0))
        except Exception:
            conf = 1.0
        if not host:
            continue
        host = host.replace("\t", " ").replace("\n", " ")
        action = "SKIP" if conf < 0.5 else "SCAN"
        print(f"{action}\t{host}\t{intent}\t{profile}\t{conf}")
PYEOF
}

aggregate_to_target() {
  local host_key="$1"
  local target="${TARGET_DOMAIN:-}"
  [ -z "$target" ] && return 0
  [ "$target" = "$host_key" ] && return 0
  local src_dir="${API_RESULTS_BASE}/${host_key}"
  local dst_dir="${API_RESULTS_BASE}/${target}"
  [ -d "$src_dir" ] || return 0
  mkdir -p "$dst_dir"
  local f src dst lines
  for f in endpoints.txt confirmed-findings.txt candidates.txt manual-review.txt openapi-paths.txt; do
    src="$src_dir/$f"
    dst="$dst_dir/$f"
    [ -s "$src" ] || continue
    if [ ! -s "$dst" ]; then
      cp "$src" "$dst" 2>/dev/null || { log_warn "cp failed — $f not aggregated"; continue; }
    else
      {
        echo ""
        echo "# source: ${host_key}"
        grep -vE '^\s*#' "$src" | sed '/^[[:space:]]*$/d'
      } >> "$dst"
    fi
    lines=$(grep -cve '^\s*\(#\|$\)' "$src" 2>/dev/null || true)
    log_ok "Aggregated $f -> $dst (${lines:-0} entries)"
  done
}

ACTIVE_CONFIG_FILE=""
ACTIVE_RECON_DIR=""
run_scan_target() {
  local raw_url="$1" profile="$2"
  local base_url host_key hostname budget cfg rc
  base_url="$(normalize_url "$raw_url")"
  host_key="$(host_key_for "$base_url")"
  hostname="$(hostname_for "$base_url")"
  if ! profile_budget "$profile" >/dev/null 2>&1; then
    log_err "Invalid profile '$profile' (expected light|standard|deep)"
    return 1
  fi
  budget="${MAX_REQ_OVERRIDE:-$(profile_budget "$profile")}"
  if ! resolve_wordlists "$profile"; then
    return 1
  fi
  if ! is_uint "$budget" || [ "$budget" -lt 1 ]; then
    log_err "Budget must be a positive integer"
    return 1
  fi
  ACTIVE_RECON_DIR=""
  if [ -n "$RECON_DIR_ARG" ]; then
    ACTIVE_RECON_DIR="$RECON_DIR_ARG"
  elif [ -n "${RECON_DIR:-}" ] && [ -d "${RECON_DIR:-}" ]; then
    ACTIVE_RECON_DIR="$RECON_DIR"
  else
    ACTIVE_RECON_DIR="$(find_recon_dir_for_host "$hostname")"
  fi
  if [ "$DRY_RUN" = "true" ]; then
    print_dry_run "$base_url" "$host_key" "$profile" "$budget"
    return 0
  fi
  cfg="$(mktemp "${TMPDIR:-/tmp}/swarmrecon-api-cfg.XXXXXX")"
  ACTIVE_CONFIG_FILE="$cfg"
  write_config "$cfg" "scan" "$base_url" "$host_key" "$profile" "$budget"
  log_info "API scan: $base_url | profile=$profile | budget=$budget | host=$host_key"
  set +e
  python3 "$API_SCAN_PY" --config "$cfg"
  rc=$?
  set -e
  rm -f "$cfg"; ACTIVE_CONFIG_FILE=""
  if [ "$rc" -eq 0 ]; then
    aggregate_to_target "$host_key"
    return 0
  elif [ "$rc" -eq 2 ]; then
    log_warn "Scan skipped for $base_url (preflight/configuration failure)"
    return 2
  else
    log_err "API scan failed for $base_url (exit $rc)"
    return "$rc"
  fi
}

run_report_only_target() {
  local raw_url="$1"
  local base_url host_key cfg rc
  base_url="$(normalize_url "$raw_url")"
  host_key="$(host_key_for "$base_url")"
  RESOLVED_WL=()
  if [ ! -d "${API_RESULTS_BASE}/${host_key}" ]; then
    log_err "No results directory for $host_key under ${API_RESULTS_BASE}"
    return 1
  fi
  cfg="$(mktemp "${TMPDIR:-/tmp}/swarmrecon-api-cfg.XXXXXX")"
  ACTIVE_CONFIG_FILE="$cfg"
  write_config "$cfg" "report_only" "$base_url" "$host_key" "$PROFILE" "$(profile_budget "$PROFILE" 2>/dev/null || echo 400)"
  set +e
  python3 "$API_SCAN_PY" --config "$cfg"
  rc=$?
  set -e
  rm -f "$cfg"; ACTIVE_CONFIG_FILE=""
  if [ "$rc" -eq 0 ]; then
    aggregate_to_target "$host_key"
  fi
  return "$rc"
}

# =========================================================================
# MAIN
# =========================================================================
MODE=""
URL=""
PLAN_FILE=""
PROFILE="light"
PROFILE_NUM=1
PROFILE_EXPLICIT="false"
MAX_REQ_OVERRIDE=""
DELAY_MS=50
TIMEOUT_SEC=10
TARGET_DOMAIN=""
FRESH_AGGREGATE="false"
DRY_RUN="false"
FORCE="false"
REPORT_ONLY="false"
AUTH_A=""
AUTH_B=""
AUTH_ADMIN=""
ENDPOINT_FILE=""
OPENAPI_PATH=""
GRAPHQL_URL=""
RECON_DIR_ARG=""
RATE_TEST="false"
RATE_URL=""
RATE_REQUESTS=15
OPT_KITERUNNER="false"
KITE_WORDLIST=""
OPT_ARJUN="false"
OPT_DALFOX="false"
OPT_GRAPHQL_PATH_ENUM="false"
SELECTED_STAGES=""
CUSTOM_WORDLISTS=()
EXTRA_ENDPOINTS=()
HEADER_VALUE=""
RUN_ID=$(date -u +"%Y%m%d-%H%M%S")-$(openssl rand -hex 3 2>/dev/null || echo "000000")

# Interactive mode (no args)
if [ $# -eq 0 ]; then
  printf '%sapi-testing — interactive mode%s\n' "$C_BOLD" "$C_RESET"
  URL=""
  while [ -z "$URL" ]; do
    read -rp "${C_CYAN}Target URL:${C_RESET} " URL || { echo; log_err "stdin closed"; exit 1; }
    URL="${URL# }"; URL="${URL% }"
    [ -z "$URL" ] && echo "(URL required)"
  done
  list_profiles
  profile_choice=""
  while [ -z "$profile_choice" ]; do
    read -rp "${C_CYAN}Profile number (1-3, 'l'=list):${C_RESET} " choice || { echo; log_err "stdin closed"; exit 1; }
    case "$choice" in
      l|L|list) list_profiles; continue ;;
      '' ) echo "(number required)"; continue ;;
      1) profile_choice="light" ;;
      2) profile_choice="standard" ;;
      3) profile_choice="deep" ;;
      *) echo "Invalid number — choose 1-3 (or 'l' to list)" ;;
    esac
  done
  PROFILE="$profile_choice"
  case "$PROFILE" in
    light) PROFILE_NUM=1 ;;
    standard) PROFILE_NUM=2 ;;
    deep) PROFILE_NUM=3 ;;
  esac

  stage_choice=""
  while [ -z "$stage_choice" ]; do
    read -rp "${C_CYAN}Select stages (comma-separated N or N.N, e.g. 1.1,2.4,3.2, or 'all', 'l' to list):${C_RESET} " stage_choice || { echo; log_err "stdin closed"; exit 1; }
    stage_choice="${stage_choice# }"; stage_choice="${stage_choice% }"
    case "$stage_choice" in
      '' ) echo "(selection required)"; continue ;;
      l|L|list) list_stages; stage_choice="" ; continue ;;
      all|ALL) SELECTED_STAGES="all" ;;
      *) 
        # Validate each token is like N or N.N and matches chosen profile
        ok=1
        IFS=',' read -ra ST <<< "$stage_choice"
        for t in "${ST[@]}"; do
          t="${t# }"; t="${t% }"
          case "$t" in
            [1-3]|[1-3].[1-9]) ;;
            *) echo "Invalid stage: $t — use N or N.N (e.g. 1.1, 2.4, 3)"; ok=0 ; continue ;;
          esac
          # Stage must belong to chosen profile category (1.x/2.x/3.x)
          case "$t" in
            "$PROFILE_NUM"|"$PROFILE_NUM".*) ;;
            *) echo "Stage $t doesn't match profile $PROFILE ($PROFILE_NUM.x) — use $PROFILE_NUM.x stages"; ok=0 ;;
          esac
        done
        [ "$ok" = "1" ] && SELECTED_STAGES="$stage_choice" || stage_choice=""
        ;;
    esac
  done

  echo ""
  echo "Profile $PROFILE ($PROFILE_NUM.x stages only)."
  echo "Use 'all' to run every stage across all categories."
  if [ "$PROFILE" = "deep" ] && [ "$SELECTED_STAGES" != "all" ]; then
    echo "  [!] Deep profile with partial stages — you may burn budget on limited coverage."
    echo "      Use 'all' for full deep coverage, or a lighter profile for fewer stages."
  fi
  echo ""

  # ── Determine if any selected stage needs auth ─────────────────────────
  NEEDS_AUTH="false"
  if [ "$SELECTED_STAGES" = "all" ]; then
    NEEDS_AUTH="true"
  else
    IFS=',' read -ra AUTH_STAGES <<< "$SELECTED_STAGES"
    for t in "${AUTH_STAGES[@]}"; do
      t="${t# }"; t="${t% }"
      case "$t" in
        2.1|2.3|2.5) NEEDS_AUTH="true" ;;
      esac
    done
  fi

  if [ "$NEEDS_AUTH" = "true" ]; then
    echo "--- Optional auth headers (press Enter to skip each) ---"
    echo "  A: your account token       (used for auth-required checks)"
    echo "  B: second account token     (enables BOLA/BFLA cross-account tests)"
    echo "  Admin: privileged token     (BFLA compare against user token)"
    echo ""
    echo "Tokens are never logged or written to disk. Type each when prompted,"
    echo "or press Enter to skip."
    echo ""

    read -rp "${C_CYAN}Auth header A (your account, blank=skip):${C_RESET} " AUTH_A || { echo; log_err "stdin closed"; exit 1; }
    read -rp "${C_CYAN}Auth header B (second account, blank=skip):${C_RESET} " AUTH_B || { echo; log_err "stdin closed"; exit 1; }
    read -rp "${C_CYAN}Admin auth header (privileged, blank=skip):${C_RESET} " AUTH_ADMIN || { echo; log_err "stdin closed"; exit 1; }
  else
    log_info "Selected stages are discovery-only — skipping auth headers."
  fi
  MODE="url"
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --url) need_value "$@"; URL="$2"; MODE="url"; shift 2 ;;
    --plan) need_value "$@"; PLAN_FILE="$2"; MODE="plan"; shift 2 ;;
    --profile) need_value "$@"; PROFILE="$2"; PROFILE_EXPLICIT="true"; case "$2" in light) PROFILE_NUM=1 ;; standard) PROFILE_NUM=2 ;; deep) PROFILE_NUM=3 ;; esac; shift 2 ;;
    --wordlist) need_value "$@"; CUSTOM_WORDLISTS+=("$2"); shift 2 ;;
    --endpoint) need_value "$@"; EXTRA_ENDPOINTS+=("$2"); shift 2 ;;
    --endpoint-file) need_value "$@"; ENDPOINT_FILE="$2"; shift 2 ;;
    --openapi) need_value "$@"; OPENAPI_PATH="$2"; shift 2 ;;
    --graphql) need_value "$@"; GRAPHQL_URL="$2"; shift 2 ;;
    --recon-dir) need_value "$@"; RECON_DIR_ARG="$2"; shift 2 ;;
    --auth-header) need_value "$@"; AUTH_A="$2"; shift 2 ;;
    --auth-file) need_value "$@"; read_header_file "$2" || exit 1; AUTH_A="$HEADER_VALUE"; shift 2 ;;
    --auth-header-b) need_value "$@"; AUTH_B="$2"; shift 2 ;;
    --auth-file-b) need_value "$@"; read_header_file "$2" || exit 1; AUTH_B="$HEADER_VALUE"; shift 2 ;;
    --admin-header) need_value "$@"; AUTH_ADMIN="$2"; shift 2 ;;
    --admin-file) need_value "$@"; read_header_file "$2" || exit 1; AUTH_ADMIN="$HEADER_VALUE"; shift 2 ;;
    --delay) need_value "$@"; DELAY_MS="$2"; shift 2 ;;
    --timeout) need_value "$@"; TIMEOUT_SEC="$2"; shift 2 ;;
    --max-requests) need_value "$@"; MAX_REQ_OVERRIDE="$2"; shift 2 ;;
    --rate-test) RATE_TEST="true"; shift ;;
    --rate-url) need_value "$@"; RATE_URL="$2"; shift 2 ;;
    --rate-requests) need_value "$@"; RATE_REQUESTS="$2"; shift 2 ;;
    --target) need_value "$@"; TARGET_DOMAIN="$2"; shift 2 ;;
    --fresh-aggregate) FRESH_AGGREGATE="true"; shift ;;
    --dry-run) DRY_RUN="true"; shift ;;
    --force) FORCE="true"; shift ;;
    --report-only) REPORT_ONLY="true"; shift ;;
    --kiterunner) OPT_KITERUNNER="true"; shift ;;
    --kite-wordlist) need_value "$@"; KITE_WORDLIST="$2"; shift 2 ;;
    --arjun) OPT_ARJUN="true"; shift ;;
    --dalfox) OPT_DALFOX="true"; shift ;;
    --graphql-path-enum) OPT_GRAPHQL_PATH_ENUM="true"; shift ;;
    --stages) need_value "$@"; SELECTED_STAGES="$2"; shift 2 ;;
    --list-wordlists) list_wordlists; exit 0 ;;
    --help|-h) usage ;;
    *) log_err "Unknown option: $1"; usage 1 ;;
  esac
done

# Validate options
if [ ! -f "$API_SCAN_PY" ]; then
  log_err "Missing core scanner: $API_SCAN_PY"
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  log_err "python3 is required (stdlib only; no pip packages needed)"
  exit 1
fi
if [ -z "$MODE" ]; then
  log_err "Missing --url or --plan (run with no args for interactive mode)"
  usage 1
fi
case "$PROFILE" in
  light|standard|deep) ;;
  *) log_err "Invalid profile '$PROFILE' (expected light|standard|deep)"; usage 1 ;;
esac
if ! is_uint "$DELAY_MS"; then log_err "--delay must be a non-negative integer"; exit 1; fi
if ! is_uint "$TIMEOUT_SEC" || [ "$TIMEOUT_SEC" -lt 1 ]; then log_err "--timeout must be a positive integer"; exit 1; fi
if ! is_uint "$RATE_REQUESTS" || [ "$RATE_REQUESTS" -lt 1 ] || [ "$RATE_REQUESTS" -gt 30 ]; then
  log_err "--rate-requests must be between 1 and 30"
  exit 1
fi
if [ -n "$MAX_REQ_OVERRIDE" ] && { ! is_uint "$MAX_REQ_OVERRIDE" || [ "$MAX_REQ_OVERRIDE" -lt 1 ]; }; then
  log_err "--max-requests must be a positive integer"
  exit 1
fi
if [ -n "$TARGET_DOMAIN" ]; then
  TARGET_DOMAIN="${TARGET_DOMAIN//\//_}"
fi
if [ ! -d "$WL_DIR" ]; then
  log_warn "Wordlist dir not found: $WL_DIR"
fi
if [ -n "$ENDPOINT_FILE" ] && [ ! -r "$ENDPOINT_FILE" ]; then
  log_err "Endpoint file not readable: $ENDPOINT_FILE"
  exit 1
fi
if [ -n "$OPENAPI_PATH" ] && [[ "$OPENAPI_PATH" != http://* && "$OPENAPI_PATH" != https://* ]] && [ ! -r "$OPENAPI_PATH" ]; then
  log_err "OpenAPI file not readable: $OPENAPI_PATH"
  exit 1
fi
if [ -n "$RECON_DIR_ARG" ] && [ ! -d "$RECON_DIR_ARG" ]; then
  log_err "Recon directory not found: $RECON_DIR_ARG"
  exit 1
fi

# Fresh aggregate: truncate target files once, before any batch scans.
if [ "$FRESH_AGGREGATE" = "true" ] && [ -n "$TARGET_DOMAIN" ] && [ "$DRY_RUN" != "true" ]; then
  mkdir -p "${API_RESULTS_BASE}/${TARGET_DOMAIN}"
  : > "${API_RESULTS_BASE}/${TARGET_DOMAIN}/endpoints.txt"
  : > "${API_RESULTS_BASE}/${TARGET_DOMAIN}/confirmed-findings.txt"
  : > "${API_RESULTS_BASE}/${TARGET_DOMAIN}/candidates.txt"
  : > "${API_RESULTS_BASE}/${TARGET_DOMAIN}/manual-review.txt"
  log_info "Fresh aggregate: truncated api-results/${TARGET_DOMAIN} targets"
fi

if [ "$MODE" = "plan" ]; then
  if [ ! -f "$PLAN_FILE" ]; then
    log_err "Plan file not found: $PLAN_FILE"
    exit 1
  fi
  if ! python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$PLAN_FILE" 2>/dev/null; then
    log_err "Plan file is not valid JSON: $PLAN_FILE"
    exit 1
  fi
  log_info "Reading scan plan: $PLAN_FILE"
  saw_any=0
  while IFS=$'\t' read -r action host intent plan_profile conf; do
    [ -z "${action:-}" ] && continue
    if [ "$action" = "NONE" ]; then
      log_warn "No plans in scan plan — nothing to scan"
      continue
    fi
    if [ "$action" = "SKIP" ]; then
      log_info "  Skip low-confidence plan: host=$host confidence=$conf"
      continue
    fi
    plan_profile="${plan_profile:-$PROFILE}"
    if ! profile_budget "$plan_profile" >/dev/null 2>&1; then
      log_warn "Plan entry has invalid profile '$plan_profile' — using $PROFILE"
      plan_profile="$PROFILE"
    fi
    saw_any=1
    if [ "$REPORT_ONLY" = "true" ] && [ "$DRY_RUN" = "true" ]; then
      base_url="$(normalize_url "$host")"
      host_key="$(host_key_for "$base_url")"
      echo ""
      echo "=== Dry Run (report-only) ==="
      echo "Target:        $base_url"
      echo "Host key:      $host_key"
      echo "Evidence:      ${API_RESULTS_BASE}/${host_key}/evidence/scan-results.json"
      echo "Action:        regenerate reports from existing evidence (no network)"
      rc=0
    elif [ "$REPORT_ONLY" = "true" ]; then
      set +e
      run_report_only_target "$host"
      rc=$?
      set -e
    else
      # Dry-run is handled inside run_scan_target (no files written).
      set +e
      run_scan_target "$host" "$plan_profile"
      rc=$?
      set -e
    fi
    [ "$rc" -eq 1 ] && log_warn "Plan entry skipped after failure: $host"
  done < <(plan_entries "$PLAN_FILE")
  if [ "$saw_any" -eq 0 ] && [ "$DRY_RUN" != "true" ]; then
    log_warn "No scannable hosts in plan"
  fi
  log_ok "api-testing complete"
  exit 0
fi

# --url mode
if [ -z "$URL" ]; then
  log_err "--url requires a URL"
  usage 1
fi
if [ "$REPORT_ONLY" = "true" ] && [ "$DRY_RUN" = "true" ]; then
  base_url="$(normalize_url "$URL")"
  host_key="$(host_key_for "$base_url")"
  echo ""
  printf '%s=== Dry Run (report-only) ===%s\n' "$C_BOLD" "$C_RESET"
  printf ' %sTarget:%s        %s\n' "$C_DIM" "$C_RESET" "$base_url"
  printf ' %sHost key:%s      %s\n' "$C_DIM" "$C_RESET" "$host_key"
  printf ' %sEvidence:%s      %s/%s/evidence/scan-results.json\n' "$C_DIM" "$C_RESET" "$API_RESULTS_BASE" "$host_key"
  printf ' %sAction:%s        regenerate reports from existing evidence (no network)\n' "$C_DIM" "$C_RESET"
  echo ""
  log_ok "api-testing complete"
  exit 0
fi
if [ "$REPORT_ONLY" = "true" ]; then
  set +e
  run_report_only_target "$URL"
  rc=$?
  set -e
  [ "$rc" -ne 0 ] && exit "$rc"
  log_ok "api-testing complete"
  exit 0
fi
set +e
run_scan_target "$URL" "$PROFILE"
rc=$?
set -e
if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
  exit "$rc"
fi
log_ok "api-testing complete"
exit 0
