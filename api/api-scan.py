#!/usr/bin/env python3
"""Core manual API security scanner used by api-testing.sh.

Design goals:
  * manual, bounded, authorized testing only (no DoS / no blind brute force);
  * findings are split into confirmed observations and candidates;
  * every output is redacted (credentials never reach logs/evidence);
  * conservative checks: authorization/role conclusions stay candidates unless
    an objective technical behaviour (e.g. alg:none accepted) is verified.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

UA = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
    "Gecko/20100101 Firefox/128.0"
)
MAX_BODY = 256 * 1024
SENSITIVE_QUERY_RE = re.compile(
    r"(token|key|secret|auth|pass|signature|sig|session|jwt|code)", re.I
)
ERROR_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)", re.I),
    re.compile(r"\bSQLSTATE\[", re.I),
    re.compile(r"mysql_(?:query|fetch|connect)", re.I),
    re.compile(r"PostgreSQL.*ERROR", re.I),
    re.compile(r"\bORA-\d{5}\b"),
    re.compile(r"java\.lang\.[A-Za-z]+Exception"),
    re.compile(r"\bat\s+[\w.$]+\([\w.]+\.java:\d+\)"),
    re.compile(r"System\.(?:NullReference|ArgumentException)"),
    re.compile(r"<b>(?:Warning|Fatal error)</b>:"),
    re.compile(r" on line \d+ in /[^<\s]+\.php"),
    re.compile(r"Werkzeug Debugger|werkzeug\.debugger", re.I),
    re.compile(r"DEBUG\s*=\s*True"),
    re.compile(r"You have an error in your SQL syntax", re.I),
    re.compile(r"Unclosed quotation mark after the character string", re.I),
    re.compile(r"sqlite3\.OperationalError"),
    re.compile(r"MongoServerError|MongooseError"),
]
SENSITIVE_JSON_RE = re.compile(
    r"^(?:password|passwd|password_hash|passwd_hash|secret|client_secret|"
    r"api[_-]?key|private[_-]?key|credit[_-]?card|card[_-]?number|ssn|"
    r"social[_-]?security|is[_-]?admin|role|permissions?|balance|iban|"
    r"bank[_-]?account|internal[_-]?id)$",
    re.I,
)
ID_PARAM_RE = re.compile(r"^(?:id|user_?id|account_?id|order_?id|item_?id|object_?id|uuid|objectId|resourceId|ownerId|customerId|itemId|orderId)$", re.I)
SSRF_PARAM_RE = re.compile(
    r"^(?:url|uri|callback|webhook|redirect|redirect_uri|next|target|dest|"
    r"destination|fetch|proxy|host|domain|image|avatar|file|path|endpoint|link|"
    r"source|site|feed|share_url|return_url)$",
    re.I,
)
ADMIN_PATH_RE = re.compile(
    r"/(?:admin|internal|manage(?:ment)?|superuser|staff|console|backoffice|"
    r"root|roles?|permissions?|actuator|ops|admin-api|privileged|sudo)(?:/|$|\?)",
    re.I,
)
PRIVATE_PATH_RE = re.compile(
    r"/(?:admin|user|users|me|account|profile|settings|internal|private|"
    r"billing|payment|orders?|cart|token|keys?|sessions?)(?:/|$|\?)",
    re.I,
)
AUTH_PATH_RE = re.compile(
    r"/(?:auth|login|logout|signin|sign-in|register|signup|sign-up|token|"
    r"oauth2?|authorize|refresh|password|forgot|reset|verify|sso|saml|callback|mfa|2fa)(?:/|$|\?)",
    re.I,
)
WRITE_PATH_RE = re.compile(
    r"/(?:update|create|edit|settings|profile|account|users?|admin|roles?|"
    r"orders?|cart|checkout|payment|subscription|webhook)(?:/|$|\?)",
    re.I,
)
LOGIC_PATH_RE = re.compile(
    r"/(?:checkout|cart|payment|order|refund|coupon|promo|transfer|withdraw|"
    r"deposit|invite|referral|redeem|cancel|reset|register|signup|billing|"
    r"subscription|purchase|points|wallet|credit)(?:/|$|\?)",
    re.I,
)
INVENTORY_PATH_RE = re.compile(
    r"/(?:v[0-9]+|beta|legacy|old|internal|staging|test|dev|deprecated|"
    r"shadow|experimental)(?:/|$|\?)",
    re.I,
)
UNSAFE_CONSUMPTION_RE = re.compile(
    r"/(?:integration|integrations|webhook|webhooks|callback|external|import|"
    r"sync|fetch|proxy|third[-_]?party)(?:/|$|\?)",
    re.I,
)

OPENAPI_PROBE_PATHS = [
    "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
    "/api-docs", "/api-docs.json", "/swagger-ui.html", "/swagger/v1/swagger.json",
    "/v1/swagger.json", "/v2/swagger.json", "/v3/swagger.json",
    "/api/swagger.json", "/docs/api", "/api/docs", "/redoc",
    "/api-docs/v1/openapi.json", "/api/openapi.json", "/openapi",
    "/v1/api-docs", "/swagger-resources", "/q/swagger-ui", "/q/openapi",
    "/docs", "/scalar", "/rapidoc",
]
GRAPHQL_PROBE_PATHS = [
    "/graphql", "/api/graphql", "/graphql/api", "/v1/graphql", "/v2/graphql",
    "/gql", "/graph", "/query", "/api/gql", "/api/v1/graphql",
    "/graphiql", "/subscriptions", "/graphql/console",
]
DEBUG_PROBE_PATHS = [
    "/debug", "/trace", "/actuator", "/actuator/health", "/actuator/env",
    "/actuator/heapdump", "/actuator/mappings", "/actuator/metrics",
    "/metrics", "/health", "/healthz", "/info", "/env", "/server-status",
    "/server-info", "/phpinfo.php", "/console",
    "/actuator/beans", "/actuator/configprops", "/actuator/httptrace",
    "/actuator/threaddump", "/_profiler", "/elmah.axd",
]
DOC_SIGNAL_PATHS = (
    "/swagger", "/openapi", "/api-docs", "/api-doc", "/redoc", "/docs/api",
)
IDENTITY_PATHS = [
    "/api/me", "/api/user", "/api/users/me", "/api/profile", "/api/account",
    "/api/v1/me", "/api/v1/user", "/api/v1/users/me", "/me", "/userinfo",
    "/api/v2/me", "/api/v2/users/me",
]
GRAPHQL_INTROSPECTION = (
    "query IntrospectionQuery{__schema{queryType{name}mutationType{name}"
    "subscriptionType{name}types{...FullType}directives{name description "
    "locations args{...InputArg}}}fragment FullType on __Type{kind name "
    "description fields(includeDeprecated:true){name description args{...InputArg}"
    "type{...TypeRef}isDeprecated deprecationReason}inputFields{...InputArg}"
    "interfaces{...TypeRef}enumValues(includeDeprecated:true){name description "
    "isDeprecated deprecationReason}possibleTypes{...TypeRef}}"
    "fragment InputArg on __InputValue{name description type{...TypeRef}defaultValue}"
    "fragment TypeRef on __Type{kind name ofType{kind name ofType{kind name "
    "ofType{kind name ofType{kind name ofType{kind name ofType{kind name "
    "ofType{kind name}}}}}}}}}"
)


def log(level: str, msg: str) -> None:
    colors = {"ok": "\033[0;32m[+]\033[0m", "err": "\033[0;31m[-]\033[0m",
              "warn": "\033[1;33m[!]\033[0m", "info": "\033[0;36m[*]\033[0m"}
    print(f"{colors.get(level, '[.]')} {msg}", flush=True)


def redact_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
        netloc = parts.netloc
        if "@" in netloc:
            netloc = "***@" + netloc.split("@", 1)[1]
        q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        red = []
        for k, v in q:
            if SENSITIVE_QUERY_RE.search(k):
                red.append((k, "REDACTED"))
            else:
                red.append((k, v))
        query = urllib.parse.urlencode(red, doseq=True)
        return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except Exception:
        return url.split("?", 1)[0]


def safe_url_host(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return (p.hostname or "").lower()


def parse_header(raw: str | None, label: str):
    if not raw or not raw.strip():
        return None, None
    if "\r" in raw or "\n" in raw:
        raise ValueError(f"{label} header contains a newline")
    raw = raw.strip()
    if ":" in raw:
        name, value = raw.split(":", 1)
        name, value = name.strip(), value.strip()
    else:
        name, value = "Authorization", raw
        if value and not re.match(r"^(?:Bearer|Basic|Token|ApiKey)\s+", value, re.I):
            if value.count(".") == 2:
                value = "Bearer " + value
    if not name or not value or any(c in name for c in "\r\n:"):
        raise ValueError(f"invalid {label} header")
    return name, value


def b64url_decode(data: str):
    try:
        data += "=" * (-len(data) % 4)
        return json.loads(base64.urlsafe_b64decode(data.encode()).decode("utf-8", "replace"))
    except Exception:
        return None


def b64url_encode(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_jwt(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        return None, None
    return b64url_decode(parts[0]), b64url_decode(parts[1])


def _forge_hs256_jwt(payload: dict) -> str | None:
    """Re-sign a JWT payload as HS256 with a plausible guessed secret.

    Tries a small list of common secrets; returns the first forged token.
    Only used for the single-request algorithm-confusion probe in auth_tests().
    """
    if not isinstance(payload, dict):
        return None
    header = {"alg": "HS256", "typ": "JWT"}
    signing_input = b64url_encode(header).encode() + b"." + b64url_encode(payload).encode()
    for secret in ("secret", "password", "changeme", "development", "123456",
                   "secret-key", "mysecret", "jwtsecret"):
        sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
        return signing_input.decode() + "." + sig_b64
    return None


def extract_bearer(headers: dict | None) -> str | None:
    if not headers:
        return None
    for k, v in headers.items():
        if k.lower() == "authorization":
            m = re.match(r"(?i)^Bearer\s+(\S+)$", v.strip())
            if m:
                return m.group(1)
    return None


class Resp:
    def __init__(self, url, method, status, headers, raw, text, elapsed_ms, error=None, truncated=False):
        self.url = url
        self.method = method
        self.status = status
        self.headers = headers
        self.raw = raw
        self.text = text
        self.elapsed_ms = elapsed_ms
        self.error = error
        self.truncated = truncated
        self.length = len(raw)
        self.words = len(text[:100000].split())
        self.content_type = headers.get("content-type", "") if headers else ""
        self.json = None
        stripped = text.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                self.json = json.loads(text)
            except Exception:
                self.json = None
        self.norm_hash = self._norm_hash(text)

    @staticmethod
    def _norm_hash(text: str) -> str:
        t = text[:100000].lower()
        t = re.sub(r"[0-9a-f]{8,}", "x", t)
        t = re.sub(r"\d+", "#", t)
        t = re.sub(r"\s+", " ", t).strip()
        return hashlib.sha1(t.encode("utf-8", "replace")).hexdigest()

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Scanner:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.mode = cfg.get("mode", "scan")
        self.base_url = cfg["base_url"].rstrip("/")
        p = urllib.parse.urlsplit(self.base_url)
        self.scheme = p.scheme.lower()
        self.netloc = p.netloc
        self.origin = f"{self.scheme}://{self.netloc}"
        self.base_path = p.path.rstrip("/") if p.path not in ("", "/") else ""
        self.host_key = cfg["host_key"]
        self.out_root = cfg["out_root"]
        self.out_dir = os.path.join(self.out_root, self.host_key)
        self.ev_dir = os.path.join(self.out_dir, "evidence")
        self.cand_dir = os.path.join(self.out_dir, "candidates")
        self.conf_dir = os.path.join(self.out_dir, "confirmed")
        self.profile = cfg.get("profile", "light")
        self.budget = int(cfg.get("budget") or 400)
        self.delay_ms = int(cfg.get("delay_ms") or 0)
        self.timeout = max(1, int(cfg.get("timeout") or 10))
        self.requests = 0
        self.budget_hit = False
        self.last_req = 0.0
        self.stopped_reason = "completed"
        self.request_log_fh = None
        self.headers_by_kind = {}
        for kind, key in (("a", "auth_a"), ("b", "auth_b"), ("admin", "auth_admin")):
            k, v = parse_header(cfg.get(key), key)
            if k:
                self.headers_by_kind[kind] = {k: v}
        self.opener = urllib.request.build_opener(NoRedirect())
        self.controls: list[Resp] = []
        self.waf = ""
        self.endpoints: dict[tuple[str, str], dict] = {}
        self.findings: list[dict] = []
        self.manual: list[dict] = []
        self.openapi_paths: list[str] = []
        self.openapi_seen: set[str] = set()
        self.graphql_endpoints: list[str] = []
        self.graphql_schema = None
        self.graphql_introspection_file = ""
        self.openapi_docs: list[dict] = []
        self.discovered_html_docs: set[str] = set()
        self.seen_discovery: set[str] = set()
        self.started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.finished = ""
        self._reported_findings: set[tuple] = set()
        self.request_counts: Counter = Counter()

    # ── setup / HTTP ────────────────────────────────────────────────────
    def can_request(self) -> bool:
        if self.requests >= self.budget:
            self.budget_hit = True
            if self.stopped_reason == "completed":
                self.stopped_reason = "budget_exhausted"
            return False
        return True

    def headers_for(self, kind: str | None = None, extra: dict | None = None) -> dict:
        h = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity",
             "Connection": "close"}
        if kind and kind in self.headers_by_kind:
            h.update(self.headers_by_kind[kind])
        if extra:
            h.update(extra)
        return h

    def request(self, method, url, auth: str | None = None, body=None,
                extra_headers: dict | None = None, source="probe",
                bypass_delay=False, timeout=None) -> Resp | None:
        if not self.can_request():
            return None
        url = url.strip()
        if not self.in_scope(url):
            return None
        if body is not None and not isinstance(body, (bytes, bytearray)):
            body = str(body).encode("utf-8")
        if not bypass_delay and self.delay_ms > 0:
            wait = self.delay_ms / 1000.0 - (time.monotonic() - self.last_req)
            if wait > 0:
                time.sleep(wait)
        headers = self.headers_for(auth, extra_headers)
        deadline = self.timeout if timeout is None else max(1, timeout)
        t0 = time.monotonic()
        status = 0
        resp_headers: dict[str, str] = {}
        raw = b""
        error = None
        resp_obj = None
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            resp_obj = self.opener.open(req, timeout=deadline)
            status = int(getattr(resp_obj, "status", 0) or 0)
            for k, v in resp_obj.headers.items():
                resp_headers[k.lower()] = v
            raw = resp_obj.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            status = int(e.code or 0)
            try:
                for k, v in e.headers.items():
                    resp_headers[k.lower()] = v
                raw = e.read(MAX_BODY + 1)
            except Exception:
                raw = b""
        except Exception as e:
            error = str(e)
        finally:
            if resp_obj is not None:
                try:
                    resp_obj.close()
                except Exception:
                    pass
        elapsed = int((time.monotonic() - t0) * 1000)
        truncated = len(raw) > MAX_BODY
        raw = raw[:MAX_BODY]
        text = raw.decode("utf-8", errors="replace")
        resp = Resp(url, method, status, resp_headers, raw, text,
                    elapsed, error=error, truncated=truncated)
        self.requests += 1
        self.request_counts[source] += 1
        self.last_req = time.monotonic()
        if self.request_log_fh:
            auth_tag = f" auth={auth}" if auth else ""
            err_tag = f" error={error}" if error else ""
            self.request_log_fh.write(
                f"#{self.requests:04d} {method} {redact_url(url)} -> "
                f"{status or 'ERR'} {resp.length}B {elapsed}ms "
                f"[{source}]{auth_tag}{err_tag}\n"
            )
            self.request_log_fh.flush()
        return resp

    def in_scope(self, url: str) -> bool:
        try:
            p = urllib.parse.urlsplit(url)
        except Exception:
            return False
        if p.scheme.lower() not in ("http", "https"):
            return False
        return p.netloc.lower() == self.netloc.lower()

    def join_path(self, path: str) -> str:
        path = (path or "").strip()
        if not path:
            return self.base_url
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if path.startswith("/"):
            return self.origin + path
        base = self.base_url if self.base_path else self.origin
        bp = self.base_path.lstrip("/")
        if bp and (path == bp or path.startswith(bp + "/")):
            path = path[len(bp):].lstrip("/")
        if not path:
            return base
        return base.rstrip("/") + "/" + path

    def add_finding(self, verdict: str, category: str, check: str, title: str,
                    url: str, method: str = "GET", severity: str = "low",
                    detail: str = "", confidence: str = "medium") -> None:
        key = (verdict, category, check, url, method)
        if key in self._reported_findings:
            return
        self._reported_findings.add(key)
        self.findings.append({
            "verdict": verdict, "category": category, "check": check,
            "title": title, "url": redact_url(url), "method": method,
            "severity": severity, "detail": detail, "confidence": confidence,
        })

    def add_manual(self, category: str, reason: str, url: str, method: str = "GET") -> None:
        key = (category, reason, url, method)
        if any((m.get("category"), m.get("reason"), m.get("url"), m.get("method")) == key for m in self.manual):
            return
        self.manual.append({
            "category": category, "reason": reason,
            "url": redact_url(url), "method": method,
        })

    def add_endpoint(self, url: str, method: str = "GET", resp: Resp | None = None,
                     source: str = "probe", status=None) -> None:
        if not self.in_scope(url):
            return
        method = method.upper()
        clean = url.split("#", 1)[0]
        key = (method, clean)
        st = status if status is not None else (resp.status if resp else 0)
        entry = self.endpoints.get(key)
        if not entry:
            entry = {
                "method": method, "url": redact_url(clean), "_raw_url": clean,
                "status": st, "content_type": (resp.content_type if resp else ""),
                "length": (resp.length if resp else 0), "source": source,
                "bytes": (resp.length if resp else 0),
            }
            self.endpoints[key] = entry
        else:
            if st and not entry.get("status"):
                entry["status"] = st
            if resp:
                entry["content_type"] = resp.content_type
                entry["length"] = resp.length
                entry["bytes"] = resp.length
            if source not in entry.get("source", ""):
                entry["source"] = (entry.get("source", "") + "," + source).strip(",")

    # ── preflight / soft-shell controls ─────────────────────────────────
    def detect_waf(self, resp: Resp) -> str:
        body = resp.text[:200000].lower()
        h = resp.headers
        if "cf-ray" in h or re.search(r"cf-chl|challenge-platform|__cf_chl|just a moment", body):
            return "cloudflare"
        if re.search(r"captcha-delivery\.com|geo\.captcha|\"rt\":\"c\"", body):
            return "datadome"
        if "_abck" in body or "sensor_data" in body:
            return "akamai"
        if "aws" in body and ("request blocked" in body or "waf" in body):
            return "aws_waf"
        if resp.status in (403, 503) and ("access denied" in body or "blocked" in body):
            return f"block_{resp.status}"
        return ""

    def preflight(self) -> bool:
        host = urllib.parse.urlsplit(self.base_url).hostname or ""
        try:
            socket.getaddrinfo(host, None)
        except Exception as e:
            log("err", f"DNS resolution failed for {host}: {e}")
            return False
        r = self.request("GET", self.base_url, source="preflight")
        if r is None or r.status == 0:
            log("err", f"Target unreachable: {self.base_url}" + (f" ({r.error})" if r and r.error else ""))
            return False
        self.waf = self.detect_waf(r)
        log("ok", f"Pre-flight OK: {self.base_url} -> HTTP {r.status}" +
            (f" | WAF suspected: {self.waf}" if self.waf else ""))
        # Controls for SPA soft-shell / catch-all responses.
        token = hashlib.sha1(os.urandom(8)).hexdigest()[:10]
        ctl_paths = [f"/api-fp-control-{token}/"]
        if self.base_path:
            ctl_paths.append(f"{self.base_path}/api-fp-control-{token}/")
        for ctl_path in ctl_paths:
            ctl_url = self.origin + ctl_path
            c = self.request("GET", ctl_url, source="control")
            if c is not None:
                self.controls.append(c)
            if self.budget_hit:
                break
        return True

    def is_soft_shell(self, resp: Resp) -> bool:
        if not resp or resp.status == 0:
            return False
        for c in self.controls:
            if resp.status != c.status:
                continue
            if resp.norm_hash == c.norm_hash:
                return True
            tol = max(64, int(c.length * 0.02)) if c.length >= 2048 else 64
            if abs(resp.length - c.length) <= tol:
                word_tol = max(3, int(c.words * 0.1))
                if abs(resp.words - c.words) <= word_tol:
                    return True
        return False

    # ── response classifiers ────────────────────────────────────────────
    def analyze_misconfig(self, resp: Resp, url: str, method: str = "GET") -> None:
        if not resp or resp.status == 0:
            return
        if resp.status >= 400 or any(p.search(resp.text[:120000]) for p in ERROR_PATTERNS):
            for pat in ERROR_PATTERNS:
                m = pat.search(resp.text[:120000])
                if m:
                    self.add_finding(
                        "candidate", "API8", "verbose-error",
                        "Potential verbose error / stack trace disclosure",
                        url, method, "low",
                        f"Matched error signature ({m.group(0)[:80]!r}) in HTTP {resp.status}; verify it is not an intentional error payload.",
                        "medium",
                    )
                    break

    def sensitive_json_keys(self, obj, prefix="") -> list[str]:
        found = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                key = str(k)
                if SENSITIVE_JSON_RE.match(key):
                    found.append(key)
                if isinstance(v, (dict, list)):
                    found.extend(self.sensitive_json_keys(v, prefix + key + "."))
        elif isinstance(obj, list):
            for item in obj[:50]:
                if isinstance(item, (dict, list)):
                    found.extend(self.sensitive_json_keys(item, prefix))
        return sorted(set(found))

    def is_openapi_body(self, resp: Resp):
        ct = resp.content_type.lower()
        text = resp.text
        if not text:
            return None
        if resp.json is not None:
            obj = resp.json
            if isinstance(obj, dict) and ("openapi" in obj or "swagger" in obj) and isinstance(obj.get("paths"), dict):
                return obj
        if ("yaml" in ct or re.search(r"(?m)^(?:openapi|swagger):\s*", text)) and "paths:" in text:
            return ("yaml", text)
        return None

    def parse_openapi(self, doc, source_url: str, unauth: bool) -> None:
        paths = []
        params = []
        write_ops = []
        if isinstance(doc, dict):
            raw_paths = doc.get("paths") or {}
            if isinstance(raw_paths, dict):
                for path, item in raw_paths.items():
                    if not isinstance(path, str) or not path.startswith("/"):
                        continue
                    if not isinstance(item, dict):
                        paths.append(path)
                        continue
                    for m in ("get", "post", "put", "patch", "delete", "options", "head"):
                        if m in item:
                            op = item.get(m) or {}
                            paths.append(f"{m.upper()} {path}")
                            for prm in (item.get("parameters") or []) + (op.get("parameters") or []):
                                if isinstance(prm, dict) and prm.get("name"):
                                    params.append(str(prm["name"]))
                            if m in ("post", "put", "patch", "delete"):
                                write_ops.append((m.upper(), path))
        elif isinstance(doc, tuple) and doc[0] == "yaml":
            text = doc[1]
            in_paths = False
            current_path = None
            current_has_method = False

            def flush_path():
                nonlocal current_path, current_has_method
                if current_path and not current_has_method:
                    paths.append(current_path)
                current_path = None
                current_has_method = False

            for line in text.splitlines():
                if re.match(r"^paths:\s*$", line):
                    in_paths = True
                    continue
                if in_paths and re.match(r"^\S", line):
                    flush_path()
                    in_paths = False
                    continue
                if not in_paths:
                    continue
                m = re.match(r"^\s{2}(?:[\"']?)(/[^\"':\s]*)(?:[\"']?)\s*:\s*$", line)
                if m and not line.lstrip().startswith("-"):
                    flush_path()
                    current_path = m.group(1)
                    current_has_method = False
                    continue
                m2 = re.match(r"^\s{4,}(get|post|put|patch|delete|options|head):\s*$", line)
                if m2 and current_path:
                    paths.append(f"{m2.group(1).upper()} {current_path}")
                    current_has_method = True
            flush_path()
        paths = sorted(set(paths))
        if not paths:
            return
        src_line = f"# source: {redact_url(source_url)}"
        if src_line not in self.openapi_paths:
            self.openapi_paths.append(src_line)
        for p in paths:
            self.openapi_paths.append(p)
            if " " in p:
                m, path = p.split(" ", 1)
                self.add_endpoint(self.join_path(path), m, source="openapi", status=0)
            else:
                self.add_endpoint(self.join_path(p), "GET", source="openapi", status=0)
        for name in sorted(set(params)):
            if SSRF_PARAM_RE.match(name):
                self.add_manual("API7", f"OpenAPI parameter '{name}' may accept a URL/host; test SSRF manually with an approved callback.", source_url)
            if ID_PARAM_RE.match(name):
                self.add_manual("API1", f"OpenAPI parameter '{name}' may be an object identifier; test BOLA with two test accounts.", source_url)
        for method, path in sorted(set(write_ops)):
            if WRITE_PATH_RE.search(path) or method in ("PATCH", "PUT", "POST"):
                self.add_manual("API3", f"OpenAPI write operation {method} {path}; review mass assignment/over-posting with a controlled test object.", self.join_path(path), method)
        if unauth:
            self.add_finding(
                "confirmed", "API9", "openapi-exposed",
                "OpenAPI/Swagger document reachable without authentication",
                source_url, "GET", "info",
                "Document is publicly readable (factual observation). Exposure may be intentional; confirm whether the spec reveals internal hosts/routes.",
                "high",
            )

    def parse_openapi_file(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            log("warn", f"Could not read OpenAPI file {path}: {e}")
            return
        doc = None
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and ("openapi" in obj or "swagger" in obj) and isinstance(obj.get("paths"), dict):
                doc = obj
        except Exception:
            if "paths:" in text and re.search(r"(?m)^(?:openapi|swagger):\s*", text):
                doc = ("yaml", text)
        if doc:
            self.parse_openapi(doc, "file://" + os.path.abspath(path), unauth=False)
        else:
            log("warn", f"File does not look like an OpenAPI/Swagger spec: {path}")

    # ── discovery ───────────────────────────────────────────────────────
    def probe_openapi_docs(self) -> None:
        for path in OPENAPI_PROBE_PATHS:
            if self.budget_hit:
                return
            url = self.join_path(path)
            if url in self.openapi_seen:
                continue
            self.openapi_seen.add(url)
            r = self.request("GET", url, source="openapi")
            if r is None:
                return
            if r.status == 0 or self.is_soft_shell(r):
                continue
            doc = self.is_openapi_body(r) if r.status == 200 else None
            if doc:
                self.add_endpoint(url, "GET", r, "openapi")
                self.openapi_docs.append({"url": redact_url(url), "status": r.status, "auth": False})
                self.parse_openapi(doc, url, unauth=True)
                log("ok", f"OpenAPI document: {redact_url(url)}")
                continue
            if r.status in (401, 403) and "a" in self.headers_by_kind:
                r2 = self.request("GET", url, auth="a", source="openapi")
                if r2 is None:
                    return
                doc2 = self.is_openapi_body(r2) if r2.status == 200 else None
                if doc2:
                    self.add_endpoint(url, "GET", r2, "openapi")
                    self.openapi_docs.append({"url": redact_url(url), "status": r2.status, "auth": True})
                    self.parse_openapi(doc2, url, unauth=False)
                    log("ok", f"OpenAPI document (authenticated): {redact_url(url)}")
                    continue
            # Swagger UI / redoc HTML landing page
            if r.status == 200 and "html" in r.content_type.lower():
                low = r.text[:5000].lower()
                if ("swagger-ui" in low or "swagger ui" in low or "redoc" in low) and not self.is_soft_shell(r):
                    self.add_endpoint(url, "GET", r, "openapi-ui")
                    if url not in self.discovered_html_docs:
                        self.discovered_html_docs.add(url)
                        self.add_finding(
                            "confirmed", "API9", "api-docs-ui",
                            "API documentation UI reachable",
                            url, "GET", "info",
                            "Swagger/Redoc UI page returned HTTP 200 without authentication; review whether exposing the API inventory is intended.",
                            "medium",
                        )

    def parse_recon_seed_line(self, line: str) -> str | None:
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        # accept "URL ..." or plain URL/path
        if line.startswith(("http://", "https://")):
            return line.split()[0]
        if line.startswith("/"):
            return self.join_path(line.split()[0])
        if re.search(r"\.(?:js|json|html)(?:\?|$)", line, re.I) and not line.startswith("/"):
            return None
        if "/" in line and not line.startswith("#"):
            return self.join_path(line.split()[0])
        return None

    def load_seed_files(self) -> list[tuple[str, str]]:
        seeds: list[tuple[str, str]] = []
        recon_dir = self.cfg.get("recon_dir") or ""
        recon_files = [
            "https-subs.txt", "api-endpoints.txt",
            "check/api-candidates.txt", "check/param-urls.txt",
            "check/api-param-candidates.txt", "check/idor-candidates.txt",
            "check/idor-param-candidates.txt", "check/js-endpoints-absolute.txt",
            "check/livejslinks.txt", "check/crawledurls.txt", "merged-crawl.txt",
        ]
        if recon_dir and os.path.isdir(recon_dir):
            apiish = re.compile(
                r"/(?:api|graphql|gql|rest|swagger|openapi|oauth2?|auth|internal|"
                r"admin|backend|svc|v\d+)(?:/|$|\?|\.)", re.I
            )
            for rel in recon_files:
                fp = os.path.join(recon_dir, rel)
                if not os.path.isfile(fp):
                    continue
                count = 0
                try:
                    with open(fp, "r", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            if count >= 800:
                                break
                            u = self.parse_recon_seed_line(line)
                            if not u or not self.in_scope(u):
                                continue
                            path_q = urllib.parse.urlsplit(u).path + "?" + urllib.parse.urlsplit(u).query
                            if apiish.search(path_q) or mmm_host_only(u):
                                seeds.append((u, f"recon:{rel}"))
                                count += 1
                except OSError:
                    continue
        for u in self.cfg.get("endpoints") or []:
            u = str(u).strip()
            if not u:
                continue
            if u.startswith(("http://", "https://")):
                full = u
            else:
                full = self.join_path(u)
            if self.in_scope(full):
                seeds.append((full, "manual"))
        ef = self.cfg.get("endpoint_file") or ""
        if ef:
            try:
                with open(ef, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        u = self.parse_recon_seed_line(line)
                        if u and self.in_scope(u):
                            seeds.append((u, "endpoint-file"))
            except OSError as e:
                log("warn", f"Could not read endpoint file {ef}: {e}")
        return seeds

    def load_wordlist_paths(self) -> list[tuple[str, str]]:
        paths: list[tuple[str, str]] = []
        seen = set()
        for wl in self.cfg.get("wordlists") or []:
            if not os.path.isfile(wl):
                continue
            name = os.path.basename(wl)
            try:
                with open(wl, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for line in lines:
                p = line.strip()
                if not p or p.startswith("#"):
                    continue
                p = p.split()[0]
                if p.startswith(("http://", "https://")):
                    url = p
                else:
                    p = p.lstrip("/")
                    url = self.join_path(p)
                if not self.in_scope(url):
                    continue
                if url in seen:
                    continue
                seen.add(url)
                paths.append((url, f"wordlist:{name}"))
        return paths

    def discovery(self) -> list[tuple[str, str]]:
        # Manual/endpoint-file seeds are always included; recon intersection is
        # filtered to API-looking paths to keep the request budget relevant.
        seeds = self.load_seed_files()
        wordlist_paths = self.load_wordlist_paths()

        # Always probe docs, GraphQL, and debug endpoints (origin-root paths).
        for path in GRAPHQL_PROBE_PATHS:
            u = self.origin + path
            if self.in_scope(u) and all(u != s[0] for s in seeds):
                seeds.append((u, "graphql-probe"))
        for path in DEBUG_PROBE_PATHS:
            u = self.join_path(path)
            if self.in_scope(u) and all(u != s[0] for s in seeds):
                seeds.append((u, "debug-probe"))
        # Merge wordlist paths, with seeds first.
        seen = {u for u, _ in seeds}
        for u, src in wordlist_paths:
            if u not in seen:
                seen.add(u)
                seeds.append((u, src))
        return seeds

    def run_discovery(self) -> None:
        # OpenAPI probing is done separately so unauth + auth cases can be
        # distinguished without spending requests on duplicates.
        self.probe_openapi_docs()
        for path in GRAPHQL_PROBE_PATHS:
            u = self.origin + path
            if self.in_scope(u):
                self.seen_discovery.add(u)

        disc_reqs = 0
        disc_429 = 0
        zero_streak = 0
        for url, source in self.discovery():
            if self.budget_hit:
                break
            if source == "graphql-probe":
                # GraphQL paths are probed via POST below; still record GET
                # discovery only if they respond meaningfully.
                continue
            if source == "debug-probe":
                pass
            if url in self.seen_discovery:
                continue
            self.seen_discovery.add(url)
            r = self.request("GET", url, auth="a", source=source)
            if r is None:
                break
            disc_reqs += 1
            if r.status == 429:
                disc_429 += 1
                if disc_reqs >= 20 and disc_429 * 100 / disc_reqs > 30:
                    self.stopped_reason = "rate_limited"
                    log("warn", ">30% responses are 429 during discovery — stopping")
                    break
                continue
            if r.status == 0 or r.status in (404, 410):
                continue
            if self.is_soft_shell(r):
                continue
            if self.waf and r.status in (403, 503) and self.detect_waf(r):
                zero_streak += 1
                if zero_streak >= 25:
                    self.stopped_reason = "waf_blocked"
                    log("warn", f"Repeated {self.waf} blocks during discovery — stopping")
                    break
            else:
                zero_streak = 0
            if r.status not in (200, 201, 202, 204, 301, 302, 307, 308, 400, 401,
                                403, 405, 406, 409, 415, 422, 500, 501, 502, 503):
                continue
            # OpenAPI documents found by wordlist.
            doc = self.is_openapi_body(r) if r.status == 200 else None
            if doc:
                self.add_endpoint(url, "GET", r, source)
                if url not in self.openapi_seen:
                    self.openapi_seen.add(url)
                    self.openapi_docs.append({"url": redact_url(url), "status": r.status, "auth": "a" in self.headers_by_kind})
                    self.parse_openapi(doc, url, unauth="a" not in self.headers_by_kind)
                continue
            self.add_endpoint(url, "GET", r, source)
            self.analyze_misconfig(r, url)
            # Sensitive fields in JSON responses (skip auth/token endpoints).
            if r.json is not None and not AUTH_PATH_RE.search(url):
                keys = self.sensitive_json_keys(r.json)
                if keys:
                    self.add_finding(
                        "candidate", "API3", "sensitive-response-fields",
                        "Response contains potentially sensitive object properties",
                        url, "GET", "low",
                        "Observed JSON property names: " + ", ".join(keys[:12]) +
                        ". Verify whether this caller should receive these fields.",
                        "medium",
                    )
            # Debug/diagnostic endpoints reachable with 2xx.
            if r.status in (200, 201, 202, 204) and any(
                urllib.parse.urlsplit(url).path.rstrip("/") == p.rstrip("/") or
                urllib.parse.urlsplit(url).path.startswith(p.rstrip("/") + "/")
                for p in DEBUG_PROBE_PATHS
            ):
                self.add_finding(
                    "candidate", "API8", "debug-endpoint",
                    "Debug/diagnostic endpoint returned a success response",
                    url, "GET", "medium",
                    "Reached via the built-in diagnostic path probe; verify whether the endpoint is intended to be public.",
                    "medium",
                )
        # GraphQL endpoint discovery (POST).
        self.discover_graphql()

    def discover_graphql(self) -> None:
        candidates = list(self.graphql_endpoints)
        explicit = self.cfg.get("graphql")
        if explicit:
            candidates.append(explicit if explicit.startswith(("http://", "https://")) else self.join_path(explicit))
        for path in GRAPHQL_PROBE_PATHS:
            candidates.append(self.origin + path)
        # Also inspect discovered paths containing graphql.
        for (m, u) in list(self.endpoints.keys()):
            if m == "GET" and re.search(r"graphql|/gql(?:/|$|\?)", urllib.parse.urlsplit(u).path, re.I):
                candidates.append(u)
        seen = set()
        for url in candidates:
            if self.budget_hit:
                break
            if not url or not self.in_scope(url) or url in seen:
                continue
            seen.add(url)
            if self.detect_graphql(url):
                if url not in self.graphql_endpoints:
                    self.graphql_endpoints.append(url)
                self.add_endpoint(url, "POST", source="graphql", status=200)
                self.test_graphql_introspection(url)
        if self.graphql_endpoints:
            for u in self.graphql_endpoints:
                self.add_finding(
                    "candidate", "API8", "graphql-endpoint",
                    "GraphQL endpoint detected",
                    u, "POST", "info",
                    "GraphQL endpoint responded to a __typename probe; review introspection, field authorization, query depth/alias limits and batching manually.",
                    "high",
                )

    def detect_graphql(self, url: str) -> bool:
        payload = json.dumps({"query": "{__typename}"}).encode()
        hdr = {"Content-Type": "application/json", "Accept": "application/json"}
        r = self.request("POST", url, auth="a", body=payload, extra_headers=hdr,
                         source="graphql-detect")
        if r is None:
            return False
        if r.status == 401 or r.status == 403:
            return False
        if r.status == 0 or self.is_soft_shell(r):
            return False
        obj = r.json
        if isinstance(obj, dict):
            data = obj.get("data")
            errs = obj.get("errors")
            if isinstance(data, dict) and "__typename" in data:
                return True
            if isinstance(errs, list) and any(re.search(r"graphql|query|__typename|syntax|validation", str(e), re.I) for e in errs):
                return True
        return False

    def test_graphql_introspection(self, url: str) -> None:
        payload = json.dumps({"query": GRAPHQL_INTROSPECTION}).encode()
        hdr = {"Content-Type": "application/json", "Accept": "application/json"}
        r = self.request("POST", url, auth="a", body=payload, extra_headers=hdr,
                         source="graphql-introspection")
        if r is None or not r.json or not isinstance(r.json, dict):
            return
        data = r.json.get("data")
        schema = data.get("__schema") if isinstance(data, dict) else None
        if not isinstance(schema, dict) or not schema.get("types"):
            return
        self.graphql_schema = schema
        # Save introspection result in the standard {"data":{"__schema":...}}
        # shape accepted by graphql-path-enum (and keep redacted evidence local).
        try:
            os.makedirs(self.ev_dir, exist_ok=True)
            intro_path = os.path.join(self.ev_dir, "graphql-introspection.json")
            with open(intro_path, "w", encoding="utf-8") as f:
                json.dump({"data": {"__schema": schema}}, f, indent=2, sort_keys=True)
                f.write("\n")
            self.graphql_introspection_file = intro_path
        except OSError:
            self.graphql_introspection_file = ""
        self.add_finding(
            "confirmed", "API8", "graphql-introspection",
            "GraphQL introspection enabled",
            url, "POST", "info",
            "Full schema introspection returned data.__schema. This is factual exposure; introspection may be intentional in non-production environments.",
            "high",
        )
        # GraphQL alias-count probe: one query with ~10 duplicate aliases on the same field.
        # Flagged candidate if it succeeds with no complexity/alias-limit error.
        alias_fields = " ".join(f"f{i}: __typename" for i in range(1, 11))
        alias_payload = json.dumps({"query": "{" + alias_fields + "}"}).encode()
        alias_hdr = {"Content-Type": "application/json", "Accept": "application/json"}
        rA = self.request("POST", url, auth="a", body=alias_payload, extra_headers=alias_hdr,
                          source="graphql-alias")
        if rA is not None and rA.status in (200, 201, 202, 204) and not self.is_soft_shell(rA):
            if isinstance(rA.json, dict) and isinstance(rA.json.get("data"), dict):
                data = rA.json["data"]
                aliases_hit = sum(1 for k in ("f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10") if k in data)
                if aliases_hit >= 8:
                    self.add_finding(
                        "candidate", "API8", "graphql-alias-abuse",
                        "GraphQL endpoint accepts high-alias query without complexity/alias limits",
                        url, "POST", "medium",
                        f"Query with 10 duplicate aliases succeeded ({aliases_hit}/10 returned). "
                        "Confirm whether alias or complexity limits are enforced to prevent amplification abuse.",
                        "medium",
                    )

        # Extract sensitive-looking field names and mutation operations.
        sensitive_fields = []
        mutations = []
        qname = (schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else None
        mname = (schema.get("mutationType") or {}).get("name") if isinstance(schema.get("mutationType"), dict) else None
        for t in schema.get("types") or []:
            if not isinstance(t, dict):
                continue
            tname = t.get("name", "")
            for f in t.get("fields") or []:
                if not isinstance(f, dict):
                    continue
                fname = f.get("name", "")
                if mname and tname == mname:
                    mutations.append(fname)
                if re.search(r"(password|passwd|secret|token|api[_-]?key|credit|ssn|admin|private|internal)", fname, re.I):
                    sensitive_fields.append(f"{tname}.{fname}")
        if mutations:
            self.add_manual("API9", "GraphQL mutation operations discovered: " + ", ".join(sorted(set(mutations))[:20]) +
                            " — review BOLA/BFLA/business-logic and alias/depth limits manually.", url, "POST")
        if sensitive_fields:
            self.add_finding(
                "candidate", "API3", "graphql-sensitive-fields",
                "GraphQL schema exposes sensitive-looking field names",
                url, "POST", "low",
                "Field names: " + ", ".join(sorted(set(sensitive_fields))[:25]) +
                ". Verify field-level authorization with two test accounts; field presence alone is not a vulnerability.",
                "low",
            )


def mmm_host_only(url: str) -> bool:
    try:
        p = urllib.parse.urlsplit(url)
        return p.path in ("", "/")
    except Exception:
        return False


class Scanner(Scanner):  # noqa: F811 — continue implementation in logical chunks
    # ── CORS / misconfiguration ───────────────────────────────────────────
    def cors_tests(self) -> None:
        evil = "https://swarmrecon.invalid"
        targets = [self.base_url]
        for (m, u), e in self.endpoints.items():
            if m != "GET":
                continue
            if e.get("status") in (200, 201, 202, 204):
                targets.append(u)
        # dedupe, preserve base first
        seen = set()
        ordered = []
        for u in targets:
            if u not in seen:
                seen.add(u)
                ordered.append(u)
        limit = 40 if self.profile == "deep" else 25
        reflected_cred: list[tuple[str, str]] = []
        wildcard_cred: list[str] = []
        wildcard_public: list[str] = []
        reflected_origins: set[str] = set()
        for idx, u in enumerate(ordered[:limit]):
            if self.budget_hit:
                break
            origins = [evil] if idx > 0 else [evil, "null"]
            for origin in origins:
                r = self.request("GET", u, auth="a" if "a" in self.headers_by_kind else None,
                                 extra_headers={"Origin": origin}, source="cors")
                if r is None:
                    break
                acao = r.header("access-control-allow-origin").strip()
                acac = r.header("access-control-allow-credentials").strip().lower()
                if acao == origin and acac == "true":
                    reflected_cred.append((origin, u))
                    reflected_origins.add(origin)
                elif acao == "*" and acac == "true":
                    wildcard_cred.append(u)
                elif acao == "*" and origin == evil and PRIVATE_PATH_RE.search(u):
                    wildcard_public.append(u)
        if reflected_cred:
            urls = sorted({u for _, u in reflected_cred})
            listed = ", ".join(redact_url(u) for u in urls[:12])
            more = f" (+{len(urls) - 12} more)" if len(urls) > 12 else ""
            self.add_finding(
                "confirmed", "API8", "cors-reflect-credentials",
                "CORS reflects arbitrary Origin with credentials enabled",
                urls[0], "GET", "medium",
                f"Arbitrary Origin reflection with Access-Control-Allow-Credentials: true on "
                f"{len(urls)} endpoint(s): {listed}{more}. "
                f"Origins tested: {', '.join(sorted(reflected_origins))}. "
                "Verify whether credentialed cross-origin reads are intended.",
                "high",
            )
        if wildcard_cred:
            urls = sorted(set(wildcard_cred))
            self.add_finding(
                "candidate", "API8", "cors-wildcard-credentials",
                "CORS wildcard response combined with credentials header",
                urls[0], "GET", "low",
                "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true on "
                f"{len(urls)} endpoint(s): " + ", ".join(redact_url(u) for u in urls[:12]) +
                ". Browsers reject this combination, but the configuration is inconsistent.",
                "medium",
            )
        if wildcard_public:
            urls = sorted(set(wildcard_public))
            self.add_finding(
                "candidate", "API8", "cors-wildcard",
                "Permissive wildcard CORS on API/private-looking endpoint",
                urls[0], "GET", "info",
                "Access-Control-Allow-Origin: * without credentials on "
                f"{len(urls)} private-looking endpoint(s): " +
                ", ".join(redact_url(u) for u in urls[:12]) +
                ". Review whether the endpoint returns sensitive data that should not be readable cross-origin.",
                "low",
            )

    # ── auth baseline / JWT / missing authentication ─────────────────────
    def endpoint_urls(self, method="GET", statuses=None) -> list[str]:
        out = []
        for (m, u), e in sorted(self.endpoints.items(), key=lambda kv: (kv[1].get("url", ""), kv[0][0])):
            if method and m != method:
                continue
            if statuses is not None and e.get("status") not in statuses:
                continue
            out.append(u)
        return out

    def auth_tests(self) -> None:
        auth_a = self.headers_by_kind.get("a")
        if not auth_a:
            return
        token = extract_bearer(auth_a)
        jwt_header, jwt_payload = decode_jwt(token) if token else (None, None)
        alg = str((jwt_header or {}).get("alg", "")) if isinstance(jwt_header, dict) else ""
        exp = (jwt_payload or {}).get("exp") if isinstance(jwt_payload, dict) else None
        expired = bool(exp and isinstance(exp, (int, float)) and exp < (time.time() - 300))
        if jwt_payload:
            self.add_manual(
                "API2",
                f"JWT static profile: alg={alg or '?'} exp={exp if exp is not None else 'none'} "
                f"claims={','.join(sorted(map(str, jwt_payload.keys()))[:15])}. "
                "No signature weakness is claimed from decoding alone.",
                self.base_url,
            )
        none_token = None
        if token and jwt_payload is not None:
            h = {"alg": "none", "typ": "JWT"}
            none_token = f"{b64url_encode(h)}.{b64url_encode(jwt_payload)}."

        candidates = []
        for u in self.endpoint_urls("GET"):
            e = self.endpoints.get(("GET", u)) or {}
            if e.get("status") in (200, 201, 202, 204):
                score = 0
                if PRIVATE_PATH_RE.search(u):
                    score += 5
                if AUTH_PATH_RE.search(u):
                    score += 2
                if "json" in (e.get("content_type") or "").lower():
                    score += 1
                candidates.append((score, u))
        candidates.sort(key=lambda x: -x[0])
        limit = 60 if self.profile in ("standard", "deep") else 25
        checked = 0
        none_tested = 0
        expired_reported = False
        for _, u in candidates[:limit]:
            if self.budget_hit:
                break
            if any(urllib.parse.urlsplit(u).path.startswith(p) for p in ("/swagger", "/openapi", "/api-docs")):
                continue
            rU = self.request("GET", u, source="auth-check")
            if rU is None:
                break
            checked += 1
            if rU.status in (200, 201, 202, 204) and not self.is_soft_shell(rU):
                body = rU.text[:120000]
                looks_login = bool(re.search(r"<form|type=[\"']password|sign in|log in", body, re.I)) and "html" in rU.content_type.lower()
                if looks_login:
                    continue
                sensitive = []
                if rU.json is not None:
                    sensitive = self.sensitive_json_keys(rU.json)
                if PRIVATE_PATH_RE.search(u) or sensitive or len(body) > 200:
                    if PRIVATE_PATH_RE.search(u) or sensitive:
                        self.add_finding(
                            "candidate", "API2", "missing-auth",
                            "Private-looking endpoint accessible without authentication",
                            u, "GET", "medium",
                            "Request without the supplied auth header returned HTTP "
                            f"{rU.status}."
                            + (f" Sensitive-like fields observed: {', '.join(sensitive[:10])}." if sensitive else "")
                            + " Confirm whether anonymous access is intended.",
                            "medium",
                        )
                continue
            if rU.status in (401, 403):
                if expired and not expired_reported:
                    expired_reported = True
                    self.add_finding(
                        "confirmed", "API2", "expired-jwt-accepted",
                        "Expired JWT accepted by protected endpoint",
                        u, "GET", "high",
                        f"Supplied token exp={exp} is more than 5 minutes in the past, yet endpoint returned a success response during discovery.",
                        "high",
                    )
                if jwt_header and alg.lower() == "none":
                    self.add_finding(
                        "confirmed", "API2", "jwt-alg-none-token",
                        "Unsigned alg:none JWT accepted",
                        u, "GET", "high",
                        "Supplied token declares alg:none and was accepted for a protected endpoint.",
                        "high",
                    )
                if none_token and none_tested < 5:
                    none_tested += 1
                    forged = {"Authorization": "Bearer " + none_token}
                    rF = self.request("GET", u, extra_headers=forged, source="jwt-none")
                    if rF is None:
                        break
                    if rF.status in (200, 201, 202, 204) and not self.is_soft_shell(rF):
                        orig_len = (self.endpoints.get(("GET", u)) or {}).get("length") or 0
                        similar = orig_len == 0 or abs(rF.length - orig_len) <= max(128, int(orig_len * 0.25))
                        if similar and not re.search(r"<form|type=[\"']password|sign in|log in", rF.text[:20000], re.I):
                            self.add_finding(
                                "confirmed", "API2", "jwt-alg-none-accepted",
                                "JWT alg:none signature bypass accepted",
                                u, "GET", "critical",
                                "Endpoint rejected the unauthenticated request (401/403) but accepted a forged "
                                "JWT with header alg=none and the same claims. Signature validation is missing.",
                                "high",
                            )
                if jwt_header and alg.upper() in ("RS256", "ES256") and token and jwt_payload is not None:
                    hs256_token = _forge_hs256_jwt(jwt_payload)
                    if hs256_token:
                        forged = {"Authorization": "Bearer " + hs256_token}
                        rF = self.request("GET", u, extra_headers=forged, source="jwt-hs256")
                        if rF is None:
                            break
                        if rF.status in (200, 201, 202, 204) and not self.is_soft_shell(rF):
                            orig_len = (self.endpoints.get(("GET", u)) or {}).get("length") or 0
                            similar = orig_len == 0 or abs(rF.length - orig_len) <= max(128, int(orig_len * 0.25))
                            if similar and not re.search(r"<form|type=[\"']password|sign in|log in", rF.text[:20000], re.I):
                                self.add_finding(
                                    "confirmed", "API2", "jwt-hs256-confusion",
                                    "JWT algorithm confusion (RS256/ES256 → HS256) accepted",
                                    u, "GET", "critical",
                                    "Endpoint rejected the unauthenticated request (401/403) but accepted a forged "
                                    "JWT re-signed as HS256 with a guessed secret. The server trusts the alg header "
                                    "and a symmetric secret it did not issue.",
                                    "high",
                                )
        if checked:
            log("ok", f"Auth baseline checks on {checked} endpoint(s)")

    # ── BOLA / BOPLA / BFLA / surface candidates ─────────────────────────
    def collect_identity_markers(self, resp: Resp) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        if resp.json is None:
            return out
        def walk(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = str(k).lower()
                    if kl in ("email", "mail", "user_email") and isinstance(v, str) and "@" in v:
                        out.setdefault("email", set()).add(v)
                    elif kl in ("id", "user_id", "userid", "account_id", "uuid", "sub") and isinstance(v, (str, int)):
                        s = str(v)
                        if 1 <= len(s) <= 64:
                            out.setdefault(kl.replace("_", ""), set()).add(s)
                    elif isinstance(v, (dict, list)):
                        walk(v)
            elif isinstance(obj, list):
                for item in obj[:100]:
                    if isinstance(item, (dict, list)):
                        walk(item)
        walk(resp.json)
        return out

    def identity_for(self, kind: str) -> dict[str, set[str]]:
        markers: dict[str, set[str]] = {}
        h = self.headers_by_kind.get(kind)
        if not h:
            return markers
        # JWT claims are a stable identity source when they contain identifiers.
        token = extract_bearer(h)
        if token:
            _, payload = decode_jwt(token)
            if isinstance(payload, dict):
                for key, val in payload.items():
                    kl = str(key).lower()
                    if kl in ("email", "mail") and isinstance(val, str) and "@" in val:
                        markers.setdefault("email", set()).add(val)
                    elif kl in ("sub", "id", "user_id", "userid", "account_id", "uuid") and isinstance(val, (str, int)):
                        s = str(val)
                        if 1 <= len(s) <= 64:
                            markers.setdefault(kl.replace("_", ""), set()).add(s)
        for path in IDENTITY_PATHS:
            if self.budget_hit:
                break
            u = self.join_path(path)
            if not self.in_scope(u):
                continue
            r = self.request("GET", u, auth=kind, source="identity")
            if r is None:
                break
            if r.status in (200, 201) and r.json is not None and not self.is_soft_shell(r):
                for k, vals in self.collect_identity_markers(r).items():
                    markers.setdefault(k, set()).update(vals)
                # Stop probing identity variants once we have a usable marker.
                if markers.get("email") or markers.get("id") or markers.get("userid"):
                    break
        return markers

    @staticmethod
    def _identity_key_match(kind: str, key: str) -> bool:
        kl = key.lower()
        if kind == "email":
            return kl in ("email", "mail", "user_email", "email_address", "emailaddress")
        if kind in ("id", "userid", "accountid", "sub"):
            return kl in ("id", "user_id", "userid", "account_id", "accountid", "uuid",
                          "sub", "subject", "owner_id", "ownerid", "customer_id",
                          "customerid", "member_id", "memberid")
        if kind == "uuid":
            return kl in ("uuid", "id", "user_id", "userid", "account_id", "accountid",
                          "object_id", "objectid")
        return kl in ("id", "uuid", "user_id", "userid", "account_id", "accountid")

    def _response_marker_hits(self, resp: Resp, markers: dict[str, list[str]]) -> list[str]:
        """Return marker kinds matched structurally in a response.

        Short numeric identifiers are only matched when they appear as a JSON
        value under an identity-like key, which avoids query-echo and generic
        substring false positives. Non-JSON responses only match distinctive
        email-like markers.
        """
        hits: list[str] = []
        if resp.json is not None:
            def walk(obj):
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        key = str(k)
                        if isinstance(v, (str, int)) and not isinstance(v, bool):
                            s = str(v)
                            for kind, vals in markers.items():
                                if self._identity_key_match(kind, key):
                                    if s in vals:
                                        hits.append(kind)
                                    elif kind == "email" and "@" in s and any(val in s for val in vals):
                                        hits.append(kind)
                        elif isinstance(v, (dict, list)):
                            walk(v)
                elif isinstance(obj, list):
                    for item in obj[:100]:
                        if isinstance(item, (dict, list)):
                            walk(item)
            walk(resp.json)
        return sorted(set(hits))

    def _response_marker_fallback(self, resp: Resp, murl: str,
                                  markers: dict[str, list[str]]) -> list[str]:
        """Conservative fallback for non-JSON responses (emails only)."""
        hits = []
        decoded_url = urllib.parse.unquote(murl)
        for val in markers.get("email", []):
            if "@" in val and len(val) >= 6 and val not in decoded_url and val in resp.text[:200000]:
                hits.append("email")
        return hits

    def bola_tests(self) -> None:
        # Always expose object-id surface as manual review leads.
        id_surface = 0
        for u in self.endpoint_urls("GET"):
            path = urllib.parse.urlsplit(u).path
            parts = [p for p in path.split("/") if p]
            has_id = any(re.fullmatch(r"\d{1,12}", p) or
                         re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", p) for p in parts)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
            if not has_id:
                has_id = any(ID_PARAM_RE.match(k) for k in q)
            if has_id:
                id_surface += 1
                if id_surface <= 80:
                    self.add_manual("API1", "Object-ID-bearing endpoint; test horizontal access with two controlled accounts.", u)
        if id_surface:
            log("info", f"Found {id_surface} object-ID-bearing endpoint(s) for BOLA review")
        if "a" not in self.headers_by_kind or "b" not in self.headers_by_kind:
            return
        markers_a = self.identity_for("a")
        markers_b = self.identity_for("b")
        if not markers_b:
            log("warn", "No account-B identity markers found; BOLA cross-account test skipped")
            return
        # B-only marker values (emails / ids not belonging to A).
        b_only: dict[str, list[str]] = {}
        for k, vals in markers_b.items():
            a_vals = markers_a.get(k, set())
            diff = sorted(v for v in vals if v not in a_vals)
            if diff:
                b_only[k] = diff
        if not b_only:
            log("warn", "Could not distinguish account-B markers from account-A; BOLA test skipped")
            return
        a_token = extract_bearer(self.headers_by_kind["a"])
        a_admin = False
        if a_token:
            _, payload = decode_jwt(a_token)
            if isinstance(payload, dict):
                role = str(payload.get("role", "")).lower()
                a_admin = bool(payload.get("is_admin") or payload.get("admin") or role in ("admin", "superadmin", "administrator"))
        id_like_values = sorted({v for k, vals in b_only.items()
                                 if k in ("id", "userid", "accountid", "uuid", "sub")
                                 for v in vals if len(v) <= 64})
        tested = 0
        tested_urls = set()
        for u in self.endpoint_urls("GET"):
            if self.budget_hit or tested >= 25:
                break
            split = urllib.parse.urlsplit(u)
            parts = split.path.split("/")
            new_parts = list(parts)
            mutations = set()
            for i, seg in enumerate(parts):
                if re.fullmatch(r"\d{1,12}", seg):
                    for v in id_like_values:
                        if re.fullmatch(r"\d{1,12}", v) and v != seg:
                            new_parts[i] = v
                            mutations.add(urllib.parse.urlunsplit((split.scheme, split.netloc, "/".join(new_parts), split.query, "")))
                    new_parts = list(parts)
                elif re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg):
                    for v in id_like_values:
                        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v) and v != seg:
                            new_parts[i] = v
                            mutations.add(urllib.parse.urlunsplit((split.scheme, split.netloc, "/".join(new_parts), split.query, "")))
                    new_parts = list(parts)
            q = urllib.parse.parse_qs(split.query, keep_blank_values=True)
            for k in list(q.keys()):
                if ID_PARAM_RE.match(k):
                    for v in id_like_values:
                        q2 = dict(q)
                        q2[k] = [v]
                        mutations.add(urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, urllib.parse.urlencode(q2, doseq=True), "")))
            for murl in list(mutations)[:8]:
                if murl in tested_urls or not self.in_scope(murl):
                    continue
                tested_urls.add(murl)
                tested += 1
                if self.budget_hit:
                    break
                r = self.request("GET", murl, auth="a", source="bola")
                if r is None:
                    break
                if r.status not in (200, 201, 202, 203) or self.is_soft_shell(r):
                    continue
                hits = self._response_marker_hits(r, b_only)
                if not hits and r.json is None:
                    hits = self._response_marker_fallback(r, murl, b_only)
                if not hits:
                    continue
                # If the same URL is anonymous/public, it is not an auth bypass.
                rU = self.request("GET", murl, source="bola-unauth")
                if rU is None:
                    break
                if rU.status in (200, 201, 202, 203):
                    if self._response_marker_hits(rU, b_only):
                        continue
                    if rU.json is None and self._response_marker_fallback(rU, murl, b_only):
                        continue
                self.add_finding(
                    "candidate", "API1", "bola-cross-account",
                    "Cross-account object access returned account-B identifier",
                    murl, "GET", "high",
                    "Account-A token received HTTP " + str(r.status) +
                    " and the response exposed a structured identifier unique to account B "
                    f"({', '.join(hits)} marker(s)); the unauthenticated request did not. "
                    "Verify ownership/role semantics manually before reporting."
                    + (" Note: account A JWT looks privileged." if a_admin else ""),
                    "high",
                )
        if tested:
            log("ok", f"BOLA cross-account probes: {tested} URL mutation(s)")

    def bfla_tests(self) -> None:
        admin_urls = []
        for u in self.endpoint_urls("GET"):
            if ADMIN_PATH_RE.search(urllib.parse.urlsplit(u).path + "?" + urllib.parse.urlsplit(u).query):
                admin_urls.append(u)
        if not admin_urls:
            return
        for u in admin_urls[:50]:
            if self.budget_hit:
                break
            e = self.endpoints.get(("GET", u)) or {}
            if e.get("status") in (200, 201, 202, 204):
                # We no longer have the body; only flag private/admin path success.
                self.add_finding(
                    "candidate", "API5", "admin-path-user-token",
                    "Admin/privileged-looking endpoint returned success with supplied token",
                    u, "GET", "medium",
                    "GET returned HTTP " + str(e.get("status")) +
                    " while using the supplied user token. Confirm the account role; admin paths can be intentionally shared or mislabelled.",
                    "medium",
                )
            if "admin" in self.headers_by_kind and "a" in self.headers_by_kind:
                rU = self.request("GET", u, auth="a", source="bfla-user")
                if rU is None:
                    break
                if rU.status in (401, 403):
                    continue
                rA = self.request("GET", u, auth="admin", source="bfla-admin")
                if rA is None:
                    break
                if rA.status in (200, 201, 202, 204) and rU.status in (200, 201, 202, 204):
                    if not self.is_soft_shell(rU):
                        self.add_finding(
                            "candidate", "API5", "bfla-cross-role",
                            "User token and admin token both received success on privileged endpoint",
                            u, "GET", "high",
                            f"user-token HTTP {rU.status} / admin-token HTTP {rA.status}; verify that the user account should not have this function-level permission.",
                            "high",
                        )
        for u in sorted(set(admin_urls))[:30]:
            self.add_manual("API5", "Privileged route surface; review role matrix, HTTP verb tampering and method override manually (destructive methods not sent automatically).", u)

    def surface_candidates(self) -> None:
        for u in self.endpoint_urls("GET"):
            if self.budget_hit:
                break
            split = urllib.parse.urlsplit(u)
            pathq = split.path + "?" + split.query
            q = urllib.parse.parse_qs(split.query, keep_blank_values=True)
            if AUTH_PATH_RE.search(pathq):
                self.add_manual("API2", "Authentication/authorization surface; review token lifecycle, OAuth redirect_uri/state and registration/reset flows manually.", u)
            if LOGIC_PATH_RE.search(pathq):
                self.add_finding(
                    "candidate", "API6", "business-flow-surface",
                    "Sensitive business-flow endpoint discovered",
                    u, "GET", "info",
                    "Endpoint path suggests a business flow. No business-logic test was executed automatically; review state transitions, idempotency and abuse limits manually.",
                    "low",
                )
            if INVENTORY_PATH_RE.search(split.path):
                self.add_finding(
                    "candidate", "API9", "shadow-versioned-api",
                    "Versioned/legacy/internal API path discovered",
                    u, "GET", "info",
                    "Review whether older or internal API versions have weaker auth/validation/schema parity.",
                    "low",
                )
            if UNSAFE_CONSUMPTION_RE.search(pathq):
                self.add_finding(
                    "candidate", "API10", "third-party-consumption-surface",
                    "Potential third-party integration/consumption endpoint",
                    u, "GET", "info",
                    "Endpoint path suggests external fetch/integration behavior; review SSRF, callback validation and trust of remote responses manually.",
                    "low",
                )
            for k in q.keys():
                if SSRF_PARAM_RE.match(k):
                    self.add_finding(
                        "candidate", "API7", "ssrf-parameter-surface",
                        "URL/host-like parameter discovered",
                        u, "GET", "info",
                        f"Query parameter '{k}' suggests server-side URL/host input. Not tested automatically; confirm with an approved callback/OAST target.",
                        "low",
                    )
                    self.add_manual("API7", f"Test parameter '{k}' for SSRF/open redirect manually with an approved callback.", u)
                if ID_PARAM_RE.match(k):
                    self.add_manual("API1", f"Object identifier parameter '{k}'; test BOLA with two controlled accounts.", u)

    def rate_limit_tests(self) -> None:
        opt = self.cfg.get("optional") or {}
        if not opt.get("rate_test"):
            return
        target = opt.get("rate_url") or self.base_url
        if target.startswith("/"):
            target = self.join_path(target)
        if not self.in_scope(target):
            log("warn", "Rate-limit target is out of scope; skipped")
            return
        n = max(1, min(int(opt.get("rate_requests") or 15), 30))
        limited = False
        first_429 = None
        count = 0
        for _ in range(n):
            if self.budget_hit:
                break
            r = self.request("GET", target, auth="a" if "a" in self.headers_by_kind else None,
                             source="rate-limit", bypass_delay=True)
            if r is None:
                break
            count += 1
            if r.status in (429, 503):
                limited = True
                first_429 = r
                break
        if not limited:
            self.add_manual("API4", f"No 429/503 observed in {count} bounded request(s); do not report missing rate limiting from this probe alone.", target)
            return
        # Conservative header-based bypass probe: only after a 429 was observed.
        bypassed = []
        for idx in range(3):
            if self.budget_hit:
                break
            ip = f"198.51.100.{10 + idx}"
            r = self.request("GET", target, auth="a" if "a" in self.headers_by_kind else None,
                             extra_headers={"X-Forwarded-For": ip, "X-Real-IP": ip},
                             source="rate-limit-bypass", bypass_delay=True)
            if r is None:
                break
            if r.status not in (429, 503):
                bypassed.append((ip, r.status))
        if bypassed:
            self.add_finding(
                "candidate", "API4", "rate-limit-header-bypass",
                "Rate limit response changed when client-IP headers were rotated",
                target, "GET", "medium",
                f"Baseline hit HTTP {first_429.status if first_429 else 429}; rotated X-Forwarded-For/X-Real-IP "
                f"received non-429 status: {bypassed}. Confirm proxy/header trust semantics manually; do not flood.",
                "medium",
            )
        else:
            self.add_manual("API4", f"Rate limiting observed (HTTP {first_429.status if first_429 else 429}) but header rotation did not bypass it in 3 bounded probes.", target)

    # ── pagination-limit abuse (single-request probe) ─────────────────────
    def pagination_limit_tests(self) -> None:
        """Single-request pagination-limit abuse probe on one discovered list endpoint.

        Re-sends a GET endpoint with an oversized limit/page_size/per_page and
        flags a candidate (API4) if the response returns materially more data
        than baseline with no cap. Bounded: one request per parameter tried,
        not a flood.
        """
        candidates = []
        for u in self.endpoint_urls("GET"):
            if self.budget_hit:
                break
            e = self.endpoints.get(("GET", u)) or {}
            if e.get("status") not in (200, 201, 202, 204):
                continue
            if e.get("content_type") and "json" not in e.get("content_type", "").lower():
                continue
            split = urllib.parse.urlsplit(u)
            q = urllib.parse.parse_qs(split.query, keep_blank_values=True)
            if any(k.lower() in ("limit", "page_size", "pagesize", "per_page", "perpage", "count", "size") for k in q):
                continue
            candidates.append((u, e.get("length") or 0))
        if not candidates:
            return
        # Test one endpoint only — bounded, not a flood.
        u, baseline_len = candidates[0]
        split = urllib.parse.urlsplit(u)
        q = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        for param in ("limit", "page_size", "per_page"):
            if self.budget_hit:
                break
            q2 = dict(q)
            q2[param] = ["10000"]
            new_query = urllib.parse.urlencode(q2, doseq=True)
            new_url = urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, new_query, split.fragment))
            r = self.request("GET", new_url, source="pagination-limit")
            if r is None:
                break
            if r.status in (200, 201, 202, 204) and not self.is_soft_shell(r):
                new_len = r.length or 0
                if isinstance(r.json, list) and new_len > max(baseline_len * 2, baseline_len + 1000):
                    self.add_finding(
                        "candidate", "API4", "pagination-limit-abuse",
                        "List endpoint returns materially more data with oversized limit parameter",
                        new_url, "GET", "medium",
                        f"Baseline length {baseline_len}; with ?{param}=10000 returned length {new_len} "
                        f"({len(r.json)} items). Confirm whether a maximum page size is enforced.",
                        "medium",
                    )
                    break

    # ── optional external tools (explicit flags only) ─────────────────────
    def run_optional_tools(self) -> None:
        opt = self.cfg.get("optional") or {}
        if not any(opt.get(k) for k in ("kiterunner", "arjun", "dalfox", "graphql_path_enum")):
            return
        self.ensure_dirs(clear_reports=False)
        targets = []
        for u in self.endpoint_urls("GET"):
            e = self.endpoints.get(("GET", u)) or {}
            if e.get("status") in (200, 201, 202, 204, 301, 302, 400, 401, 403, 405):
                targets.append(u)
        if not targets:
            targets = [self.base_url]
        target_file = os.path.join(self.ev_dir, "external-targets.txt")
        with open(target_file, "w", encoding="utf-8") as f:
            for u in targets[:300]:
                f.write(u + "\n")

        def run_cmd(cmd, timeout, out_path, cwd=None):
            try:
                p = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=timeout, cwd=cwd)
                combined = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
                with open(out_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write(combined)
                return p.returncode, combined
            except subprocess.TimeoutExpired as e:
                out = (e.stdout or "") if isinstance(e.stdout, str) else ""
                with open(out_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write(out + f"\n[timeout after {timeout}s]\n")
                log("warn", f"Optional tool timed out after {timeout}s: {cmd[0]}")
                return 124, out
            except Exception as e:
                log("warn", f"Optional tool failed ({cmd[0]}): {e}")
                return 1, ""

        if opt.get("kiterunner"):
            binary = shutil.which("kr")
            if not binary:
                log("warn", "kiterunner (kr) not found on PATH — skipping optional Kiterunner stage")
            else:
                wl = opt.get("kite_wordlist") or ""
                if not wl:
                    for cand in (os.path.expanduser("~/wordlists/routes-large.kite"),
                                 "/usr/share/wordlists/routes-large.kite"):
                        if os.path.isfile(cand):
                            wl = cand
                            break
                if not wl or not os.path.isfile(wl):
                    log("warn", "Kiterunner wordlist not found — pass --kite-wordlist <routes.kite>")
                else:
                    log("info", "Running optional Kiterunner stage (low concurrency, explicit flag)...")
                    cmd = [binary, "scan", self.base_url, "-w", wl, "-x", "4",
                           "-j", "1", "--delay", "200ms", "-o", "json"]
                    rc, out = run_cmd(cmd, 180, os.path.join(self.ev_dir, "kiterunner.log"))
                    if rc not in (0, 1):
                        log("warn", f"Kiterunner exited with status {rc}")
                    parsed = 0
                    for line in out.splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except Exception:
                            continue
                        # Be liberal in extracting route/status from kr JSON records.
                        picked = {}

                        def pick(o):
                            if isinstance(o, dict):
                                for k, v in o.items():
                                    kl = str(k).lower()
                                    if kl in ("uri", "url", "path") and isinstance(v, str) and v and "url" not in picked:
                                        picked["url"] = v
                                    elif kl in ("method",) and isinstance(v, str) and "method" not in picked:
                                        picked["method"] = v
                                    elif kl in ("status_code", "status", "code") and isinstance(v, int) and "status" not in picked:
                                        picked["status"] = v
                                    elif isinstance(v, (dict, list)):
                                        pick(v)
                            elif isinstance(o, list):
                                for x in o[:50]:
                                    pick(x)
                        pick(obj)
                        u = picked.get("url", "")
                        if not u:
                            continue
                        full = u if u.startswith(("http://", "https://")) else urllib.parse.urljoin(self.base_url + "/", u.lstrip("/"))
                        if not self.in_scope(full):
                            continue
                        self.add_endpoint(full, picked.get("method", "GET").upper(), source="kiterunner",
                                          status=picked.get("status", 0))
                        parsed += 1
                        if parsed >= 100:
                            break
                    if parsed:
                        log("ok", f"Kiterunner routes parsed: {parsed} (see evidence/kiterunner.log)")
                    else:
                        self.add_manual("API9", "Kiterunner ran; review evidence/kiterunner.log for discovered routes.", self.base_url)

        if opt.get("arjun"):
            binary = shutil.which("arjun")
            if not binary:
                log("warn", "arjun not found on PATH — skipping optional Arjun stage")
            else:
                # Feed Arjun the endpoint list discovered from our bundled
                # api wordlist / OpenAPI / recon seeds (not a hardcoded URL).
                good_statuses = (200, 201, 202, 204, 301, 302, 307, 308,
                                 400, 401, 403, 405)
                all_get = [
                    u for u in self.endpoint_urls("GET")
                    if (self.endpoints.get(("GET", u)) or {}).get("status") in good_statuses
                ]
                urls = [u for u in all_get if "?" not in u] + [u for u in all_get if "?" in u]
                limit = 5 if self.profile in ("standard", "deep") else 3
                urls = urls[:limit]
                if not urls:
                    urls = [self.base_url]
                target_file = os.path.join(self.ev_dir, "arjun-targets.txt")
                with open(target_file, "w", encoding="utf-8") as f:
                    f.write("# Endpoint list derived from discovered API surface\n")
                    for u in urls:
                        f.write(u + "\n")
                out = os.path.join(self.ev_dir, "arjun.json")
                try:
                    os.remove(out)
                except OSError:
                    pass
                log("info", f"Running optional Arjun stage on {len(urls)} discovered endpoint(s) "
                            f"(see evidence/arjun-targets.txt)...")
                cmd = [binary, "-i", target_file, "-m", "GET", "-t", "2",
                       "-d", "0.15", "-o", out]
                rc, _ = run_cmd(cmd, 240, os.path.join(self.ev_dir, "arjun.log"))
                if rc not in (0, 1):
                    log("warn", f"Arjun exited with status {rc}")
                found: dict[str, list[str]] = {}
                if os.path.isfile(out):
                    try:
                        with open(out, "r", encoding="utf-8", errors="replace") as f:
                            raw = f.read()
                        obj = json.loads(raw) if raw.strip() else {}
                        if isinstance(obj, dict):
                            for url, data in obj.items():
                                if not isinstance(data, dict):
                                    continue
                                params = data.get("params")
                                if isinstance(params, list):
                                    names = sorted({str(p).strip() for p in params
                                                    if isinstance(p, (str, int)) and str(p).strip()})
                                    if names:
                                        full = str(url) if str(url).startswith(("http://", "https://")) else self.join_path(str(url))
                                        if self.in_scope(full):
                                            found[full] = names[:30]
                    except Exception:
                        pass
                if found:
                    for url, names in sorted(found.items()):
                        self.add_finding(
                            "candidate", "API3", "hidden-parameters",
                            "Arjun reported hidden parameter candidates",
                            url, "GET", "info",
                            "Discovered endpoint list passed via -i; Arjun reported parameter names: " +
                            ", ".join(names) +
                            ". Verify the endpoint accepts them and whether they alter authorization/data exposure. "
                            "Evidence: evidence/arjun.json",
                            "low",
                        )
                    log("ok", f"Arjun parameter candidates: {len(found)} endpoint(s)")
                else:
                    self.add_manual(
                        "API3",
                        "Arjun ran on discovered endpoints; no JSON parameter output was produced. "
                        "Review evidence/arjun.log and evidence/arjun-targets.txt.",
                        self.base_url,
                    )

        if opt.get("dalfox"):
            binary = shutil.which("dalfox")
            if not binary:
                log("warn", "dalfox not found on PATH — skipping optional Dalfox stage")
            else:
                qtargets = [u for u in self.endpoint_urls("GET") if "?" in u][:5]
                if not qtargets:
                    log("warn", "Dalfox stage skipped: no parameterized endpoints discovered")
                else:
                    tf = os.path.join(self.ev_dir, "dalfox-targets.txt")
                    with open(tf, "w", encoding="utf-8") as f:
                        for u in qtargets:
                            f.write(u + "\n")
                    out = os.path.join(self.ev_dir, "dalfox.txt")
                    log("info", f"Running optional Dalfox stage on {len(qtargets)} parameterized endpoint(s)...")
                    cmd = [binary, "file", tf, "--silent", "--no-spinner",
                           "--worker", "2", "--delay", "100", "--output", out]
                    rc, _ = run_cmd(cmd, 240, os.path.join(self.ev_dir, "dalfox.log"))
                    if rc not in (0, 1):
                        log("warn", f"Dalfox exited with status {rc}")
                    if os.path.isfile(out):
                        try:
                            with open(out, "r", encoding="utf-8", errors="replace") as f:
                                for line in f:
                                    line = line.strip()
                                    if not line:
                                        continue
                                    m = re.search(r"(https?://\S+)", line)
                                    if m and self.in_scope(m.group(1)):
                                        self.add_finding(
                                            "candidate", "API8", "dalfox-xss",
                                            "Dalfox reported a potential XSS signal",
                                            m.group(1), "GET", "medium",
                                            "External Dalfox result; reproduce manually and confirm execution context. Evidence: evidence/dalfox.txt",
                                            "low",
                                        )
                        except OSError:
                            pass
                    self.add_manual("API8", "Dalfox ran on parameterized endpoints; review evidence/dalfox.txt for candidate XSS signals.", self.base_url)

        if opt.get("graphql_path_enum"):
            binary = shutil.which("graphql-path-enum")
            if not binary:
                log("warn", "graphql-path-enum not found on PATH — skipping optional GraphQL stage")
            elif not self.graphql_endpoints:
                log("warn", "graphql-path-enum skipped: no GraphQL endpoint detected")
            elif not self.graphql_schema or not self.graphql_introspection_file or not os.path.isfile(self.graphql_introspection_file):
                log("warn", "graphql-path-enum skipped: introspection schema was not captured")
                self.add_manual(
                    "API2",
                    "graphql-path-enum requested but no introspection schema was captured "
                    "(introspection may be disabled). Obtain the schema manually and run the tool offline.",
                    self.graphql_endpoints[0] if self.graphql_endpoints else self.base_url,
                    "POST",
                )
            else:
                schema = self.graphql_schema
                object_types = sorted({
                    str(t.get("name")) for t in (schema.get("types") or [])
                    if isinstance(t, dict) and t.get("kind") == "OBJECT"
                    and t.get("name") and not str(t.get("name")).startswith("__")
                })
                explicit_types = [str(x).strip() for x in (opt.get("graphql_path_types") or [])
                                  if str(x).strip()]
                if explicit_types:
                    target_types = explicit_types[:5]
                else:
                    qname = (schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else None
                    query_returns = []
                    for t in schema.get("types") or []:
                        if isinstance(t, dict) and t.get("name") == qname:
                            for fld in t.get("fields") or []:
                                if not isinstance(fld, dict):
                                    continue
                                ref = fld.get("type")
                                while isinstance(ref, dict) and not ref.get("name"):
                                    ref = ref.get("ofType")
                                named = ref.get("name") if isinstance(ref, dict) else None
                                if named in object_types and named not in query_returns:
                                    query_returns.append(str(named))
                    sensitive_types = [
                        t for t in object_types
                        if re.search(r"(user|account|admin|order|payment|invoice|customer|"
                                     r"profile|member|wallet|transaction|token|secret|role|"
                                     r"organization|team|project|document|file|message|ticket)",
                                     t, re.I)
                    ]
                    ordered = []
                    for t in query_returns + sensitive_types + object_types:
                        if t not in ordered:
                            ordered.append(t)
                    target_types = ordered[:3]
                if not target_types:
                    log("warn", "graphql-path-enum skipped: no suitable object types found in schema")
                else:
                    log("info", "Running optional graphql-path-enum stage for type(s): " +
                        ", ".join(target_types))
                    graph_url = self.graphql_endpoints[0]
                    for type_name in target_types:
                        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", type_name)[:80] or "type"
                        out = os.path.join(self.ev_dir, f"graphql-paths-{safe}.txt")
                        cmd = [binary, "-i", self.graphql_introspection_file, "-t", type_name]
                        rc, text = run_cmd(cmd, 120, out)
                        paths = []
                        for line in text.splitlines():
                            line = line.strip()
                            if line.startswith("- ") or " -> " in line:
                                paths.append(line[:300])
                        paths = sorted(set(paths))
                        if paths:
                            log("ok", f"graphql-path-enum {type_name}: {len(paths)} path(s) "
                                      f"(evidence/graphql-paths-{safe}.txt)")
                            self.add_manual(
                                "API2",
                                f"graphql-path-enum found {len(paths)} traversal path(s) to GraphQL type "
                                f"'{type_name}'. Review field-level authorization on these paths with two test "
                                f"accounts. Evidence: evidence/graphql-paths-{safe}.txt",
                                graph_url, "POST",
                            )
                            for line in paths[:5]:
                                self.add_manual(
                                    "API2",
                                    f"GraphQL path to {type_name}: {line}",
                                    graph_url, "POST",
                                )
                        else:
                            if rc not in (0, 1):
                                log("warn", f"graphql-path-enum exited with status {rc} for {type_name}")
                            else:
                                log("info", f"graphql-path-enum {type_name}: no paths reported")
                            self.add_manual(
                                "API2",
                                f"graphql-path-enum ran for type '{type_name}' with no parsed paths. "
                                f"Review evidence/graphql-paths-{safe}.txt.",
                                graph_url, "POST",
                            )

    # ── output / reporting ────────────────────────────────────────────────
    def ensure_dirs(self, clear_reports: bool = True) -> None:
        os.makedirs(self.ev_dir, exist_ok=True)
        os.makedirs(self.out_dir, exist_ok=True)
        if clear_reports:
            for d in (self.cand_dir, self.conf_dir):
                if os.path.isdir(d):
                    shutil.rmtree(d)
                os.makedirs(d, exist_ok=True)
        else:
            os.makedirs(self.cand_dir, exist_ok=True)
            os.makedirs(self.conf_dir, exist_ok=True)

    def build_results(self) -> dict:
        endpoints = []
        for _, e in sorted(self.endpoints.items(), key=lambda kv: (kv[1].get("url", ""), kv[0][0])):
            endpoints.append({
                "method": e.get("method", "GET"),
                "url": e.get("url", ""),
                "status": e.get("status", 0),
                "content_type": e.get("content_type", ""),
                "length": e.get("length", 0),
                "source": e.get("source", ""),
            })
        meta = {
            "schema_version": "1.0",
            "run_id": self.cfg.get("run_id", ""),
            "host": self.host_key,
            "base_url": redact_url(self.base_url),
            "started": self.started,
            "finished": self.finished or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "profile": self.profile,
            "budget": self.budget,
            "request_count": self.requests,
            "requests_by_stage": dict(sorted(self.request_counts.items())),
            "wordlists": [os.path.basename(w) for w in (self.cfg.get("wordlists") or [])],
            "auth_provided": {
                "a": "a" in self.headers_by_kind,
                "b": "b" in self.headers_by_kind,
                "admin": "admin" in self.headers_by_kind,
            },
            "optional": {k: bool(v) for k, v in (self.cfg.get("optional") or {}).items()
                         if k in ("rate_test", "kiterunner", "arjun", "dalfox", "graphql_path_enum")},
            "selected_stages": [s for s in (self.cfg.get("selected_stages") or "").split(",") if s.strip()],
            "stopped_reason": self.stopped_reason,
            "waf_suspected": self.waf,
            "openapi_docs": self.openapi_docs,
            "graphql_endpoints": self.graphql_endpoints,
            "counts": {
                "endpoints": len(endpoints),
                "confirmed": sum(1 for f in self.findings if f["verdict"] == "confirmed"),
                "candidates": sum(1 for f in self.findings if f["verdict"] == "candidate"),
                "manual_review": len(self.manual),
            },
        }
        return {
            "schema_version": "1.0",
            "meta": meta,
            "endpoints": endpoints,
            "findings": self.findings,
            "manual": self.manual,
            "openapi_paths": self.openapi_paths,
            "graphql_endpoints": self.graphql_endpoints,
        }

    @staticmethod
    def format_finding(f: dict) -> str:
        return (
            f"[{f.get('category','?')}][{f.get('severity','info')}][{f.get('check','?')}] "
            f"{f.get('title','')}\n"
            f"  {f.get('method','GET')} {f.get('url','')}\n"
            f"  Detail: {f.get('detail','')}\n"
            f"  Confidence: {f.get('confidence','medium')}\n"
        )

    @staticmethod
    def write_reports(data: dict, out_dir: str) -> None:
        ev_dir = os.path.join(out_dir, "evidence")
        cand_dir = os.path.join(out_dir, "candidates")
        conf_dir = os.path.join(out_dir, "confirmed")
        os.makedirs(ev_dir, exist_ok=True)
        for d in (cand_dir, conf_dir):
            if os.path.isdir(d):
                shutil.rmtree(d)
            os.makedirs(d, exist_ok=True)
        cat_files = {
            "API1": "api1-bola.txt", "API2": "api2-auth.txt",
            "API3": "api3-bopla.txt", "API4": "api4-rate-limit.txt",
            "API5": "api5-bfla.txt", "API6": "api6-business-logic.txt",
            "API7": "api7-ssrf.txt", "API8": "api8-misconfig.txt",
            "API9": "api9-inventory.txt", "API10": "api10-unsafe-consumption.txt",
        }
        # endpoints
        with open(os.path.join(out_dir, "endpoints.txt"), "w", encoding="utf-8") as f:
            f.write("# Discovered API surface\n# Format: METHOD URL [status] content-type bytes source\n")
            for e in data.get("endpoints") or []:
                st = e.get("status", 0)
                st_txt = "unprobed" if not st else str(st)
                f.write(
                    f"{e.get('method','GET')} {e.get('url','')} [{st_txt}] "
                    f"{e.get('content_type','') or '-'} {e.get('length',0)} {e.get('source','')}\n"
                )
        # openapi paths
        if data.get("openapi_paths"):
            with open(os.path.join(out_dir, "openapi-paths.txt"), "w", encoding="utf-8") as f:
                for line in data["openapi_paths"]:
                    f.write(str(line) + "\n")
        else:
            try:
                os.remove(os.path.join(out_dir, "openapi-paths.txt"))
            except OSError:
                pass
        findings = data.get("findings") or []
        confirmed = [x for x in findings if x.get("verdict") == "confirmed"]
        candidates = [x for x in findings if x.get("verdict") == "candidate"]
        buckets = {"confirmed": {}, "candidate": {}}
        for f in findings:
            v = f.get("verdict")
            if v not in buckets:
                continue
            cat = f.get("category", "API8")
            fn = cat_files.get(cat, "api8-misconfig.txt")
            buckets[v].setdefault(fn, []).append(f)
        with open(os.path.join(out_dir, "confirmed-findings.txt"), "w", encoding="utf-8") as f:
            f.write("# Confirmed observations (objective behaviour; review context before reporting)\n")
            if not confirmed:
                f.write("# No confirmed findings in this run.\n")
            for item in confirmed:
                f.write("\n" + Scanner.format_finding(item))
        with open(os.path.join(out_dir, "candidates.txt"), "w", encoding="utf-8") as f:
            f.write("# Candidates / leads needing manual verification (not confirmed vulnerabilities)\n")
            if not candidates:
                f.write("# No candidates in this run.\n")
            for item in candidates:
                f.write("\n" + Scanner.format_finding(item))
        for fn, items in sorted(buckets["confirmed"].items()):
            with open(os.path.join(conf_dir, fn), "w", encoding="utf-8") as f:
                f.write("# Confirmed observations\n")
                for item in items:
                    f.write("\n" + Scanner.format_finding(item))
        for fn, items in sorted(buckets["candidate"].items()):
            with open(os.path.join(cand_dir, fn), "w", encoding="utf-8") as f:
                f.write("# Candidates — manual verification required\n")
                for item in items:
                    f.write("\n" + Scanner.format_finding(item))
        with open(os.path.join(out_dir, "manual-review.txt"), "w", encoding="utf-8") as f:
            f.write("# Manual review / follow-up leads\n")
            manual = data.get("manual") or []
            if not manual:
                f.write("# No manual review leads in this run.\n")
            for m in manual:
                f.write(f"[{m.get('category','?')}] {m.get('method','GET')} {m.get('url','')}\n")
                f.write(f"  {m.get('reason','')}\n")
        # metadata + machine-readable scan state (redacted, supports --report-only)
        meta = data.get("meta") or {}
        with open(os.path.join(ev_dir, "scan-meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2, sort_keys=True)
            f.write("\n")
        with open(os.path.join(ev_dir, "scan-results.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")

    def write_outputs(self) -> None:
        data = self.build_results()
        if self.graphql_schema:
            try:
                os.makedirs(self.ev_dir, exist_ok=True)
                with open(os.path.join(self.ev_dir, "graphql-schema.json"), "w", encoding="utf-8") as f:
                    json.dump(self.graphql_schema, f, indent=2, sort_keys=True)
                    f.write("\n")
            except OSError:
                pass
        self.write_reports(data, self.out_dir)
        meta = data["meta"]
        log("ok", f"API scan outputs: {self.out_dir}/")
        log("ok", f"  endpoints.txt ({meta['counts']['endpoints']} endpoints)")
        log("ok", f"  confirmed-findings.txt ({meta['counts']['confirmed']}) | "
                 f"candidates.txt ({meta['counts']['candidates']}) | manual-review.txt ({meta['counts']['manual_review']})")
        log("ok", f"  requests: {self.requests}/{self.budget} | stopped_reason: {self.stopped_reason}")

    def run(self) -> int:
        if self.mode == "report_only":
            results_file = os.path.join(self.ev_dir, "scan-results.json")
            if not os.path.isfile(results_file):
                log("err", f"No scan evidence found for {self.host_key}: {results_file} (run a scan first)")
                return 1
            try:
                with open(results_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception as e:
                log("err", f"Could not read {results_file}: {e}")
                return 1
            self.write_reports(data, self.out_dir)
            meta = data.get("meta") or {}
            counts = meta.get("counts") or {}
            log("ok", f"Reports regenerated from existing evidence: {self.out_dir}/")
            log("ok", f"  confirmed={counts.get('confirmed',0)} candidates={counts.get('candidates',0)} "
                     f"manual={counts.get('manual_review',0)}")
            return 0
        if self.mode != "scan":
            log("err", f"Unknown mode: {self.mode}")
            return 1
        if not self.preflight():
            return 2
        if self.cfg.get("force") and os.path.isdir(self.out_dir):
            shutil.rmtree(self.out_dir)
        self.ensure_dirs(clear_reports=True)
        try:
            self.request_log_fh = open(os.path.join(self.ev_dir, "requests.log"), "w", encoding="utf-8")
            self.request_log_fh.write("# Redacted request log — credential values are never written.\n")
            self.request_log_fh.write(f"# preflight requests already completed: {self.requests}\n")
        except OSError as e:
            log("warn", f"Could not open request log: {e}")
            self.request_log_fh = None
        try:
            explicit_openapi = self.cfg.get("openapi") or ""
            if explicit_openapi:
                if os.path.isfile(explicit_openapi):
                    self.parse_openapi_file(explicit_openapi)
                elif explicit_openapi.startswith(("http://", "https://")):
                    if self.in_scope(explicit_openapi):
                        r = self.request("GET", explicit_openapi, source="openapi-explicit")
                        if r is not None:
                            doc = self.is_openapi_body(r) if r.status == 200 else None
                            unauth = True
                            if not doc and r.status in (401, 403) and "a" in self.headers_by_kind:
                                r2 = self.request("GET", explicit_openapi, auth="a", source="openapi-explicit")
                                if r2 is not None:
                                    doc = self.is_openapi_body(r2) if r2.status == 200 else None
                                    unauth = False
                            if doc:
                                self.openapi_seen.add(explicit_openapi)
                                self.add_endpoint(explicit_openapi, "GET", r, "openapi")
                                self.openapi_docs.append({"url": redact_url(explicit_openapi), "status": r.status, "auth": not unauth})
                                self.parse_openapi(doc, explicit_openapi, unauth=unauth)
                            else:
                                log("warn", "Explicit --openapi URL did not return a parseable OpenAPI document")
                    else:
                        log("warn", "Explicit --openapi URL is out of scope; skipped")
                else:
                    log("warn", f"Explicit --openapi value is not a readable file or URL: {explicit_openapi}")
            self.run_discovery()
            self.cors_tests()
            self.auth_tests()
            self.bola_tests()
            self.bfla_tests()
            self.surface_candidates()
            self.rate_limit_tests()
            self.pagination_limit_tests()
            self.run_optional_tools()
        finally:
            self.finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            if self.request_log_fh:
                self.request_log_fh.close()
                self.request_log_fh = None
        self.write_outputs()
        return 0


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "--config":
        print("usage: api-scan.py --config <config.json>", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[2], "r", encoding="utf-8") as f:
            cfg = json.load(f)
        scanner = Scanner(cfg)
    except Exception as e:
        log("err", f"API scanner configuration error: {e}")
        return 2
    try:
        return scanner.run()
    except KeyboardInterrupt:
        log("warn", "Interrupted — partial outputs may exist under " + scanner.out_dir)
        return 130
    except Exception as e:
        log("err", f"Scanner failed: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
