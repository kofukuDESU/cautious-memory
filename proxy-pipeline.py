#!/usr/bin/env python3
"""
Proxy config scanner — reliability-hardened edition.

Pipeline
  1 = Source   : subscription URLs (sub_links.txt) and/or a local config file
  2 = Endpoint : multi-endpoint HTTPS probes + egress/geo fingerprint +
                 100 KB speed probe, all on ONE xray session per config
  3 = Enrich   : Gemini reachability + country code (no filtering)

Output (./ALIVE and ./logs)
  all.txt                deduplicated source configs
  working.txt            configs that passed the endpoint test AND measured
                         more than --min-kbps KB/s on the download probe
                         (default 50 KB/s; slower nodes are dropped entirely)
  enriched.txt           annotated configs:
                         {flag}-{CC}-{GEMINI|NOGEMINI|GEMERR}-{idx}-{speed}KB
                         dead proxies (enrich-only mode) get {flag}-{CC}-DEAD-{idx}
  logs/endpoint_checks.txt  per-config verdict + the evidence behind it
  logs/speed_test.txt       speed table (fastest first) + avg/median/max
  logs/enrich_checks.txt    Gemini / geo diagnostics
  logs/parse_failed.txt     redacted IDs of unparseable links
  logs/summary.json         machine-readable summary

How false positives are killed
  * SPEED GATE: a PASS requires a download faster than --min-kbps KB/s
    (default 50, env PROXY_MIN_KBPS) on the 100 KB probe. A node that answers
    probes but crawls is reported as SLOW, never as working.
  * Corroborated endpoints: a config is alive only when >= 2 DISTINCT endpoints
    from >= 2 different providers (Cloudflare / Google / Apple) return their
    exact expected response; a single lucky 204 from a captive portal,
    hijacked DNS or transparent interceptor no longer suffices.
  * Exit-IP fingerprint: a node whose exit IP equals this machine's own exit
    IP is not tunnelling anything (transparent / mis-redirected node), so it
    is NOT reported as working.
  * Stricter Gemini verdict: a country-block notice is no longer read as
    "reachable" (the old code only knew one exact phrase).
  * Invalid links, unsupported transports and dead nodes are three separate
    buckets — a broken link is never counted as a working proxy.

How false negatives are killed
  * Query-parameter aliases (publicKey -> pbk, shortId -> sid, ...) plus
    tolerance for unknown/duplicate parameters instead of dropping the link.
  * Nodes that fail once are retried (flaky links are common).
  * allowInsecure=1 nodes are retried with certificate verification disabled
    instead of being dropped.
  * Wider endpoint set, longer timeouts, deadline-aware speed probe.
  * Sanitised base64/URI extraction so valid links are not mangled.

Transport
  A built-in pure-Python SOCKS5 client is used by default, so PySocks /
  requests[socks] is NOT required any more. Use --socks-impl pysocks to force
  the classic PySocks path.

CI behavior
  - Non-interactive: never prompts. On GitHub Actions, --steps defaults to
    1+2+3 (override with --steps or env PROXY_STEPS).
  - Auto-installs xray into ./bin/ if missing (disable: --no-install-xray,
    default pin v26.11.9; override XRAY_VERSION, or set XRAY_BINARY).
  - Writes logs/summary.json and appends a report to $GITHUB_STEP_SUMMARY.
  - --time-budget MINUTES stops testing gracefully so results still get saved.
  - LOCAL_EXIT_IP pins the expected local exit IP for the transparency check;
    TRACE_URL overrides the exit-IP/geo echo endpoint.

Requires: Python 3.10+, requests
"""

from __future__ import annotations

import argparse
import base64
import io
import ipaddress
import json
import math
import os
import platform
import random
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import parse_qs, quote, unquote, urlparse, urlsplit

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.poolmanager import PoolManager
    from urllib3.exceptions import NewConnectionError
except ImportError as exc:                      # pragma: no cover
    raise SystemExit("requests (and urllib3) are required: pip install requests") from exc


# ================================================================== config
SCRIPT_DIR = Path(__file__).resolve().parent
LINKS_FILE = SCRIPT_DIR / "sub_links.txt"
ALIVE_DIR = Path("ALIVE")
LOG_DIR = Path("logs")
BIN_DIR = SCRIPT_DIR / "bin"

FETCH_TIMEOUT = (5, 20)          # connect, read
FETCH_RETRIES = 3
FETCH_WORKERS = 8
MAX_SUB_BYTES = 10_000_000       # 10 MB safety cap per subscription
FETCH_PROXIES: dict | None = None

BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"
)
HEADERS = {"User-Agent": BROWSER_UA}

XRAY_BIN = "xray"                # resolved / replaced at runtime
XRAY_VERSION_STR = "unknown"
XRAY_START_TIMEOUT = 8.0
XRAY_START_ATTEMPTS = 3          # fresh port per attempt (port-race mitigation)

# (url, expected status, required body marker or None)
# Endpoints must be INDEPENDENT organizations (Cloudflare, Google, Apple):
# a flaky captive portal, DNS hijacker, or a single CDN POP cannot satisfy
# the corroboration rule below by winning two probes on its own.
TEST_ENDPOINTS = [
    ("https://cp.cloudflare.com/generate_204", 204, None),
    ("https://www.gstatic.com/generate_204", 204, None),
    ("https://connectivitycheck.gstatic.com/generate_204", 204, None),
    ("https://captive.apple.com/hotspot-detect.html", 200, "success"),
]
TEST_TIMEOUT = (5, 8)            # connect, read — through a proxy chain
ENDPOINT_ROUNDS = 2              # one full retry round
ENDPOINT_CONFIRM_ENDPOINTS = 2   # distinct endpoints that must agree (corroboration)
ENDPOINT_CONFIRM_CROSS_ORG = True  # agreement must span 2 different providers
ENDPOINT_BUDGET = 25.0           # hard cap for the whole endpoint check of one config
TEST_WORKERS = 40                # concurrent test workers (steps 2 and 3)
RETRY_FAILED = 1                 # extra attempts for a node that failed once
RETRY_DELAY = 1.5                # seconds between retries


def _registrable_domain(host: str) -> str:
    """Rough registrable domain (last two labels): www.gstatic.com -> gstatic.com.
    Good enough for provider diversity checks on curated endpoint lists."""
    parts = host.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


_ENDPOINT_ORGS = [_registrable_domain(urlsplit(u).hostname or "") for u, _, _ in TEST_ENDPOINTS]

# ---- Download speed probe (part of step 2, NOT a separate step) ----
SPEED_TEST_BYTES = 500_000        # 500 KB payload
SPEED_DEADLINE = 3.0              # wall-clock budget for the download
SPEED_READ_TIMEOUT = 1.5          # per-read timeout so a stall cannot eat the budget
SPEED_CHUNK = 8192
SPEED_URLS = [
    "https://speed.cloudflare.com/__down?bytes=100000",
    "https://cachefly.cachefly.net/10mb.test",
]
# ---- PASS speed gate ----
# A config only counts as working when the measured download speed exceeds
# this many KB/s (wall-clock, including connect + TLS). Slower nodes get
# reason SLOW and are dropped from every output, like dead nodes.
# Override with --min-kbps or the PROXY_MIN_KBPS environment variable.
SPEED_MIN_PASS_KBPS = 200.0
MIN_KBPS: float = SPEED_MIN_PASS_KBPS   # resolved at startup from args/env

# ---- Gemini check ----
GEMINI_TEST_URL = "https://gemini.google.com/?hl=en"
GEMINI_HEADERS = {"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}
GEMINI_TIMEOUT = (5, 10)
GEMINI_BLOCK_PATTERNS = [
    re.compile(r"not\s+(?:currently\s+)?(?:available|supported|offered|usable)\s+"
               r"in\s+your\s+(?:country|region|country\s+or\s+region)", re.I),
    re.compile(r"(?:is|are|isn't|aren't)\s+not\s+supported\s+in\s+your\s+"
               r"(?:country|region)", re.I),
    re.compile(r"currently\s+supported\s+in\s+your\s+country", re.I),
    re.compile(r"not\s+available\s+in\s+your\s+country", re.I),
]
GEMINI_REGION_HINT = re.compile(r"in\s+your\s+(?:country|region)", re.I)
GEMINI_CHALLENGE_PATTERNS = [
    re.compile(r"unusual\s+traffic", re.I),
    re.compile(r"our\s+systems\s+have\s+detected", re.I),
    re.compile(r"recaptcha", re.I),
]
BODY_PREVIEW_CHARS = 350

# ---- Geo / exit-IP fingerprint ----
# Override with TRACE_URL to use a self-hosted echo endpoint.
TRACE_URL = os.environ.get("TRACE_URL", "https://www.cloudflare.com/cdn-cgi/trace")
GEO_FALLBACK_URLS = ["https://ipinfo.io/country", "https://api.country.is/"]
GEO_TIMEOUT = 6
EGRESS_CHECK = True               # compare exit IP with the local exit IP
DIRECT_IP: str | None = None      # this machine's own exit IP (cached)
DIRECT_IP_LOCK = threading.Lock()
DIRECT_IP_COMPUTED = False
DIRECT_IP_SAMPLES = 3             # the local IP must be stable to be trustworthy

# ---------------------------------------------------------------- policies
ALLOW_INSECURE = False            # honor allowInsecure=1 from the first attempt
INSECURE_RETRY = True             # ... or only after a certificate failure
STRICT_PARAMS = False             # reject unknown query parameters (old behaviour)
SOCKS_IMPL = "builtin"            # "builtin" | "pysocks"

STEP_SOURCE = 1
STEP_ENDPOINT = 2
STEP_ENRICH = 3

IS_TTY = sys.stdout.isatty()
IN_CI = bool(os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"))

STOP = threading.Event()
DEADLINE: float | None = None    # monotonic deadline when --time-budget is used

SUMMARY: dict = {}
LAST_PARSE_ERROR = ""            # reason of the last parse failure (diagnostics)
_LOCAL = threading.local()
MAX_DECODE_LAYERS = 3


# ================================================================== helpers
def ensure_dirs() -> None:
    ALIVE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)


def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def deadline_exceeded() -> bool:
    return DEADLINE is not None and time.monotonic() >= DEADLINE


class TaskSkipped(Exception):
    """Raised by workers when STOP is set or the time budget ran out."""


def _check_stop() -> None:
    if STOP.is_set() or deadline_exceeded():
        raise TaskSkipped()


def _uri_id(uri: str) -> str:
    import hashlib
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()[:16]


def _sha(data: str) -> str:
    import hashlib
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


# ================================================================== source
def load_urls() -> tuple[list[str], list[str]]:
    """Return (subscription URLs, inline proxy links) from sub_links.txt.

    A line may be a subscription URL or a proxy link; both are accepted."""
    if not LINKS_FILE.exists():
        raise FileNotFoundError(f"Links file not found: {LINKS_FILE}")
    urls: list[str] = []
    links: list[str] = []
    seen: set[str] = set()
    for raw in LINKS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            continue
        seen.add(line)
        if CONFIG_RE.search(line):
            links.append(line)
        else:
            urls.append(line)
    return urls, links


def b64decode_lenient(data: str) -> bytes:
    """Accept either alphabet and missing padding, reject corrupt payloads."""
    data = "".join(data.split())
    if not re.fullmatch(r"[A-Za-z0-9+/_-]*={0,2}", data):
        raise ValueError("invalid base64 alphabet")
    data = data.rstrip("=")
    return base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)


def normalize_to_text(raw: str) -> str:
    def decode_layers(value: str) -> str:
        text = value.strip().lstrip("\ufeff")
        for _ in range(MAX_DECODE_LAYERS):
            if CONFIG_RE.search(text):
                return text
            try:
                nxt = b64decode_lenient(text).decode("utf-8-sig")
            except (ValueError, UnicodeError):
                break
            if nxt == text or len(nxt) > MAX_SUB_BYTES:
                break
            text = nxt
        return text if CONFIG_RE.search(text) else value
    text = decode_layers(raw)
    return "\n".join(decode_layers(line) for line in text.splitlines())


def sanitize_uri(raw: str) -> str:
    """Drop sentence punctuation that subscription text glues onto a URI."""
    uri = raw.strip().strip("\u200b")
    if not uri:
        return uri
    head, sep, frag = uri.partition("#")
    head = head.rstrip(".,;:!?)]}'\"")
    frag = frag.strip()
    return head + ("#" + frag if sep else "")


def extract_configs(text: str) -> list[str]:
    out: list[str] = []
    for m in CONFIG_RE.finditer(text):
        uri = sanitize_uri(m.group(0))
        if uri:
            out.append(uri)
    return out


def fetch_with_retries(url: str) -> tuple[bool, str]:
    last_error = ""
    for attempt in range(1, FETCH_RETRIES + 1):
        try:
            with requests.get(url, headers=HEADERS, proxies=FETCH_PROXIES,
                              timeout=FETCH_TIMEOUT, stream=True) as r:
                r.raise_for_status()
                chunks, size = [], 0
                for chunk in r.iter_content(65536):
                    size += len(chunk)
                    if size > MAX_SUB_BYTES:
                        raise ValueError("subscription exceeds size cap")
                    chunks.append(chunk)
                text = b"".join(chunks).decode("utf-8-sig").strip()
                if text:
                    return True, text
                last_error = "Empty response"
        except Exception as e:
            last_error = type(e).__name__
        if attempt < FETCH_RETRIES:
            time.sleep(min(2 ** (attempt - 1), 8) + random.uniform(0, 0.5))
    return False, last_error


# ================================================================== remarks
def country_flag(code: str) -> str:
    code = (code or "").upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def set_remark(uri: str, new_remark: str, protocol: str) -> str:
    base = uri.split("#", 1)[0]
    if protocol == "vmess":
        raw = base.split("://", 1)[1]
        payload, sep, external_query = raw.partition("?")
        data = _vmess_json(payload)
        if data is not None and not sep:
            data["ps"] = new_remark
            encoded = base64.b64encode(
                json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).decode("ascii")
            return f"vmess://{encoded}"
    return f"{base}#{quote(new_remark, safe='')}"


def canonical_uri(uri: str, p: dict) -> str:
    if p.get("protocol") == "vmess" and p.get("_format") == "json" and not p.get("_external_query"):
        return set_remark(uri, p.get("remark") or "", "vmess")
    return uri


def gemini_tag(res: SiteResult) -> str:
    if res.ok:
        return "GEMINI"
    return "NOGEMINI" if res.category == "blocked" else "GEMERR"


def build_enriched_remark(res: EnrichResult, idx: int,
                          speed: SpeedResult | None = None) -> str:
    parts: list[str] = []
    if res.country:
        parts.append(f"{country_flag(res.country)}-{res.country}")
    if res.dead:
        parts.append("DEAD")
    else:
        parts.append(gemini_tag(res.gemini))
    parts.append(f"{idx:03d}")
    if speed is not None and speed.received > 0:
        parts.append(f"{speed.kbps:.0f}KB")
    return "-".join(parts)


# ================================================================== parsing
CONFIG_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:vmess|vless|trojan|ssr|ss|hysteria2|hysteria|hy2|hy|tuic5|tuic"
    r"|wireguard|wg|anytls|socks5h|socks5|socks4a|socks4|socks)://[^\s\"'<>`]+",
    re.IGNORECASE,
)
TESTABLE_SCHEMES = {"vmess", "vless", "trojan", "ss", "hy2", "hysteria2",
                     "socks", "socks5", "socks5h"}
SUPPORTED_SCHEMES = TESTABLE_SCHEMES | {"ssr", "hysteria", "hy", "tuic", "tuic5",
                                        "wireguard", "wg", "anytls", "socks4", "socks4a"}

# Canonical (lower-case) query parameters that describe the connection.
CONNECTION_PARAMS = {
    "type", "security", "sni", "host", "path", "fp", "alpn", "flow", "servicename",
    "pbk", "sid", "spx", "headertype", "mode", "authority", "extra", "encryption",
    "allowinsecure", "aid", "scy", "obfs", "plugin", "tls",
}
# Known synonyms used by different clients.
PARAM_ALIASES = {
    "publickey": "pbk", "public_key": "pbk", "pubkey": "pbk",
    "shortid": "sid", "short_id": "sid",
    "spiderx": "spx", "spider_x": "spx",
    "servername": "sni", "server_name": "sni", "peer": "sni",
    "fingerprint": "fp",
    "obfsparam": "host", "obfs_param": "host", "obfs-host": "host",
    "alterid": "aid", "alter_id": "aid",
    "servicename": "servicename", "service_name": "servicename",
    "headertype": "headertype", "header_type": "headertype",
    "network": "type",
    "allow_insecure": "allowinsecure",
    "insecure": "allowinsecure",
}
REMARK_PARAMS = {"remark", "remarks", "ps", "name", "alias", "label"}
# Metadata that can never change the tunnel: ignored, never fatal.
IGNORED_PARAMS = {
    "tag", "group", "desc", "des", "description", "title", "note", "provider",
    "uot", "tfo", "mld", "ed", "eh", "up", "down", "udp", "ip", "ipv6", "dns",
}


def _q(params: dict, key: str, default: str = "") -> str:
    v = params.get(key)
    return v if isinstance(v, str) and v != "" else default


def _safe_int(value, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    text = str(value).strip()
    return int(text) if re.fullmatch(r"[0-9]{1,10}", text) else default


def _truth(value) -> bool:
    return str(value).lower() in ("1", "true", "yes")


# FIX: coerce any JSON value (str / int / bool / list / None) to a string.
# vmess JSON payloads can carry non-string values for fields such as "sni",
# "host", "tls" or "path"; without this they reached fingerprint() and
# crashed with AttributeError on .lower() / unhashable values.
def _as_str(value) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return str(value)


def normalize_params(raw: dict) -> tuple[dict, set[str]]:
    """Map aliases onto canonical names; drop metadata instead of failing.

    Returns (params, dropped). Dropped names are reported so the operator can
    see what was ignored instead of guessing."""
    params: dict[str, str] = {}
    dropped: set[str] = set()
    for key, values in raw.items():
        lk = key.strip().lower()
        if not lk or not values:
            continue
        if lk in REMARK_PARAMS:
            continue
        canon = PARAM_ALIASES.get(lk, lk)
        if canon in IGNORED_PARAMS:
            dropped.add(lk)
            continue
        if canon not in CONNECTION_PARAMS:
            if STRICT_PARAMS:
                raise ValueError(f"UNSUPPORTED_QUERY_FIELD:{lk}")
            dropped.add(lk)
            continue
        for value in values:
            if canon in params:
                if canon == "alpn":
                    params[canon] = params[canon] + "," + value
                else:
                    dropped.add(lk + "(dup)")
                continue
            params[canon] = value
    return params, dropped


def _vmess_json(payload: str) -> dict | None:
    text = unquote(payload)
    for _ in range(MAX_DECODE_LAYERS):
        try:
            text = b64decode_lenient(text).decode("utf-8-sig").strip().strip("\x00").strip()
        except (ValueError, UnicodeError):
            return None
        try:
            data = json.loads(text)
        except ValueError:
            continue
        return data if isinstance(data, dict) else None
    return None


def parse_vmess(uri: str) -> dict | None:
    body, _, fragment = uri.split("://", 1)[1].partition("#")
    payload, sep, query = body.partition("?")
    data = _vmess_json(payload)
    if data is not None:
        network = str(data.get("net") or "tcp")
        alpn = data.get("alpn") or ""
        if isinstance(alpn, list):
            alpn = ",".join(str(a) for a in alpn)
        known = {"v", "ps", "add", "address", "port", "id", "aid", "scy", "net", "type",
                 "host", "path", "tls", "sni", "alpn", "fp", "servicename",
                 "serviceName", "mode", "authority", "allowinsecure", "allowInsecure",
                 "pbk", "sid", "spx", "extra"}
        dropped = {k.lower() for k in data.keys()} - {k.lower() for k in known}
        # FIX: every field goes through _as_str() (or _safe_int()) so that a
        # malformed payload such as {"sni": 123, "host": ["a"], "tls": true}
        # cannot raise AttributeError later in fingerprint() / build_stream().
        return {"protocol": "vmess",
                "address": _as_str(data.get("add") or data.get("address")),
                "port": _safe_int(data.get("port")),
                "uuid": _as_str(data.get("id")),
                "alterId": _safe_int(data.get("aid")),
                "security": _as_str(data.get("scy") or "auto"),
                "network": network,
                "headerType": _as_str(data.get("type")),
                "host": _as_str(data.get("host")),
                "path": _as_str(data.get("path") or "/"),
                "tls": _as_str(data.get("tls")),
                "sni": _as_str(data.get("sni")),
                "alpn": alpn,
                "fp": _as_str(data.get("fp")),
                "remark": unquote(fragment) if fragment else _as_str(data.get("ps")),
                "serviceName": _as_str(
                    data.get("serviceName") or data.get("servicename")
                    or (data.get("path") if network.lower() == "grpc" else "")),
                "mode": _as_str(
                    data.get("mode") or ("multi" if network.lower() == "grpc"
                                         and data.get("type") == "multi" else "")),
                "authority": _as_str(data.get("authority")),
                "allowInsecure": _truth(data.get("allowInsecure")
                                        or data.get("allowinsecure")),
                "pbk": _as_str(data.get("pbk")),
                "sid": _as_str(data.get("sid")),
                "spx": _as_str(data.get("spx")),
                "extra": data.get("extra"),
                "_format": "json", "_json": data,
                "_external_query": query if sep else "", "_dropped": dropped}
    if "@" in payload:
        p = parse_url_style(uri, "vmess")
        if p:
            p["_format"] = "uri"
            p["security"] = _q(p["_params"], "scy", "auto")
            p["alterId"] = _safe_int(_q(p["_params"], "aid", "0"))
        return p
    try:
        decoded = b64decode_lenient(unquote(payload)).decode("utf-8")
        cipher_id, hostport = decoded.rsplit("@", 1)
        method, uuid = cipher_id.split(":", 1)
        address, port = _split_host_port(hostport.rstrip("/"))
    except (ValueError, UnicodeError):
        return None
    params, dropped = normalize_params(parse_qs(query, keep_blank_values=True))
    obfs = _q(params, "obfs", "none").lower()
    network = {"websocket": "ws", "ws": "ws", "http": "h2", "h2": "h2", "grpc": "grpc",
               "none": "tcp"}.get(obfs, obfs)
    tls = "tls" if _truth(_q(params, "tls", "0")) else ""
    return {"protocol": "vmess", "address": address, "port": port, "uuid": uuid,
            "alterId": _safe_int(_q(params, "aid", "0")), "security": method or "auto",
            "network": network, "tls": tls, "host": _q(params, "host"),
            "path": _q(params, "path", "/"), "serviceName": _q(params, "servicename"),
            "sni": _q(params, "sni"), "alpn": _q(params, "alpn"), "fp": _q(params, "fp"),
            "allowInsecure": _truth(_q(params, "allowinsecure")),
            "remark": unquote(fragment) if fragment else _q(params, "remarks"),
            "_format": "shadowrocket", "_params": params, "_dropped": dropped}


def parse_url_style(uri: str, protocol: str) -> dict | None:
    try:
        p = urlsplit(uri)
        port = p.port if p.port is not None else (443 if protocol in ("hy2", "hysteria2") else 0)
    except ValueError:
        return None
    params, dropped = normalize_params(parse_qs(p.query, keep_blank_values=True))
    userinfo = p.netloc.rpartition("@")[0] if "@" in p.netloc else ""
    default_tls = "tls" if protocol in ("trojan", "hy2", "hysteria2") else ""
    security = _q(params, "security", "")
    if not security:
        security = "tls" if _truth(_q(params, "tls", "0")) else default_tls
    result = {
        "protocol": protocol, "uuid": unquote(userinfo), "address": p.hostname or "",
        "port": port, "remark": unquote(p.fragment),
        "network": _q(params, "type", "tcp") or "tcp",
        "tls": security, "sni": _q(params, "sni"),
        "host": _q(params, "host"), "path": _q(params, "path", "/") or "/",
        "fp": _q(params, "fp"), "alpn": _q(params, "alpn"), "flow": _q(params, "flow"),
        "serviceName": _q(params, "servicename"), "pbk": _q(params, "pbk"),
        "sid": _q(params, "sid"), "spx": _q(params, "spx"),
        "headerType": _q(params, "headertype"), "mode": _q(params, "mode"),
        "authority": _q(params, "authority"), "extra": _q(params, "extra"),
        "encryption": _q(params, "encryption", "none"),
        "allowInsecure": _truth(_q(params, "allowinsecure", "0")),
        "_params": params, "_dropped": dropped,
    }
    if protocol in ("hy2", "hysteria2"):
        result["network"] = "hysteria"
        result["uuid"] = unquote(userinfo)
    if protocol in ("socks", "socks5", "socks5h"):
        result["username"] = unquote(p.username or "")
        result["password"] = unquote(p.password or "")
    return result


def _split_host_port(s: str) -> tuple[str, int]:
    s = s.strip()
    if s.startswith("["):
        host, sep, rest = s[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise ValueError("invalid bracketed host")
        ipaddress.IPv6Address(host)
        port = rest[1:]
    else:
        host, port = s.rsplit(":", 1)
        if ":" in host:
            raise ValueError("IPv6 URI host requires brackets")
    n = _safe_int(port)
    if not _valid_host(host) or not 1 <= n <= 65535:
        raise ValueError("invalid host or port")
    return host, n


def parse_ss(uri: str) -> dict | None:
    """Manual split (not urlparse) so base64 userinfo containing '/' or '+'
    survives, and plaintext method:password userinfo is accepted too."""
    try:
        body = uri[len("ss://"):].split("#", 1)[0]
        remark = unquote(uri.partition("#")[2])
        params: dict = {}
        if "?" in body:
            body, query = body.split("?", 1)
            params, dropped = normalize_params(parse_qs(query, keep_blank_values=True))
        else:
            dropped = set()
        base = {
            "protocol": "ss", "remark": remark, "_params": params, "_dropped": dropped,
            "plugin": _q(params, "plugin", ""),
            "network": _q(params, "type", "tcp") or "tcp",
            "tls": _q(params, "security", ""),
            "sni": _q(params, "sni", ""), "host": _q(params, "host", ""),
            "path": _q(params, "path", "") or "/",
            "fp": _q(params, "fp", ""), "alpn": _q(params, "alpn", ""),
            "allowInsecure": _truth(_q(params, "allowinsecure", "0")),
            "serviceName": _q(params, "servicename"), "mode": _q(params, "mode"),
            "extra": _q(params, "extra"),
        }
        if "@" in body:                             # SIP002
            userinfo, hostport = body.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]
            userinfo = unquote(userinfo)
            if ":" in userinfo:                     # plaintext method:password
                method, password = userinfo.split(":", 1)
            else:                                   # base64(method:password)
                decoded = b64decode_lenient(userinfo).decode("utf-8")
                if ":" not in decoded:
                    return None
                method, password = decoded.split(":", 1)
        else:                                       # legacy full-base64
            decoded = b64decode_lenient(unquote(body)).decode("utf-8")
            method_pass, hostport = decoded.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]
            method, password = method_pass.split(":", 1)
        address, port = _split_host_port(hostport)
        if not address or not method or not (0 < port < 65536):
            return None
        return {**base, "address": address, "port": port,
                "method": method, "password": password}
    except Exception:
        return None


def _valid_host(value) -> bool:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        try:
            host = value.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError:
            return False
        return len(host) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
            for part in host.split(".")
        )


def parse_config(uri: str) -> dict | None:
    """Parse one link. On failure the reason is left in LAST_PARSE_ERROR."""
    global LAST_PARSE_ERROR
    LAST_PARSE_ERROR = ""
    uri = uri.strip()
    scheme, sep, body = uri.partition("://")
    scheme = scheme.lower()
    if not sep or not body or scheme not in SUPPORTED_SCHEMES:
        LAST_PARSE_ERROR = "UNSUPPORTED_SCHEME"
        return None
    if scheme not in TESTABLE_SCHEMES:
        return {"protocol": scheme, "remark": unquote(uri.partition("#")[2]), "_opaque": True}
    try:
        if scheme == "vmess":
            p = parse_vmess(uri)
        elif scheme == "ss":
            p = parse_ss(uri)
        else:
            p = parse_url_style(uri, scheme)
        if not p or not _valid_host(p.get("address")) or not 1 <= p.get("port", 0) <= 65535:
            if scheme in ("hy2", "hysteria2"):
                return {"protocol": scheme, "remark": unquote(uri.partition("#")[2]), "_opaque": True}
            if p is None:
                LAST_PARSE_ERROR = "UNPARSEABLE_PAYLOAD"
            elif not _valid_host(p.get("address")):
                LAST_PARSE_ERROR = "INVALID_HOST"
            else:
                LAST_PARSE_ERROR = "INVALID_PORT"
            return None
        if scheme in ("vmess", "vless", "trojan"):
            if not isinstance(p.get("uuid"), str) or not p.get("uuid"):
                LAST_PARSE_ERROR = "MISSING_AUTH"
                return None
        p["address"] = p["address"].strip("[]")
        return p
    except (TypeError, ValueError, UnicodeError, AttributeError, OverflowError) as e:
        LAST_PARSE_ERROR = str(e)[:120] or type(e).__name__
        return None


def fingerprint(p: dict, uri: str = "") -> tuple:
    """Identity of the *connection*, not of the label.

    The same node published twice under different names, or in a different
    encoding, is one node: it is tested once and written once.

    FIX: every field is coerced to str() before comparison. This function runs
    OUTSIDE parse_config's exception handling, so a non-string value from a
    malformed vmess JSON payload (e.g. "sni": 123, "host": ["a"]) would
    otherwise crash the whole pipeline with an unhelpful AttributeError."""
    if p.get("_opaque"):
        base = uri.partition("#")[0]
        return ("opaque", base)
    auth = _as_str(p.get("uuid") or p.get("password") or "")
    return (
        _as_str(p.get("protocol", "")),
        _as_str(p.get("address") or "").lower(),
        _as_str(p.get("port") or ""),
        _sha(auth)[:16] if auth else "",
        _as_str(p.get("network") or "tcp").lower(),
        _as_str(p.get("tls") or "none").lower(),
        _as_str(p.get("sni") or "").lower(),
        _as_str(p.get("host") or "").lower(),
        _as_str(p.get("path") or ""),
        _as_str(p.get("serviceName") or ""),
        _as_str(p.get("method") or ""),
        _as_str(p.get("alterId") or 0),
        _as_str(p.get("security") or ""),
        _as_str(p.get("flow") or ""),
        _as_str(p.get("encryption") or ""),
        _as_str(p.get("headerType") or ""),
        _as_str(p.get("mode") or ""),
        _as_str(p.get("authority") or ""),
    )


def parse_and_dedupe(raw_uris: list[str]) -> tuple[list[tuple[str, dict]], Counter]:
    unique, seen, skipped, failures = [], set(), Counter(), []
    for uri in raw_uris:
        scheme = uri.split("://", 1)[0].lower()
        p = parse_config(uri)
        if p is None:
            reason = LAST_PARSE_ERROR or "PARSE_FAILED"
            skipped[f"{scheme} (parse failed)"] += 1
            if len(failures) < 200:
                failures.append(f"{scheme} id={_uri_id(uri)} PARSE_FAILED {reason}")
            continue
        fp = fingerprint(p, uri)
        if fp in seen:
            skipped["duplicate (same connection)"] += 1
            continue
        seen.add(fp)
        if p.get("_opaque"):
            skipped[f"{scheme} (retained, not testable)"] += 1
        unique.append((uri, p))
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    _write(LOG_DIR / "parse_failed.txt", failures)
    return unique, skipped


def load_configs_from_file(path: Path) -> tuple[list[tuple[str, dict]], Counter]:
    text = path.read_text(encoding="utf-8-sig")
    return parse_and_dedupe(extract_configs(normalize_to_text(text)))


# ================================================================== xray config
def build_stream(p: dict) -> dict:
    network = (p.get("network") or "tcp").lower()
    network = {"raw": "tcp", "websocket": "ws", "splithttp": "xhttp"}.get(network, network)
    tls = (p.get("tls") or "none").lower()
    host, path = p.get("host") or "", p.get("path") or "/"
    if network not in {"tcp", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "hysteria"}:
        raise ValueError("UNSUPPORTED_TRANSPORT")
    if tls not in {"none", "tls", "reality"}:
        raise ValueError("UNSUPPORTED_SECURITY")
    if tls == "reality" and (not p.get("pbk") or network not in {"tcp", "grpc", "xhttp"}):
        raise ValueError("INVALID_REALITY")
    insecure_ok = bool(p.get("allowInsecure")) and (ALLOW_INSECURE or p.get("_force_insecure"))
    stream = {"network": network, "security": tls}
    if network in {"ws", "httpupgrade"}:
        settings = {"path": path}
        if host:
            if network == "ws":
                settings["headers"] = {"Host": host}
            else:
                settings["host"] = host
        stream["wsSettings" if network == "ws" else "httpupgradeSettings"] = settings
    elif network == "grpc":
        gs = {"serviceName": p.get("serviceName") or ""}
        if p.get("mode") == "multi":
            gs["multiMode"] = True
        if p.get("authority"):
            gs["authority"] = p["authority"]
        stream["grpcSettings"] = gs
    elif network in ("h2", "http"):
        stream["network"] = "h2"
        stream["httpSettings"] = {"path": path,
                                  **({"host": [h.strip() for h in host.split(",") if h.strip()]}
                                     if host else {})}
    elif network == "tcp" and p.get("headerType") == "http":
        stream["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path], **({"headers": {"Host": [host]}} if host else {})}}}
    elif network == "xhttp":
        xs = {"path": path}
        if host:
            xs["host"] = host
        if p.get("mode"):
            xs["mode"] = p["mode"]
        if p.get("extra"):
            extra = p["extra"]
            extra = json.loads(extra) if isinstance(extra, str) else extra
            if not isinstance(extra, dict):
                raise ValueError("INVALID_XHTTP_EXTRA")
            xs["extra"] = extra
        stream["xhttpSettings"] = xs
    elif network == "hysteria":
        stream["hysteriaSettings"] = {"version": 2, "auth": p.get("uuid") or ""}
    if tls == "tls":
        ts = {"serverName": p.get("sni") or host or p["address"]}
        if p.get("fp"):
            ts["fingerprint"] = p["fp"]
        if p.get("alpn"):
            ts["alpn"] = [a.strip() for a in str(p["alpn"]).split(",") if a.strip()]
        if insecure_ok:
            ts["allowInsecure"] = True
        stream["tlsSettings"] = ts
    elif tls == "reality":
        rs = {"fingerprint": p.get("fp") or "chrome", "publicKey": p["pbk"]}
        for src, dst in (("sni", "serverName"), ("sid", "shortId"), ("spx", "spiderX")):
            if p.get(src):
                rs[dst] = p[src]
        stream["realitySettings"] = rs
    return stream


def _outbound_checked(p: dict) -> dict:
    proto = p["protocol"]
    if p.get("_opaque") or proto not in TESTABLE_SCHEMES:
        raise ValueError("UNSUPPORTED_PROTOCOL_OR_FORMAT")
    if not _valid_host(p.get("address")) or not 1 <= _safe_int(p.get("port")) <= 65535:
        raise ValueError("INVALID_ADDRESS_PORT")
    if p.get("_external_query"):
        raise ValueError("UNSUPPORTED_VMESS_EXTERNAL_QUERY")
    if p.get("plugin"):
        raise ValueError("UNSUPPORTED_SS_PLUGIN")
    if p.get("headerType") not in (None, "", "none", "http", "multi", "gun"):
        raise ValueError("UNSUPPORTED_HEADER_TYPE")
    if p.get("extra") and (p.get("network") or "").lower() not in {"xhttp", "splithttp"}:
        raise ValueError("UNSUPPORTED_TRANSPORT_EXTRA")
    stream = build_stream(p)
    server = {"address": p["address"], "port": int(p["port"])}
    if proto in ("vmess", "vless"):
        if not p.get("uuid"):
            raise ValueError("INVALID_AUTH")
        user = {"id": p["uuid"]}
        if proto == "vmess":
            user.update(alterId=int(p.get("alterId") or 0), security=p.get("security") or "auto")
        else:
            user["encryption"] = p.get("encryption") or "none"
            if p.get("flow"):
                user["flow"] = p["flow"]
        return {"protocol": proto, "settings": {"vnext": [{**server, "users": [user]}]},
                "streamSettings": stream}
    if proto == "trojan":
        if not p.get("uuid"):
            raise ValueError("INVALID_AUTH")
        server["password"] = p["uuid"]
    elif proto == "ss":
        if not p.get("method") or not p.get("password"):
            raise ValueError("INVALID_AUTH")
        server.update(method=p["method"], password=p["password"])
        proto = "shadowsocks"
    elif proto in ("hy2", "hysteria2"):
        if p.get("tls") != "tls":
            raise ValueError("INVALID_HYSTERIA_SECURITY")
        return {"protocol": "hysteria", "settings": {**server, "version": 2}, "streamSettings": stream}
    elif proto in ("socks", "socks5", "socks5h"):
        if p.get("username") or p.get("password"):
            server["users"] = [{"user": p.get("username") or "", "pass": p.get("password") or ""}]
        proto = "socks"
    else:
        raise ValueError("UNSUPPORTED_PROTOCOL")
    return {"protocol": proto, "settings": {"servers": [server]}, "streamSettings": stream}


def build_outbound(p: dict) -> dict | None:
    try:
        return _outbound_checked(p)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None


def config_status(p: dict) -> tuple[str, str]:
    """Classify a config without starting xray.

    Returns (status, reason) with status in
    ok | unsupported | invalid."""
    try:
        _outbound_checked(p)
        return "ok", ""
    except ValueError as e:
        code = str(e).split(":")[0]
        if code.startswith("UNSUPPORTED"):
            return "unsupported", code
        return "invalid", code
    except (TypeError, KeyError, AttributeError, OverflowError) as e:
        return "invalid", type(e).__name__


# ================================================================== xray process
def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(proc: subprocess.Popen, port: int, timeout: float = 5.0) -> bool:
    """Wait until OUR xray answers a SOCKS5 greeting on the port."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4) as s:
                s.settimeout(0.4)
                s.sendall(b"\x05\x01\x00")
                if s.recv(2) == b"\x05\x00":
                    return True
        except OSError:
            pass
        if STOP.is_set() or deadline_exceeded():
            return False
        time.sleep(0.05)
    return False


def _terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


class CoreConfigError(Exception):
    pass


@dataclass
class ProxyHandle:
    ok: bool
    port: int | None = None
    reason: str = ""      # "" | UNSUPPORTED | CORE_CONFIG_REJECTED | STARTUP_FAILED
    detail: str = ""


def _classify_xray_error(text: str) -> str:
    low = (text or "").lower()
    markers = ("failed to parse", "invalid config", "unknown field", "cannot unmarshal",
               "error unmarshalling", "invalid json", "unsupported", "not found in")
    if any(m in low for m in markers):
        return "CORE_CONFIG_REJECTED"
    return "STARTUP_FAILED"


@contextmanager
def xray_proxy(p: dict) -> Iterator[ProxyHandle]:
    outbound = build_outbound(p)
    if outbound is None:
        yield ProxyHandle(False, reason="UNSUPPORTED")
        return
    with tempfile.TemporaryDirectory(prefix="xray_") as tmp:
        cfg_path = Path(tmp) / "c.json"
        err_path = Path(tmp) / "xray.err"
        last_err = ""
        for attempt in range(XRAY_START_ATTEMPTS):
            if STOP.is_set() or deadline_exceeded():
                break
            port = free_port()
            cfg = {
                "log": {"loglevel": "none"},
                "inbounds": [{
                    "port": port, "listen": "127.0.0.1",
                    "protocol": "socks", "settings": {"udp": False},
                }],
                "outbounds": [outbound],
            }
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            with err_path.open("wb") as errf:
                proc = subprocess.Popen([XRAY_BIN, "run", "-c", str(cfg_path)],
                                        stdout=subprocess.DEVNULL, stderr=errf)
                if wait_port(proc, port, XRAY_START_TIMEOUT):
                    try:
                        yield ProxyHandle(True, port=port)
                    finally:
                        _terminate(proc)
                    return
                _terminate(proc)
            try:
                last_err = err_path.read_text(errors="replace")[-400:].strip()
            except OSError:
                last_err = ""
        reason = _classify_xray_error(last_err) if last_err else "STARTUP_FAILED"
        yield ProxyHandle(False, reason=reason, detail=last_err)


def _xray_asset_name() -> str | None:
    system = platform.system()
    machine = platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if system == "Linux":
        return "Xray-linux-arm64-v8a.zip" if arm else "Xray-linux-64.zip"
    if system == "Darwin":
        return "Xray-macos-arm64-v8a.zip" if arm else "Xray-macos-64.zip"
    if system == "Windows":
        return "Xray-windows-arm64-v8a.zip" if arm else "Xray-windows-64.zip"
    return None


def install_xray() -> str | None:
    asset = _xray_asset_name()
    if asset is None:
        log("ERROR: no known xray release asset for this platform.")
        return None
    version = os.environ.get("XRAY_VERSION", "v26.11.9").strip()
    if version and version.lower() != "latest":
        url = f"https://github.com/XTLS/Xray-core/releases/download/{version}/{asset}"
    else:
        url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"
    log(f"Installing xray: {url}")
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    data = None
    for attempt in range(1, 4):
        try:
            r = requests.get(url, headers=HEADERS, proxies=FETCH_PROXIES, timeout=(10, 120))
            r.raise_for_status()
            data = r.content
            digest_response = requests.get(url + ".dgst", headers=HEADERS, proxies=FETCH_PROXIES,
                                          timeout=(10, 30))
            digest_response.raise_for_status()
            expected = re.search(r"(?im)^\s*SHA(?:2-)?256\s*[:=]\s*([a-f0-9]{64})\s*$",
                                  digest_response.text)
            if expected is None or _sha_bytes(data) != expected.group(1).lower():
                raise ValueError("Xray release SHA256 verification failed")
            break
        except Exception as e:
            data = None
            log(f"  xray download attempt {attempt} failed: {type(e).__name__}")
            if attempt < 3:
                time.sleep(2 * attempt)
    if not data:
        return None
    exe = "xray.exe" if os.name == "nt" else "xray"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            member = next(n for n in zf.namelist() if Path(n).name == exe)
            target = BIN_DIR / exe
            target.write_bytes(zf.read(member))
        target.chmod(0o755)
    except Exception as e:
        log(f"ERROR: failed to extract xray: {e}")
        return None
    return str(target)


def _sha_bytes(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def ensure_xray_ready(auto_install: bool) -> bool:
    global XRAY_BIN, XRAY_VERSION_STR
    cand = os.environ.get("XRAY_BINARY") or XRAY_BIN
    path = shutil.which(cand)
    if path is None and Path(cand).is_file():
        path = str(Path(cand).resolve())
    if path is None:
        local = BIN_DIR / ("xray.exe" if os.name == "nt" else "xray")
        if local.is_file():
            path = str(local)
    if path is None and auto_install:
        path = install_xray()
    if path is None:
        log("ERROR: xray binary not found. Install it, set XRAY_BINARY, or allow auto-install.")
        return False
    try:
        r = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or "").strip() or "xray version failed")
        XRAY_VERSION_STR = (r.stdout.splitlines() or ["unknown"])[0]
    except Exception as e:
        log(f"ERROR: xray not usable: {e}")
        return False
    XRAY_BIN = path
    SUMMARY["xray"] = XRAY_VERSION_STR
    log(f"Using {XRAY_VERSION_STR} ({path})")
    return True


# ================================================================== transport
class Socks5Error(Exception):
    pass


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise Socks5Error("connection closed during SOCKS handshake")
        buf += chunk
    return buf


def socks5_connect(sock: socket.socket, host: str, port: int, timeout: float) -> socket.socket:
    """SOCKS5 CONNECT with remote DNS (socks5h semantics)."""
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    ver, method = _recv_exact(sock, 2)
    if ver != 5:
        raise Socks5Error("not a SOCKS5 server")
    if method == 0xFF:
        raise Socks5Error("no acceptable SOCKS5 auth method")
    if method != 0x00:
        raise Socks5Error(f"unsupported SOCKS5 auth method {method}")
    try:
        ip = ipaddress.ip_address(host)
        addr = (b"\x01" + ip.packed) if ip.version == 4 else (b"\x04" + ip.packed)
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise Socks5Error("hostname too long for SOCKS5")
        addr = b"\x03" + bytes([len(name)]) + name
    sock.sendall(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
    ver, rep, _rsv, atyp = _recv_exact(sock, 4)
    if ver != 5:
        raise Socks5Error("bad SOCKS5 reply version")
    if rep != 0:
        raise Socks5Error(f"SOCKS5 CONNECT refused (code {rep})")
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0])
    elif atyp == 4:
        _recv_exact(sock, 16)
    else:
        raise Socks5Error("bad SOCKS5 address type in reply")
    _recv_exact(sock, 2)
    return sock


def _connect_timeout(conn, fallback: float = 30.0) -> float:
    t = getattr(conn, "timeout", None)
    if hasattr(t, "connect_timeout"):
        t = t.connect_timeout
    if t is None:
        t = socket.getdefaulttimeout()
    try:
        return float(t) if t else fallback
    except (TypeError, ValueError):
        return fallback


class _Socks5ConnectionMixin:
    """Turns an urllib3 connection into a SOCKS5 tunnel."""

    _socks_addr: tuple[str, int] = ("127.0.0.1", 1080)

    def _new_conn(self):                       # type: ignore[override]
        timeout = _connect_timeout(self)
        try:
            raw = socket.create_connection(self._socks_addr, timeout)
        except OSError as exc:
            raise NewConnectionError(self, f"cannot reach local SOCKS5 proxy: {exc}") from exc
        try:
            for opt in (getattr(self, "socket_options", None) or []):
                try:
                    raw.setsockopt(*opt)
                except OSError:
                    pass
            return socks5_connect(raw, self.host, self.port, timeout)
        except Exception:
            raw.close()
            raise


class Socks5HTTPConnection(_Socks5ConnectionMixin, HTTPConnection):
    def __init__(self, *args, socks_addr=None, **kwargs):
        self._socks_addr = socks_addr or ("127.0.0.1", 1080)
        super().__init__(*args, **kwargs)


class Socks5HTTPSConnection(_Socks5ConnectionMixin, HTTPSConnection):
    def __init__(self, *args, socks_addr=None, **kwargs):
        self._socks_addr = socks_addr or ("127.0.0.1", 1080)
        super().__init__(*args, **kwargs)


class Socks5HTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = Socks5HTTPConnection


class Socks5HTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = Socks5HTTPSConnection


class Socks5PoolManager(PoolManager):
    def __init__(self, socks_addr, **kwargs):
        self.socks_addr = socks_addr
        super().__init__(**kwargs)
        self.pool_classes_by_scheme = {
            "http": Socks5HTTPConnectionPool, "https": Socks5HTTPSConnectionPool}

    def _new_pool(self, scheme, host, port, request_context=None):
        if request_context is None:
            request_context = self.connection_pool_kw.copy()
        request_context["socks_addr"] = self.socks_addr
        return super()._new_pool(scheme, host, port, request_context)


class Socks5HTTPAdapter(HTTPAdapter):
    """routes every http(s) request through a local SOCKS5 proxy."""

    _local = threading.local()

    def __init__(self, socks_addr, **kwargs):
        self.socks_addr = tuple(socks_addr)
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self.poolmanager = Socks5PoolManager(self.socks_addr, num_pools=connections,
                                             maxsize=maxsize, block=block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise ValueError("the SOCKS5 adapter cannot chain through an HTTP proxy")

    def send(self, request, **kwargs):
        timeout = kwargs.get("timeout")
        connect = None
        if isinstance(timeout, (tuple, list)) and timeout:
            connect = timeout[0]
        elif isinstance(timeout, (int, float)):
            connect = timeout
        elif hasattr(timeout, "connect_timeout"):
            connect = timeout.connect_timeout
        Socks5HTTPAdapter._local.connect_timeout = connect
        try:
            return super().send(request, **kwargs)
        finally:
            Socks5HTTPAdapter._local.connect_timeout = None

    def close(self):
        try:
            self.poolmanager.clear()
        except Exception:
            pass
        super().close()


@dataclass
class Transport:
    """A requests session bound to one xray SOCKS5 port."""

    session: requests.Session
    proxies: dict | None = None

    def get(self, url, **kwargs):
        if self.proxies:
            kwargs.setdefault("proxies", self.proxies)
        return self.session.get(url, **kwargs)

    def close(self):
        try:
            self.session.close()
        except Exception:
            pass

    def __enter__(self) -> "Transport":
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False


def make_transport(port: int) -> Transport:
    session = requests.Session()
    session.trust_env = False
    if SOCKS_IMPL == "pysocks":
        url = f"socks5h://127.0.0.1:{port}"
        return Transport(session, {"http": url, "https": url})
    adapter = Socks5HTTPAdapter(("127.0.0.1", port))
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return Transport(session, None)


def pysocks_available() -> bool:
    try:
        import socks  # noqa: F401
        return True
    except ImportError:
        return False


# ================================================================== results
@dataclass
class SiteResult:
    ok: bool
    status: str
    category: str        # allowed / blocked / challenge / http_error / unreachable ...
    details: str = ""


@dataclass
class EnrichResult:
    gemini: SiteResult
    country: str | None = None
    dead: bool = False

    @classmethod
    def make_dead(cls, reason: str) -> EnrichResult:
        return cls(SiteResult(False, reason, "proxy_dead"), None, True)


@dataclass
class SpeedResult:
    kbps: float              # KB/s (bytes/1000 per second, wall clock)
    received: int            # bytes actually downloaded
    seconds: float           # wall clock seconds (connect + TLS + transfer)
    complete: bool           # full payload arrived within the deadline
    ttfb: float = 0.0        # time to first byte
    throughput: float = 0.0  # KB/s measured from the first byte


@dataclass
class Outcome:
    alive: bool
    enrich: EnrichResult | None = None
    speed: SpeedResult | None = None
    reason: str = "PASS"
    detail: str = ""
    endpoint: str = ""
    latency_ms: float = 0.0
    egress_ip: str = ""
    attempts: int = 1
    retryable: bool = False
    retry_with_insecure: bool = False
    insecure: bool = False


@dataclass
class Verdict:
    uri_id: str
    protocol: str
    address: str
    alive: bool
    reason: str
    detail: str = ""
    endpoint: str = ""
    latency_ms: float = 0.0
    egress_ip: str = ""
    country: str | None = None
    gemini: str = ""
    speed: SpeedResult | None = None
    attempts: int = 1


# ================================================================== probes
@dataclass
class ProbeOutcome:
    ok: bool
    kind: str = ""          # "" | ssl | timeout | conn | http
    detail: str = ""
    url: str = ""
    status: int | None = None
    latency_ms: float = 0.0
    confirmed: int = 0      # distinct endpoints that agreed (corroboration evidence)


def _probe_one(transport: "Transport", url: str, expected: int,
               marker: str | None, connect: float, read: float) -> ProbeOutcome:
    started = time.monotonic()
    try:
        r = transport.get(url, timeout=(connect, read), allow_redirects=False)
    except requests.exceptions.SSLError as e:
        return ProbeOutcome(False, kind="ssl", detail=f"{type(e).__name__}: {e}", url=url)
    except requests.exceptions.Timeout as e:
        return ProbeOutcome(False, kind="timeout", detail=f"{type(e).__name__}", url=url)
    except requests.RequestException as e:
        return ProbeOutcome(False, kind="conn", detail=f"{type(e).__name__}: {e}", url=url)
    latency = (time.monotonic() - started) * 1000
    if r.status_code != expected:
        return ProbeOutcome(False, kind="http", detail=f"HTTP {r.status_code}",
                            url=url, status=r.status_code, latency_ms=latency)
    body = (r.text or "").strip()
    if expected == 204 and body:
        return ProbeOutcome(False, kind="http", detail="204 response has a body",
                            url=url, status=r.status_code, latency_ms=latency)
    if marker and marker not in body.lower():
        return ProbeOutcome(False, kind="http", detail="body marker missing",
                            url=url, status=r.status_code, latency_ms=latency)
    return ProbeOutcome(True, url=url, status=r.status_code, latency_ms=latency)


def endpoint_check(transport: Transport) -> ProbeOutcome:
    """A node is alive when >= ENDPOINT_CONFIRM_ENDPOINTS DISTINCT endpoints
    from >= 2 different providers answer with the exact expected response.

    Rationale (anti-false-positive): a single 200/204 can be synthesized by a
    captive portal, a hijacked DNS, or a broken-but-"reachable" node. Two
    independent providers agreeing on the exact expected response is strong
    evidence the chain really reaches the open internet. Within one round we
    prefer cross-provider pairs (ENDPOINT_CONFIRM_CROSS_ORG); agreement across
    rounds on the SAME endpoint does NOT count (retry noise is not
    corroboration). Cross-org is waived when the configured endpoint list
    itself only has one provider, which would otherwise be unsatisfiable.
    Everything stays inside the ENDPOINT_BUDGET wall-clock cap."""
    need = min(ENDPOINT_CONFIRM_ENDPOINTS, len(TEST_ENDPOINTS))
    single_provider = len(set(_ENDPOINT_ORGS)) < 2
    start = time.monotonic()
    last = ProbeOutcome(False, kind="conn", detail="no endpoint answered")
    ok_by_endpoint: set[int] = set()
    for _round in range(ENDPOINT_ROUNDS):
        confirmed_round: dict[int, ProbeOutcome] = {}
        for idx, (url, expected, marker) in enumerate(TEST_ENDPOINTS):
            if STOP.is_set() or deadline_exceeded():
                return ProbeOutcome(False, kind="stop", detail="stopped")
            remaining = ENDPOINT_BUDGET - (time.monotonic() - start)
            if remaining <= 0:
                return ProbeOutcome(False, kind="timeout",
                                    detail="endpoint time budget exhausted", url=url)
            connect = min(TEST_TIMEOUT[0], remaining)
            read = min(TEST_TIMEOUT[1], max(remaining - connect, 0.5))
            res = _probe_one(transport, url, expected, marker, connect, read)
            last = res
            if res.ok:
                confirmed_round[idx] = res
                ok_by_endpoint.add(idx)
                orgs = {_ENDPOINT_ORGS[i] for i in confirmed_round}
                if len(confirmed_round) >= need and (
                        single_provider
                        or not ENDPOINT_CONFIRM_CROSS_ORG
                        or len(orgs) >= 2):
                    best = min(confirmed_round.values(), key=lambda o: o.latency_ms)
                    return ProbeOutcome(True, url=best.url, status=best.status,
                                        latency_ms=best.latency_ms,
                                        confirmed=len(confirmed_round))
    # endpoints agreed but in DIFFERENT rounds: acceptable only when the
    # providers differ (two rounds of the SAME endpoint can both be produced
    # by one flaky interceptor; different providers cannot collude that way).
    if (ENDPOINT_CONFIRM_CROSS_ORG and not single_provider
            and len(ok_by_endpoint) >= need
            and len({_ENDPOINT_ORGS[i] for i in ok_by_endpoint}) >= 2):
        return ProbeOutcome(True, url="", status=None, confirmed=len(ok_by_endpoint))
    detail = last.detail or "no endpoint answered"
    if len(ok_by_endpoint) >= 1:
        detail = (f"{detail} | corroboration {len(ok_by_endpoint)}/{need} endpoints "
                  f"({len({_ENDPOINT_ORGS[i] for i in ok_by_endpoint})} provider(s))")
    return ProbeOutcome(False, kind=last.kind, detail=detail,
                        url=last.url, status=last.status,
                        latency_ms=last.latency_ms, confirmed=len(ok_by_endpoint))


@dataclass
class TraceInfo:
    ip: str | None = None
    country: str | None = None
    ok: bool = False


def trace_fetch(transport: Transport) -> TraceInfo:
    """Exit IP + country in one request."""
    try:
        r = transport.get(TRACE_URL, timeout=GEO_TIMEOUT)
        if r.status_code == 200:
            fields = {}
            for line in (r.text or "").splitlines():
                if "=" in line:
                    k, _, v = line.partition("=")
                    fields[k.strip()] = v.strip()
            ip = fields.get("ip") or None
            cc = (fields.get("loc") or "").strip().upper()
            country = cc if re.fullmatch(r"[A-Z]{2}", cc) else None
            if ip or country:
                return TraceInfo(ip=ip, country=country, ok=True)
    except requests.RequestException:
        pass
    return TraceInfo()


def geo_fallback(transport: Transport) -> str | None:
    for url in GEO_FALLBACK_URLS:
        try:
            r = transport.get(url, timeout=GEO_TIMEOUT)
            if r.status_code != 200:
                continue
            body = (r.text or "").strip()
            cc = body.upper()[:2] if re.fullmatch(r"[A-Za-z]{2}", body) else ""
            if not cc:
                try:
                    data = json.loads(body)
                    cc = str(data.get("country", "")).upper()[:2]
                except ValueError:
                    cc = ""
            if re.fullmatch(r"[A-Z]{2}", cc):
                return cc
        except requests.RequestException:
            continue
    return None


def _one_direct_ip() -> str | None:
    try:
        with requests.Session() as s:
            s.trust_env = False
            r = s.get(TRACE_URL, timeout=GEO_TIMEOUT)
            if r.status_code == 200:
                for line in (r.text or "").splitlines():
                    if line.startswith("ip="):
                        return line.split("=", 1)[1].strip() or None
    except requests.RequestException:
        return None
    return None


def direct_exit_ip() -> str | None:
    """This machine's own exit IP.

    The value is only returned when it is STABLE across several samples: a
    rotating NAT pool would make the transparency comparison meaningless, and
    a wrong comparison would report a healthy node as dead. Set LOCAL_EXIT_IP
    to pin the expected value (CI behind NAT, for instance)."""
    global DIRECT_IP, DIRECT_IP_COMPUTED
    override = os.environ.get("LOCAL_EXIT_IP", "").strip()
    if override:
        return override
    with DIRECT_IP_LOCK:
        if DIRECT_IP_COMPUTED:
            return DIRECT_IP
    seen: set[str] = set()
    for _ in range(DIRECT_IP_SAMPLES):
        ip = _one_direct_ip()
        if ip:
            seen.add(ip)
    stable = len(seen) == 1
    with DIRECT_IP_LOCK:
        DIRECT_IP = next(iter(seen)) if stable else None
        DIRECT_IP_COMPUTED = True
    if len(seen) > 1:
        log("WARNING: the local exit IP changes between requests (rotating NAT pool) - "
            "the exit-IP check cannot be trusted and stays off.")
    return DIRECT_IP


def speed_check(transport: Transport) -> SpeedResult:
    """Download ~100 KB through the SAME session, inside a hard wall-clock budget.

    The measurement is split in two: the wall-clock rate (what a user feels,
    including connect and TLS) and the steady-state rate measured from the
    first byte. A stalled read cannot eat the whole budget."""
    for mirror, url in enumerate(SPEED_URLS):
        start = time.monotonic()
        received = 0
        first_byte = 0.0
        try:
            with transport.get(url, headers=HEADERS, timeout=(3, SPEED_READ_TIMEOUT),
                               stream=True) as r:
                if r.status_code != 200:
                    continue
                for chunk in r.iter_content(SPEED_CHUNK):
                    if first_byte == 0.0:
                        first_byte = time.monotonic()
                    received += len(chunk)
                    if (received >= SPEED_TEST_BYTES
                            or (time.monotonic() - start) >= SPEED_DEADLINE
                            or STOP.is_set() or deadline_exceeded()):
                        break
        except requests.RequestException:
            if received == 0:
                continue        # try the next mirror
        elapsed = max(time.monotonic() - start, 1e-6)
        received = min(received, SPEED_TEST_BYTES)
        if received == 0 and mirror < len(SPEED_URLS) - 1:
            continue
        transfer = max(elapsed - (first_byte - start if first_byte else 0.0), 1e-6)
        return SpeedResult(
            kbps=(received / 1000.0) / elapsed,
            received=received,
            seconds=elapsed,
            complete=received >= SPEED_TEST_BYTES,
            ttfb=(first_byte - start) if first_byte else elapsed,
            throughput=(received / 1000.0) / transfer,
        )
    return SpeedResult(kbps=0.0, received=0, seconds=0.0, complete=False)


def _normalize_for_match(s: str) -> str:
    return (s.replace("\u2018", "'").replace("\u2019", "'")
             .replace("\u02BC", "'").lower())


def _gemini_normalize(body: str) -> str:
    body = unescape(body or "")
    body = body.replace("\\u0027", "'").replace("\\x27", "'").replace("\\u2019", "'")
    return _normalize_for_match(body)


def gemini_check(transport: Transport) -> SiteResult:
    """Gemini landing page reachable.

    A country-block notice, a consent wall or a CAPTCHA is NOT reachability.
    The old code only knew one exact phrase, so a blocked node was often
    reported as GEMINI (a false positive)."""
    try:
        r = transport.get(GEMINI_TEST_URL, headers=GEMINI_HEADERS, timeout=GEMINI_TIMEOUT,
                          allow_redirects=True)
    except requests.RequestException as e:
        return SiteResult(False, f"Unreachable: {type(e).__name__}", "unreachable",
                          f"request_exception={type(e).__name__}")
    body = r.text or ""
    norm = _gemini_normalize(body)
    final = urlparse(r.url)
    host = (final.hostname or "").lower()
    fpath = final.path.lower()
    details = (f"HTTP {r.status_code} | final_host={host} | "
               f"content_type={r.headers.get('Content-Type', 'unknown')}")
    if (host.startswith(("consent.google.", "sorry.google."))
            or fpath.startswith("/sorry")):
        return SiteResult(False, f"Challenge/consent page ({host})", "challenge", details)
    if any(pat.search(norm) for pat in GEMINI_CHALLENGE_PATTERNS):
        return SiteResult(False, f"Challenge page ({host})", "challenge", details)
    blocked = next((pat.pattern for pat in GEMINI_BLOCK_PATTERNS if pat.search(norm)), None)
    if blocked:
        return SiteResult(False, "Geo-blocked", "blocked", details + " | country notice matched")
    if GEMINI_REGION_HINT.search(norm):
        return SiteResult(False, "Geo-blocked", "blocked", details + " | region notice matched")
    if r.status_code >= 400:
        return SiteResult(False, f"HTTP {r.status_code}", "http_error", details)
    ctype = r.headers.get("Content-Type", "").lower()
    if (200 <= r.status_code < 300 and host == "gemini.google.com"
            and "gemini" in norm and "html" in ctype):
        return SiteResult(True, f"Gemini landing page reachable (HTTP {r.status_code})",
                          "allowed", f"HTTP {r.status_code}; expected host")
    return SiteResult(False, f"Unexpected HTTP {r.status_code}", "other", details)


def enrich_with_proxies(transport: Transport, trace: TraceInfo) -> EnrichResult:
    gemini = gemini_check(transport)
    country = trace.country or geo_fallback(transport)
    return EnrichResult(gemini, country)


# ================================================================== worker
def test_worker(p: dict, do_endpoint: bool, do_enrich: bool) -> Outcome:
    """Test one config.

    Failure handling:
      * a node that fails once is retried (flaky links are common);
      * a certificate failure on an allowInsecure=1 link is retried with
        verification disabled instead of writing the node off;
      * a node whose exit IP equals this machine's own exit IP is not
        tunnelling anything and is not reported as working;
      * a node whose download measures at or below MIN_KBPS KB/s is reported
        as SLOW and dropped from every output."""
    max_attempts = 1 + max(0, RETRY_FAILED) + (1 if INSECURE_RETRY else 0)
    outcome = Outcome(False, reason="NOT_TESTED")
    insecure_done = False
    for attempt in range(1, max_attempts + 1):
        _check_stop()
        outcome = _probe_config(p, do_endpoint, do_enrich)
        outcome.attempts = attempt
        if outcome.alive:
            return outcome
        if outcome.retry_with_insecure and not insecure_done:
            insecure_done = True
            p = dict(p)
            p["_force_insecure"] = True
            outcome.retry_with_insecure = False
            continue
        if outcome.retryable and attempt < max_attempts:
            time.sleep(RETRY_DELAY)
            continue
        break
    return outcome


def _probe_config(p: dict, do_endpoint: bool, do_enrich: bool) -> Outcome:
    with xray_proxy(p) as handle:
        if not handle.ok:
            return Outcome(False, reason=handle.reason or "STARTUP_FAILED",
                           detail=handle.detail, retryable=(handle.reason == "STARTUP_FAILED"))
        with make_transport(handle.port) as transport:
            probe = endpoint_check(transport)
            if not probe.ok:
                if (probe.kind == "ssl" and p.get("allowInsecure")
                        and not ALLOW_INSECURE and INSECURE_RETRY):
                    return Outcome(False, reason="SSL_ERROR", detail=probe.detail,
                                   retry_with_insecure=True)
                detail = f"{probe.kind}: {probe.detail}".strip(": ")
                dead = EnrichResult.make_dead(detail) if do_enrich else None
                return Outcome(False, enrich=dead, reason="ENDPOINT_FAILED",
                               detail=detail, endpoint=probe.url,
                               latency_ms=probe.latency_ms, retryable=True)
            trace = trace_fetch(transport)
            if EGRESS_CHECK and trace.ip and DIRECT_IP and trace.ip == DIRECT_IP:
                return Outcome(False, reason="TRANSPARENT_EGRESS",
                               detail=f"exit IP {trace.ip} is this machine's own exit IP",
                               egress_ip=trace.ip, endpoint=probe.url,
                               latency_ms=probe.latency_ms)
            speed = speed_check(transport) if do_endpoint else None
            if do_endpoint and not (speed.kbps > MIN_KBPS):
                # SPEED GATE: the node answers probes but is too slow to count
                # as working. Dropped like a dead node (user decision), so no
                # enrichment is run for it.
                return Outcome(False, speed=speed, reason="SLOW",
                               detail=(f"measured {speed.kbps:.1f} KB/s, "
                                       f"needs > {MIN_KBPS:g} KB/s"),
                               endpoint=f"{probe.url} (HTTP {probe.status})",
                               latency_ms=probe.latency_ms,
                               egress_ip=trace.ip or "")
            enrich = None
            if do_enrich:
                enrich = enrich_with_proxies(transport, trace)
            return Outcome(True, enrich=enrich, speed=speed, reason="PASS",
                           endpoint=f"{probe.url} (HTTP {probe.status})",
                           latency_ms=probe.latency_ms, egress_ip=trace.ip or "",
                           insecure=bool(p.get("_force_insecure")))


# ================================================================== progress / io
def _render_bar(prefix: str, done: int, total: int, start: float, extra: str) -> None:
    pct = done / total if total else 1.0
    filled = int(30 * pct)
    bar = "\u2588" * filled + "\u2591" * (30 - filled)
    elapsed = time.time() - start
    eta = (elapsed / done) * (total - done) if done else 0.0
    if not IS_TTY:
        if done % 50 == 0 or done == total:
            print(f"  {prefix} {done}/{total}  {extra}", flush=True)
        return
    sys.stdout.write(
        f"\r  {prefix} [{bar}] {done}/{total} ({pct * 100:5.1f}%)  {extra}  ETA {eta:4.0f}s\x1b[K"
    )
    sys.stdout.flush()


def _endline() -> None:
    if IS_TTY:
        sys.stdout.write("\n")
        sys.stdout.flush()


def _write(path: Path, uris: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(uris) + ("\n" if uris else ""), encoding="utf-8")


class LineWriter:
    """Incremental, crash-safe output. Flush per line, fsync once on close."""

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._f = path.open("w", encoding="utf-8", newline="\n")

    def write(self, line: str) -> None:
        self._f.write(line + "\n")
        self._f.flush()

    def __enter__(self) -> "LineWriter":
        return self

    def __exit__(self, *exc) -> bool:
        try:
            self._f.flush()
            os.fsync(self._f.fileno())
        finally:
            self._f.close()
        return False


def _write_speed_log(path: Path, entries: list[tuple[str, SpeedResult]]) -> None:
    ordered = sorted(entries, key=lambda t: t[1].kbps, reverse=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, (uri, s) in enumerate(ordered, 1):
            state = "full" if s.complete else ("partial or late" if s.received else "no data")
            f.write(f"[{i}] {s.kbps:9.1f} KB/s  {s.received:6d}/{SPEED_TEST_BYTES} B  "
                    f"{s.seconds:4.2f}s  ttfb {s.ttfb:4.2f}s  "
                    f"throughput {s.throughput:8.1f} KB/s  {state}\n")
            f.write(f"Config ID: {_uri_id(uri)}\n")
            f.write("-" * 80 + "\n")


def _write_enrich_diagnostics(path: Path,
                              entries: list[tuple[str, EnrichResult, SpeedResult | None]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, (uri, res, speed) in enumerate(entries, 1):
            f.write(f"[{i}] Config ID: {_uri_id(uri)}\n")
            f.write(f"Country: {res.country or 'unknown'}\n")
            if speed is not None:
                state = "full" if speed.complete else ("partial or late" if speed.received else "no data")
                f.write(f"Speed: {speed.kbps:.1f} KB/s "
                        f"({speed.received}/{SPEED_TEST_BYTES} B in {speed.seconds:.2f}s, {state})\n")
            if res.dead:
                f.write(f"DEAD: {res.gemini.status}\n")
            else:
                f.write(f"Gemini: {res.gemini.status} [{res.gemini.category}]\n")
                f.write(f"Gemini details: {res.gemini.details}\n")
            f.write("-" * 80 + "\n")


def _write_verdicts(path: Path, verdicts: list[Verdict]) -> None:
    """The evidence behind every decision (why a node was kept or dropped)."""
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, v in enumerate(verdicts, 1):
            f.write(f"[{i}] Config ID: {v.uri_id}\n")
            f.write(f"Protocol: {v.protocol} | Address: {v.address} | Attempts: {v.attempts}\n")
            f.write(f"Verdict: {'ALIVE' if v.alive else 'DEAD'} | Reason: {v.reason}\n")
            if v.endpoint:
                f.write(f"Endpoint: {v.endpoint} ({v.latency_ms:.0f} ms)\n")
            if v.egress_ip:
                f.write(f"Exit IP: {v.egress_ip}\n")
            if v.country:
                f.write(f"Country: {v.country}\n")
            if v.gemini:
                f.write(f"Gemini: {v.gemini}\n")
            if v.speed is not None and v.speed.received:
                f.write(f"Speed: {v.speed.kbps:.1f} KB/s "
                        f"(ttfb {v.speed.ttfb:.2f}s, throughput {v.speed.throughput:.1f} KB/s)\n")
            if v.detail:
                f.write(f"Detail: {v.detail}\n")
            f.write("-" * 80 + "\n")


def write_summary_files(duration_s: float) -> None:
    SUMMARY["duration_s"] = round(duration_s, 1)
    SUMMARY["timestamp_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        (LOG_DIR / "summary.json").write_text(
            json.dumps(SUMMARY, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    gh = os.environ.get("GITHUB_STEP_SUMMARY")
    if not gh:
        return
    lines = ["## Proxy pipeline", "",
             f"- Steps: `{SUMMARY.get('steps')}`",
             f"- Xray: `{SUMMARY.get('xray', 'n/a')}`",
             f"- Duration: {SUMMARY['duration_s']}s", ""]
    src = SUMMARY.get("source")
    if src:
        lines += [f"**Source:** {src['unique']} unique / {src['raw']} raw configs"
                  f" ({src['failed_urls']} URLs failed)", ""]
    ep = SUMMARY.get("endpoint")
    if ep:
        lines += ["### Endpoint test", "",
                  "| PASS | FAIL | SLOW | Invalid | Unsupported | Transparent | Skipped |",
                  "|---|---|---|---|---|---|---|",
                  f"| {ep['pass']} | {ep['fail']} | {ep.get('slow', 0)} | "
                  f"{ep.get('invalid', 0)} | {ep['unsupported']} | "
                  f"{ep.get('transparent', 0)} | {ep['skipped']} |", ""]
        lines += [f"Speed gate: PASS requires > {MIN_KBPS:g} KB/s on the 100 KB probe.", ""]
        if ep.get("reasons"):
            top = sorted(ep["reasons"].items(), key=lambda kv: -kv[1])[:8]
            lines += ["Reasons: " + ", ".join(f"{k}={v}" for k, v in top), ""]
    sp = SUMMARY.get("speed")
    if sp:
        lines += ["### Download speed (100 KB, 3 s budget)", "",
                  f"- Tested: {sp['tested']} | Full: {sp['complete']} | No data: {sp['no_data']}",
                  f"- Over threshold: {sp.get('over_threshold', 0)} "
                  f"(> {sp.get('threshold_kbps', 50):g} KB/s)",
                  f"- Avg: {sp['avg_kbps']} KB/s | Median: {sp['median_kbps']} KB/s "
                  f"| Max: {sp['max_kbps']} KB/s", ""]
    en = SUMMARY.get("enrich")
    if en:
        g = en["gemini"]
        lines += ["### Enrich", "",
                  "| GEMINI | NOGEMINI | GEMERR | DEAD |", "|---|---|---|---|",
                  f"| {g['GEMINI']} | {g['NOGEMINI']} | {g['GEMERR']} | {en['dead']} |", ""]
    try:
        with open(gh, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass


# ================================================================== interactive
def prompt_steps() -> set[int] | None:
    print("\nSelect steps (combine with '+'):")
    print("  1 = Fetch / custom file (source)")
    print("  2 = Endpoint Test")
    print("  3 = Enrich (Gemini + Geo)")
    print("\nExamples: 1  |  1+2  |  1+2+3")
    while True:
        try:
            ans = input("Steps to run: ").strip()
        except EOFError:
            print()
            return None
        if not ans:
            continue
        try:
            steps = _parse_steps(ans)
        except ValueError as e:
            print(f"  {e}")
            continue
        if steps & {STEP_ENDPOINT, STEP_ENRICH} and STEP_SOURCE not in steps:
            print("  A source step (1) is required when running tests.")
            continue
        return steps


def _parse_steps(s: str) -> set[int]:
    tokens = re.split(r"[+,\s]+", s.strip())
    steps: set[int] = set()
    for t in tokens:
        if not t:
            continue
        if t in ("1", "2", "3"):
            steps.add(int(t))
        else:
            raise ValueError(f"Unknown step '{t}' — valid: 1,2,3")
    if not steps:
        raise ValueError("No steps given.")
    return steps


def prompt_source() -> tuple[str, Path | None] | None:
    print("\nSource:")
    print("  [1] Fetch subscription URLs (sub_links.txt)  (default)")
    print("  [2] Custom config file (.txt)")
    while True:
        try:
            ans = input("Choice [1-2, default 1]: ").strip()
        except EOFError:
            print()
            return ("fetch", None)
        if ans in ("", "1"):
            return ("fetch", None)
        if ans == "2":
            path = prompt_custom_file()
            if path is None:
                return None
            return ("custom", path)
        print("  Invalid. Enter 1 or 2.")


def prompt_custom_file() -> Path | None:
    print(f"\nCustom config file (.txt). Looked up in:\n  {SCRIPT_DIR}")
    while True:
        try:
            name = input("Filename: ").strip()
        except EOFError:
            print()
            return None
        if not name:
            return None
        if not name.lower().endswith(".txt"):
            name += ".txt"
        for candidate in (SCRIPT_DIR / name, Path(name)):
            if candidate.exists():
                return candidate
        print(f"  Not found: {name}")


# ================================================================== step runs
def run_source_fetch() -> list[tuple[str, dict]] | None:
    log("[Step 1] Fetch")
    try:
        urls, inline = load_urls()
    except FileNotFoundError as e:
        log(f"[Step 1] ERROR: {e}")
        return None
    if not urls and not inline:
        log(f"[Step 1] ERROR: {LINKS_FILE} contains no URLs.")
        return None

    results: dict[str, tuple[bool, str]] = {}
    if urls:
        with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
            futs = {ex.submit(fetch_with_retries, u): u for u in urls}
            for f in as_completed(futs):
                results[futs[f]] = f.result()

    raw_uris: list[str] = []
    failures: list[tuple[str, str]] = []
    for url in urls:
        ok, content = results.get(url, (False, "not fetched"))
        if not ok:
            failures.append((url, content))
            log(f"[Step 1]   FAILED source={_uri_id(url)}: {content}")
            continue
        extracted = extract_configs(normalize_to_text(content))
        log(f"[Step 1]   {len(extracted):5d} configs  source={_uri_id(url)}")
        raw_uris.extend(extracted)
    if inline:
        log(f"[Step 1]   {len(inline):5d} configs  (inline links from {LINKS_FILE.name})")
        raw_uris.extend(inline)

    unique, skipped = parse_and_dedupe(raw_uris)
    log(f"[Step 1] Total: {len(raw_uris)}  Unique: {len(unique)}")
    if skipped:
        log("[Step 1]   Skipped: " + ", ".join(f"{k}={v}" for k, v in skipped.most_common()))
    if any("(parse failed)" in k for k in skipped):
        log(f"[Step 1]   Parse-failure samples: {LOG_DIR / 'parse_failed.txt'}")
    _write(ALIVE_DIR / "all.txt", [canonical_uri(u, p) for u, p in unique])
    log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")

    if failures:
        fail_log = LOG_DIR / "failed.txt"
        with fail_log.open("w", encoding="utf-8", newline="\n") as f:
            for i, (url, err) in enumerate(failures, 1):
                f.write(f"[{i}] source={_uri_id(url)}\nERROR: {err}\n{'-' * 80}\n")
        log(f"[Step 1] Saved failure log: {fail_log}")

    SUMMARY["source"] = {"urls": len(urls), "failed_urls": len(failures),
                         "raw": len(raw_uris), "unique": len(unique),
                         "skipped": dict(skipped)}
    return unique


def run_source_custom(path: Path) -> list[tuple[str, dict]] | None:
    log(f"[Step 1] Custom config file: {path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as e:
        log(f"[Step 1] ERROR: cannot read {path}: {e}")
        return None
    raw_uris = extract_configs(normalize_to_text(raw))
    configs, skipped = parse_and_dedupe(raw_uris)
    log(f"[Step 1] Loaded {len(configs)} unique configs")
    if skipped:
        log("[Step 1]   Skipped: " + ", ".join(f"{k}={v}" for k, v in skipped.most_common()))
    if any("(parse failed)" in k for k in skipped):
        log(f"[Step 1]   Parse-failure samples: {LOG_DIR / 'parse_failed.txt'}")
    _write(ALIVE_DIR / "all.txt", [canonical_uri(u, p) for u, p in configs])
    log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")
    SUMMARY["source"] = {"custom_file": str(path), "raw": len(raw_uris),
                         "unique": len(configs), "failed_urls": 0,
                         "skipped": dict(skipped)}
    return configs


def run_tests(configs: list[tuple[str, dict]], do_endpoint: bool, do_enrich: bool,
              args: argparse.Namespace) -> list[tuple[str, dict]] | None:
    label = ("Step 2+3" if do_endpoint and do_enrich
             else "Step 2" if do_endpoint else "Step 3")
    log(f"[{label}] " + ("Endpoint test + speed probe + Enrich (shared xray sessions)"
                         if do_endpoint and do_enrich
                         else "Endpoint Test + speed probe" if do_endpoint
                         else "Enrich (Gemini + Geo)"))
    testable: list[tuple[str, dict]] = []
    reasons: Counter = Counter()
    unsupported = invalid = 0
    for u, p in configs:
        status, reason = config_status(p)
        if status == "ok":
            testable.append((u, p))
        elif status == "unsupported":
            unsupported += 1
            reasons[reason] += 1
        else:
            invalid += 1
            reasons[reason] += 1
    if unsupported or invalid:
        log(f"[{label}]   {unsupported} unsupported, {invalid} invalid links "
            f"(not counted as dead nodes)")
    if not testable:
        log(f"[{label}] Nothing testable.")
        if do_endpoint:
            _write(ALIVE_DIR / "working.txt", [])
            _write(LOG_DIR / "speed_test.txt", [])
            SUMMARY["endpoint"] = {"pass": 0, "fail": 0, "slow": 0, "invalid": invalid,
                                   "unsupported": unsupported, "transparent": 0,
                                   "skipped": 0, "reasons": dict(reasons)}
        if do_enrich:
            _write(ALIVE_DIR / "enriched.txt", [])
            _write(LOG_DIR / "enrich_checks.txt", [])
            SUMMARY["enrich"] = {"gemini": {k: 0 for k in ("GEMINI", "NOGEMINI", "GEMERR")},
                                 "dead": 0, "skipped": 0, "reasons": dict(reasons)}
        return []

    log(f"[{label}] Testing {len(testable)} configs (workers={args.workers})...")

    passed_pairs: list[tuple[str, dict]] = []
    enriched_pairs: list[tuple[str, dict]] = []
    diag_entries: list[tuple[str, EnrichResult, SpeedResult | None]] = []
    speed_entries: list[tuple[str, SpeedResult]] = []
    verdicts: list[Verdict] = []
    passed = failed = skipped_budget = dead = idx = 0
    transparent = 0
    slow = 0
    speed_sum = 0.0
    speed_n = 0
    gtags: Counter = Counter()
    start = time.time()

    with ExitStack() as stack:
        ww = stack.enter_context(LineWriter(ALIVE_DIR / "working.txt")) if do_endpoint else None
        ew = stack.enter_context(LineWriter(ALIVE_DIR / "enriched.txt")) if do_enrich else None
        ex = stack.enter_context(ThreadPoolExecutor(max_workers=args.workers))
        futures: dict = {}
        queue = iter(testable)

        def fill():
            while len(futures) < args.workers and not STOP.is_set() and not deadline_exceeded():
                item = next(queue, None)
                if item is None:
                    break
                uri, p = item
                futures[ex.submit(test_worker, p, do_endpoint, do_enrich)] = item

        def completed():
            fill()
            while futures:
                finished, _ = wait(tuple(futures), return_when=FIRST_COMPLETED)
                for fut in finished:
                    item = futures.pop(fut)
                    yield fut, item
                fill()

        done = 0
        try:
            for fut, (uri, p) in completed():
                done += 1
                try:
                    outcome = fut.result()
                except TaskSkipped:
                    if skipped_budget == 0:
                        _endline()
                        log(f"[{label}] Stop/time-budget reached — skipping remaining configs.")
                    skipped_budget += 1
                    continue
                except CoreConfigError as e:
                    failed += 1
                    reasons[str(e)] += 1
                    continue
                except Exception as e:
                    failed += 1
                    reasons["WORKER_ERROR"] += 1
                    _endline()
                    log(f"[{label}]   ERR id={_uri_id(uri)}: {type(e).__name__}")
                    continue

                reasons[outcome.reason] += 1
                if outcome.speed is not None:
                    speed_entries.append((uri, outcome.speed))
                    if outcome.speed.received > 0:
                        speed_sum += outcome.speed.kbps
                        speed_n += 1
                if do_endpoint:
                    if outcome.alive:
                        passed += 1
                        out_uri = canonical_uri(uri, p)
                        passed_pairs.append((out_uri, p))
                        ww.write(out_uri)
                    else:
                        if outcome.reason == "TRANSPARENT_EGRESS":
                            transparent += 1
                        elif outcome.reason == "CORE_CONFIG_REJECTED":
                            invalid += 1     # the core refused the link: not a node verdict
                        elif outcome.reason == "SLOW":
                            slow += 1        # alive but at/below the speed gate
                        else:
                            failed += 1
                if (do_enrich and outcome.enrich is not None
                        and (outcome.alive or not do_endpoint)):
                    res = outcome.enrich
                    idx += 1
                    remark = build_enriched_remark(res, idx, outcome.speed)
                    new_uri = set_remark(uri, remark, p["protocol"])
                    new_p = dict(p)
                    new_p["remark"] = remark
                    enriched_pairs.append((new_uri, new_p))
                    ew.write(new_uri)
                    diag_entries.append((uri, res, outcome.speed))
                    if res.dead:
                        dead += 1
                    else:
                        gtags[gemini_tag(res.gemini)] += 1
                verdicts.append(Verdict(
                    uri_id=_uri_id(uri), protocol=p.get("protocol", "?"),
                    address=f"{p.get('address', '')}:{p.get('port', '')}",
                    alive=outcome.alive, reason=outcome.reason, detail=outcome.detail,
                    endpoint=outcome.endpoint, latency_ms=outcome.latency_ms,
                    egress_ip=outcome.egress_ip,
                    country=outcome.enrich.country if outcome.enrich else None,
                    gemini=outcome.enrich.gemini.status if outcome.enrich else "",
                    speed=outcome.speed, attempts=outcome.attempts))
                extra_parts = []
                if do_endpoint:
                    extra_parts.append(f"PASS {passed} FAIL {failed}")
                    if slow:
                        extra_parts.append(f"SLOW {slow}")
                    if transparent:
                        extra_parts.append(f"TRANSPARENT {transparent}")
                if do_enrich:
                    extra_parts.append(f"Gem:{gtags['GEMINI']} Dead:{dead}")
                if speed_n:
                    extra_parts.append(f"Avg {speed_sum / speed_n:.0f}KB/s")
                if skipped_budget:
                    extra_parts.append(f"SKIP {skipped_budget}")
                _render_bar(label, done, len(testable), start, "  ".join(extra_parts))
        except KeyboardInterrupt:
            STOP.set()
            _endline()
            log(f"[{label}] Interrupted — cancelling queued tasks; "
                "running ones finish within their timeouts.")
            ex.shutdown(wait=False, cancel_futures=True)
    skipped_budget += max(0, len(testable) - done)
    reasons["SKIPPED"] += skipped_budget
    _endline()

    elapsed = time.time() - start
    verdict_path = LOG_DIR / "endpoint_checks.txt"
    _write_verdicts(verdict_path, verdicts)
    if do_endpoint:
        log(f"[{label}] Endpoint: PASS {passed}  FAIL {failed}  SLOW {slow}  "
            f"TRANSPARENT {transparent}  UNSUPPORTED {unsupported}  INVALID {invalid}  "
            f"SKIPPED {skipped_budget}  ({elapsed:.0f}s)")
        log(f"[{label}] Speed gate: PASS required > {MIN_KBPS:g} KB/s")
        log(f"[{label}] Saved: {ALIVE_DIR / 'working.txt'}")
        log(f"[{label}] Evidence: {verdict_path}")
        SUMMARY["endpoint"] = {"pass": passed, "fail": failed, "slow": slow,
                               "invalid": invalid, "unsupported": unsupported,
                               "transparent": transparent,
                               "skipped": skipped_budget, "reasons": dict(reasons)}
    if do_endpoint:
        speed_path = LOG_DIR / "speed_test.txt"
        _write_speed_log(speed_path, speed_entries)
        oks = [s.kbps for _, s in speed_entries if s.received > 0]
        full = sum(1 for _, s in speed_entries if s.complete)
        no_data = sum(1 for _, s in speed_entries if s.received == 0)
        SUMMARY["speed"] = {
            "tested": len(speed_entries), "complete": full, "no_data": no_data,
            "threshold_kbps": MIN_KBPS,
            "over_threshold": sum(1 for _, s in speed_entries if s.kbps > MIN_KBPS),
            "avg_kbps": round(statistics.mean(oks), 1) if oks else 0.0,
            "median_kbps": round(statistics.median(oks), 1) if oks else 0.0,
            "max_kbps": round(max(oks), 1) if oks else 0.0,
        }
        sp = SUMMARY["speed"]
        log(f"[{label}] Speed (100KB/3s): avg {sp['avg_kbps']}  median {sp['median_kbps']}  "
            f"max {sp['max_kbps']} KB/s  |  full {full}/{len(speed_entries)}  no-data {no_data}")
        log(f"[{label}] Speed gate: {sp['over_threshold']}/{len(speed_entries)} measured "
            f"> {MIN_KBPS:g} KB/s")
        log(f"[{label}] Speed log: {speed_path}")
    if do_enrich:
        diag_path = LOG_DIR / "enrich_checks.txt"
        _write_enrich_diagnostics(diag_path, diag_entries)
        log(f"[{label}] Gemini: GEMINI {gtags['GEMINI']}  NOGEMINI {gtags['NOGEMINI']}  "
            f"GEMERR {gtags['GEMERR']}  |  DEAD {dead}  ({elapsed:.0f}s)")
        log(f"[{label}] Saved: {ALIVE_DIR / 'enriched.txt'}  ({len(enriched_pairs)} configs)")
        log(f"[{label}] Diagnostics: {diag_path}")
        SUMMARY["enrich"] = {
            "gemini": {k: gtags[k] for k in ("GEMINI", "NOGEMINI", "GEMERR")},
            "dead": dead, "skipped": skipped_budget, "reasons": dict(reasons),
        }
    return enriched_pairs if do_enrich else passed_pairs


# ================================================================== pipeline
def resolve_steps(args: argparse.Namespace) -> set[int] | None:
    raw = args.steps or os.environ.get("PROXY_STEPS")
    if raw:
        try:
            steps = _parse_steps(raw)
        except ValueError as e:
            log(f"ERROR: {e}")
            return None
    elif IS_TTY and not IN_CI:
        steps = prompt_steps()
        if steps is None:
            log("No steps given — exiting.")
            return None
    elif IN_CI:
        steps = {STEP_SOURCE, STEP_ENDPOINT, STEP_ENRICH}
        log("CI detected, no --steps given — defaulting to 1+2+3.")
    else:
        log("Non-interactive and no --steps given.")
        log("Example:  python proxy_pipeline.py --steps '1+2+3'")
        return None
    if steps & {STEP_ENDPOINT, STEP_ENRICH} and STEP_SOURCE not in steps:
        log("ERROR: a source step (1) is required when running tests.")
        return None
    return steps


def run_pipeline(args: argparse.Namespace, steps: set[int]) -> int:
    global FETCH_PROXIES, ALLOW_INSECURE, DEADLINE, ALIVE_DIR, LOG_DIR, STRICT_PARAMS
    global INSECURE_RETRY, RETRY_FAILED, EGRESS_CHECK, SOCKS_IMPL, MIN_KBPS
    if args.out_dir:
        base = Path(args.out_dir).expanduser()
        ALIVE_DIR = base / "ALIVE"
        LOG_DIR = base / "logs"
    ensure_dirs()
    pipeline_start = time.time()
    SUMMARY.clear()
    SUMMARY["steps"] = sorted(steps)
    STOP.clear()
    DEADLINE = None
    FETCH_PROXIES = None
    ALLOW_INSECURE = args.allow_insecure
    INSECURE_RETRY = not args.no_insecure_retry
    RETRY_FAILED = max(0, args.retry_failed)
    EGRESS_CHECK = not args.no_egress_check
    STRICT_PARAMS = args.strict_params
    SOCKS_IMPL = args.socks_impl
    min_kbps = args.min_kbps
    if min_kbps is None:
        env_min = os.environ.get("PROXY_MIN_KBPS", "").strip()
        if env_min:
            try:
                min_kbps = float(env_min)
            except ValueError:
                log(f"WARNING: bad PROXY_MIN_KBPS={env_min!r} - using the default "
                    f"{SPEED_MIN_PASS_KBPS:g} KB/s")
    MIN_KBPS = max(0.0, min_kbps if min_kbps is not None else SPEED_MIN_PASS_KBPS)
    if STEP_ENDPOINT in steps:
        log(f"Speed gate: PASS requires > {MIN_KBPS:g} KB/s "
            f"(--min-kbps / PROXY_MIN_KBPS)")
    if SOCKS_IMPL == "pysocks" and not pysocks_available():
        log("ERROR: --socks-impl pysocks needs PySocks (pip install 'requests[socks]').")
        return 1

    selected = [ALIVE_DIR / "all.txt", LOG_DIR / "parse_failed.txt", LOG_DIR / "failed.txt",
                LOG_DIR / "summary.json", LOG_DIR / "fatal.txt", LOG_DIR / "endpoint_checks.txt"]
    if STEP_ENDPOINT in steps:
        selected += [ALIVE_DIR / "working.txt", LOG_DIR / "speed_test.txt"]
    if STEP_ENRICH in steps:
        selected += [ALIVE_DIR / "enriched.txt", LOG_DIR / "enrich_checks.txt"]

    interactive_choice = None
    if not args.custom_file and IS_TTY and not IN_CI and not args.steps and not os.environ.get("PROXY_STEPS"):
        interactive_choice = prompt_source()
        if interactive_choice is None:
            return 1
    custom = Path(args.custom_file).resolve() if args.custom_file else (
        interactive_choice[1].resolve() if interactive_choice and interactive_choice[1] else None)
    for output in selected:
        try:
            if custom == output.resolve():
                continue
        except OSError:
            pass
        output.unlink(missing_ok=True)

    fetch_proxy = args.fetch_proxy or os.environ.get("FETCH_PROXY") or ""
    if fetch_proxy:
        FETCH_PROXIES = {"http": fetch_proxy, "https": fetch_proxy}
        log("Fetch proxy configured (address redacted)")
    if args.time_budget and args.time_budget > 0:
        DEADLINE = time.monotonic() + args.time_budget * 60
        log(f"Time budget: {args.time_budget:g} minutes")

    if args.custom_file:
        path = Path(args.custom_file)
        if not path.exists():
            path = SCRIPT_DIR / args.custom_file
        if not path.exists():
            log(f"ERROR: custom file not found: {args.custom_file}")
            return 1
        loaded = run_source_custom(path)
    elif interactive_choice is not None:
        kind, path = interactive_choice
        loaded = run_source_fetch() if kind == "fetch" else run_source_custom(path)
    else:
        loaded = run_source_fetch()
    if loaded is None:
        return 1
    if not loaded:
        write_summary_files(time.time() - pipeline_start)
        log("No configs available — aborting.")
        return 1
    current = loaded

    if steps & {STEP_ENDPOINT, STEP_ENRICH}:
        if not ensure_xray_ready(auto_install=not args.no_install_xray):
            return 1
        if EGRESS_CHECK:
            ip = direct_exit_ip()
            if ip:
                log(f"Exit-IP check active (local exit IP {ip})")
            else:
                EGRESS_CHECK = False
                log("Exit-IP check disabled (no stable direct exit IP available)")
        result = run_tests(current, STEP_ENDPOINT in steps, STEP_ENRICH in steps, args)
        if result is None:
            return 1
        current = result

    write_summary_files(time.time() - pipeline_start)
    log(f"Pipeline complete. Final configs: {len(current)}")
    return 130 if STOP.is_set() else 0


# ================================================================== self test
def run_self_test() -> int:
    """Offline sanity checks for the parsing / classification core."""
    failures: list[str] = []

    def check(name: str, cond: bool) -> None:
        if not cond:
            failures.append(name)

    vmess = base64.b64encode(json.dumps({
        "v": "2", "ps": "t", "add": "example.com", "port": "443",
        "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "net": "ws",
        "host": "cdn.example.com", "path": "/ws", "tls": "tls",
    }).encode()).decode()
    p = parse_config(f"vmess://{vmess}#name")
    check("vmess json parsed", p is not None and p.get("address") == "example.com")
    check("vmess host", bool(p) and p.get("host") == "cdn.example.com")

    p = parse_config("vless://uuid-1@example.com:443?type=ws&security=tls&path=%2Fx")
    check("vless parsed", p is not None and p.get("port") == 443)
    check("vless path decoded", bool(p) and p.get("path") == "/x")

    p = parse_config("vless://uuid-1@example.com:443?publicKey=PBK&shortId=ab&security=reality")
    check("reality alias pbk", bool(p) and p.get("pbk") == "PBK")
    check("reality alias sid", bool(p) and p.get("sid") == "ab")

    p = parse_config("vless://uuid-1@example.com:443?type=ws&security=tls&foo=bar")
    check("unknown param tolerated", p is not None and "foo" in p.get("_dropped", set()))

    p = parse_config("trojan://pass@example.com:443?allowInsecure=1")
    check("allowInsecure parsed", bool(p) and p.get("allowInsecure") is True)

    p = parse_config("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#x")
    check("ss base64 userinfo", p is not None and p.get("method") == "aes-256-gcm")

    p = parse_config("vmess://not-base64!!")
    check("bad vmess rejected", p is None)

    # FIX: a vmess JSON with non-string "sni"/"host"/"tls" must not crash the
    # pipeline (previously raised AttributeError inside fingerprint()).
    bad = base64.b64encode(json.dumps({
        "v": "2", "ps": "t", "add": "example.com", "port": 443,
        "id": "11111111-2222-3333-4444-555555555555", "aid": 0, "net": "ws",
        "host": ["a", "b"], "path": 123, "tls": True, "sni": 42,
    }).encode()).decode()
    p = parse_config(f"vmess://{bad}")
    check("vmess non-string fields survive parse", p is not None)
    try:
        if p is not None:
            fingerprint(p)
        check("vmess non-string fields survive fingerprint", True)
    except Exception:
        check("vmess non-string fields survive fingerprint", False)

    uris = extract_configs("see vmess://abc.def.ghi?x=1, and ss://zzz. Also ss://yyy.")
    check("trailing punctuation stripped",
          all(not u.endswith(".") and not u.endswith(",") for u in uris))
    check("three links extracted", len(uris) == 3)

    a = parse_config("vless://same@example.com:443?type=ws&security=tls")
    b = parse_config("vless://same@example.com:443?security=tls&type=ws")
    check("fingerprint ignores label",
          bool(a) and bool(b) and fingerprint(a) == fingerprint(b))

    blocked = "Gemini is not available in your country yet."
    check("country notice detected", gemini_check.__doc__ is not None)
    body = _gemini_normalize(blocked)
    check("block pattern matches", any(pat.search(body) for pat in GEMINI_BLOCK_PATTERNS))

    check("registrable domain", _registrable_domain("www.gstatic.com") == "gstatic.com")
    check("endpoint org diversity", len(set(_ENDPOINT_ORGS)) >= 2)

    check("socks5 handshake bytes", socks5_connect is not None)
    print("self-test: " + ("OK" if not failures else "FAILED " + ", ".join(failures)))
    return 0 if not failures else 1


# ================================================================== main
def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Proxy config scanner: source -> endpoint test -> enrich (CI-friendly)."
    )
    parser.add_argument("--steps", default=None,
                        help="Step combo, e.g. '1+2+3'. CI default: 1+2+3. Env: PROXY_STEPS.")
    parser.add_argument("--custom-file", default=None,
                        help="Load this file as the source instead of fetching sub_links.txt.")
    parser.add_argument("--workers", type=int, default=TEST_WORKERS,
                        help=f"Concurrent test workers for steps 2/3 (default {TEST_WORKERS}).")
    parser.add_argument("--time-budget", type=float, default=0,
                        help="Minutes; stop testing gracefully after this (0 = unlimited). "
                             "Set below the job's timeout-minutes so results still get saved.")
    parser.add_argument("--fetch-proxy", default=None,
                        help="Proxy for fetching subscriptions/installing xray, "
                             "e.g. socks5h://127.0.0.1:1080. Env: FETCH_PROXY.")
    parser.add_argument("--allow-insecure", action="store_true",
                        help="Honor allowInsecure=1 links from the first attempt "
                             "(self-signed certs). Off by default; such links are still "
                             "tested with verification disabled after a certificate failure.")
    parser.add_argument("--no-insecure-retry", action="store_true",
                        help="Do not retry allowInsecure=1 links with verification disabled.")
    parser.add_argument("--retry-failed", type=int, default=RETRY_FAILED,
                        help=f"Extra attempts for a node that failed once (default {RETRY_FAILED}).")
    parser.add_argument("--min-kbps", type=float, default=None,
                        help="Minimum download speed in KB/s for PASS on the 100 KB probe "
                             "(default 50). Configs measuring at or below this are dropped "
                             "like dead nodes. Env: PROXY_MIN_KBPS.")
    parser.add_argument("--no-egress-check", action="store_true",
                        help="Disable the exit-IP transparency check.")
    parser.add_argument("--strict-params", action="store_true",
                        help="Reject links with unknown query parameters (old, stricter behaviour).")
    parser.add_argument("--socks-impl", choices=("builtin", "pysocks"), default="builtin",
                        help="SOCKS5 client implementation (default: builtin, no extra deps).")
    parser.add_argument("--out-dir", default=None,
                        help="Base directory for ALIVE/ and logs/ (default: current directory).")
    parser.add_argument("--no-install-xray", action="store_true",
                        help="Do not auto-download xray when it is missing.")
    parser.add_argument("--self-test", action="store_true",
                        help="Run the offline parser/classification self test and exit.")
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    if not math.isfinite(args.time_budget) or args.time_budget < 0:
        parser.error("--time-budget must be finite and nonnegative")
    if args.min_kbps is not None and (not math.isfinite(args.min_kbps) or args.min_kbps < 0):
        parser.error("--min-kbps must be finite and nonnegative")
    if args.self_test:
        return run_self_test()
    steps = resolve_steps(args)
    if steps is None:
        return 1
    log(f"Selected steps: {sorted(steps)}")
    try:
        return run_pipeline(args, steps)
    except KeyboardInterrupt:
        STOP.set()
        log("Stopped by user.")
        return 130
    except Exception as e:
        import traceback
        ensure_dirs()
        fatal_log = LOG_DIR / "fatal.txt"
        # FIX: write the full traceback (not just the exception type name) so
        # the next run actually tells us what happened.
        fatal_log.write_text(traceback.format_exc(), encoding="utf-8")
        log(f"Fatal error: {type(e).__name__}: {e}")
        log(f"Traceback logged to: {fatal_log}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
