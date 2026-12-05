#!/usr/bin/env python3
"""
Proxy config pipeline — GitHub Actions friendly edition.

Steps:
  1 = Fetch subscriptions / custom file (source)
  2 = Endpoint test (xray + real HTTPS probes, then a 100 KB / 3 s speed
      download on the SAME session and worker pool — not a separate step)
  3 = Enrich (Gemini + Geo, no filtering)
When 2 and 3 are both selected, they share ONE xray session per config.

Outputs (./ALIVE/):
  all.txt      deduplicated source configs
  working.txt  configs that passed the endpoint test
  enriched.txt annotated configs:
               {flag}-{CC}-{GEMINI|NOGEMINI|GEMERR}-{idx}-{speed}KB
               e.g. 🇩🇪-DE-GEMINI-007-850KB  (speed suffix = KB/s from the
               100 KB probe; present only when step 2 ran)
               dead proxies (enrich-only mode) get {flag}-{CC}-DEAD-{idx}

Label semantics:
  GEMINI      Gemini landing page reachable, not proof of account/functionality
  NOGEMINI    tested, geo-blocked
  GEMERR      inconclusive (timeout, challenge, HTTP error, ...)
  DEAD        proxy itself did not work

CI behavior:
  - Non-interactive: never prompts. On GitHub Actions, --steps defaults to 1+2+3
    (override with --steps or env PROXY_STEPS).
  - Auto-installs xray into ./bin/ if missing (disable: --no-install-xray,
    default pin v26.11.9; override XRAY_VERSION, or set XRAY_BINARY).
  - Writes logs/summary.json and appends a report to $GITHUB_STEP_SUMMARY.
  - Speed results: logs/speed_test.txt (fastest first) + avg/median/max stats.
  - Redacted IDs of unparseable links are saved to logs/parse_failed.txt.
  - --time-budget MINUTES stops testing gracefully so results still get saved.

Requires: Python 3.10+, requests[socks]  (pip install "requests[socks]")
"""

from __future__ import annotations

import argparse
import base64
import io
import hashlib
import ipaddress
import math
import json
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
import traceback
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse, urlsplit, urlunsplit

import requests

# ---------------------------------------------------------------- config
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
XRAY_START_TIMEOUT = 5.0
XRAY_START_ATTEMPTS = 3          # fresh port per attempt (port-race mitigation)

# (url, expected status, required body marker or None)
TEST_ENDPOINTS = [
    ("https://cp.cloudflare.com/generate_204", 204, None),
    ("https://www.gstatic.com/generate_204", 204, None),
    ("https://captive.apple.com/hotspot-detect.html", 200, "success"),
]
TEST_TIMEOUT = (3, 5)            # connect, read — through a proxy chain
ENDPOINT_ROUNDS = 2              # one full retry round
TEST_WORKERS = 40                # concurrent test workers (steps 2 and 3)

# ---- Download speed probe (part of step 2, NOT a separate step) ----
# Runs on the SAME xray session and SAME worker pool as the endpoint test,
# immediately after a config passes its endpoint probe.
SPEED_TEST_BYTES = 500_000        # 500 KB payload
SPEED_TEST_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_TEST_BYTES}"
SPEED_TIMEOUT = 2.0               # target seconds; requests cannot enforce a hard wall-clock cap
SPEED_CHUNK = 4096                # small chunks so the 3 s measurement target stays close

# ---- Gemini check ----
GEMINI_TEST_URL = "https://gemini.google.com/?hl=en"
GEMINI_HEADERS = {"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}
GEMINI_TIMEOUT = (5, 10)
GEMINI_BLOCK_MARKERS = ("currently supported in your country",)
BODY_PREVIEW_CHARS = 350

# ---- Geo check ----
GEO_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"      # https, loc=CC
GEO_TIMEOUT = 5

CONFIG_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:vmess|vless|trojan|ssr|ss|hysteria2|hysteria|hy2|hy|tuic5|tuic|wireguard|wg|anytls|socks5h|socks5|socks4a|socks4|socks)://[^\s\"'<>`]+",
    re.IGNORECASE,
)
TESTABLE_SCHEMES = {"vmess", "vless", "trojan", "ss", "hy2", "hysteria2", "socks", "socks5", "socks5h"}
# Other known URI schemes are collected, not silently discarded. HTTP(S)
# links are deliberately not extracted from subscriptions: ordinary URLs are
# not distinguishable from proxy URIs without an explicit input convention.
SUPPORTED_SCHEMES = TESTABLE_SCHEMES | {"ssr", "hysteria", "hy", "tuic", "tuic5", "wireguard", "wg", "anytls", "socks4", "socks4a"}
_LOCAL = threading.local()
MAX_DECODE_LAYERS = 3

STEP_SOURCE = 1
STEP_ENDPOINT = 2
STEP_ENRICH = 3

IS_TTY = sys.stdout.isatty()
IN_CI = bool(os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"))

STOP = threading.Event()
DEADLINE: float | None = None    # monotonic deadline when --time-budget is used
ALLOW_INSECURE = False           # honor allowInsecure=1 only with --allow-insecure

SUMMARY: dict = {}


# ---------------------------------------------------------------- helpers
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


def load_urls() -> list[str]:
    if not LINKS_FILE.exists():
        raise FileNotFoundError(f"Links file not found: {LINKS_FILE}")
    urls: list[str] = []
    seen: set[str] = set()
    for raw in LINKS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line not in seen:
            seen.add(line)
            urls.append(line)
    return urls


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


def extract_configs(text: str) -> list[str]:
    # Do not remove punctuation from a URI: it can belong to its credentials,
    # query, or label. Input should be one URI per line (or whitespace-delimited).
    return [m.group(0) for m in CONFIG_RE.finditer(text)]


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
                # Force UTF-8: requests defaults to ISO-8859-1 without charset,
                # which mangles Persian/emoji remarks.
                text = b"".join(chunks).decode("utf-8-sig").strip()
                if text:
                    return True, text
                last_error = "Empty response"
        except Exception as e:
            last_error = type(e).__name__
        if attempt < FETCH_RETRIES:
            time.sleep(min(2 ** (attempt - 1), 8) + random.uniform(0, 0.5))
    return False, last_error


# ---------------------------------------------------------------- remarks
def country_flag(code: str) -> str:
    code = (code or "").upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return "🏳"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def set_remark(uri: str, new_remark: str, protocol: str) -> str:
    base = uri.split("#", 1)[0]
    if protocol == "vmess":
        raw = base.split("://", 1)[1]
        payload, sep, external_query = raw.partition("?")
        data = _vmess_json(payload)
        if data is not None and not sep:
            data["ps"] = new_remark
            encoded = base64.b64encode(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).decode("ascii")
            return f"vmess://{encoded}"
        # Do not convert non-JSON formats or discard external query parameters.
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
    parts.append(f"{idx:03d}")   # unique per run -> no identical remarks
    if speed is not None:
        parts.append(f"{speed.kbps:.0f}KB")   # measured KB/s, e.g. 850KB
    return "-".join(parts)


# ---------------------------------------------------------------- parsing
def _q(params: dict, key: str, default: str = "") -> str:
    v = params.get(key)
    return v[0] if v else default


def _safe_int(value, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    text = str(value).strip()
    return int(text) if re.fullmatch(r"[0-9]{1,10}", text) else default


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
        return {"protocol": "vmess", "address": data.get("add") or data.get("address") or "",
                "port": _safe_int(data.get("port")), "uuid": data.get("id") or "",
                "alterId": _safe_int(data.get("aid")), "security": data.get("scy") or "auto",
                "network": network, "headerType": data.get("type") or "", "host": data.get("host") or "",
                "path": data.get("path") or "/", "tls": data.get("tls") or "", "sni": data.get("sni") or "",
                "alpn": alpn, "fp": data.get("fp") or "", "remark": unquote(fragment) if fragment else data.get("ps") or "",
                "serviceName": data.get("serviceName") or (data.get("path") if network.lower() == "grpc" else "") or "",
                "mode": data.get("mode") or ("multi" if network.lower() == "grpc" and data.get("type") == "multi" else ""),
                "authority": data.get("authority") or "", "allowInsecure": _truth(data.get("allowInsecure")),
                "pbk": data.get("pbk") or "", "sid": data.get("sid") or "", "spx": data.get("spx") or "",
                "extra": data.get("extra"), "_format": "json", "_json": data, "_external_query": query if sep else ""}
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
    params = parse_qs(query, keep_blank_values=True)
    obfs = _q(params, "obfs", "none").lower()
    network = {"websocket":"ws", "ws":"ws", "http":"h2", "h2":"h2", "grpc":"grpc", "none":"tcp"}.get(obfs, obfs)
    tls = "tls" if _truth(_q(params, "tls", "0")) else ""
    return {"protocol":"vmess", "address":address, "port":port, "uuid":uuid,
            "alterId":_safe_int(_q(params,"alterId","0")), "security":method or "auto", "network":network,
            "tls":tls, "host":_q(params,"obfsParam"), "path":_q(params,"path","/"),
            "serviceName":_q(params,"serviceName"), "sni":_q(params,"sni") or _q(params,"peer"),
            "alpn":_q(params,"alpn"), "fp":_q(params,"fp"), "allowInsecure":_truth(_q(params,"allowInsecure")),
            "remark":unquote(fragment) if fragment else _q(params,"remarks"), "_format":"shadowrocket", "_params":params}


def parse_url_style(uri: str, protocol: str) -> dict | None:
    try:
        p = urlsplit(uri)
        port = p.port if p.port is not None else (443 if protocol in ("hy2", "hysteria2") else 0)
    except ValueError:
        return None
    params = parse_qs(p.query, keep_blank_values=True)
    userinfo = p.netloc.rpartition("@")[0] if "@" in p.netloc else ""
    default_tls = "tls" if protocol in ("trojan", "hy2", "hysteria2") else ""
    result = {"protocol":protocol, "uuid":unquote(userinfo), "address":p.hostname or "", "port":port,
              "remark":unquote(p.fragment), "network":_q(params,"type","tcp") or "tcp",
              "tls":_q(params,"security",default_tls), "sni":_q(params,"sni") or _q(params,"peer"),
              "host":_q(params,"host"), "path":_q(params,"path","/") or "/", "fp":_q(params,"fp"),
              "alpn":_q(params,"alpn"), "flow":_q(params,"flow"), "serviceName":_q(params,"serviceName"),
              "pbk":_q(params,"pbk"), "sid":_q(params,"sid"), "spx":_q(params,"spx"),
              "headerType":_q(params,"headerType"), "mode":_q(params,"mode"), "authority":_q(params,"authority"),
              "extra":_q(params,"extra"), "encryption":_q(params,"encryption","none"),
              "allowInsecure":_truth(_q(params,"allowInsecure",_q(params,"insecure"))), "_params":params}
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
            params = parse_qs(query, keep_blank_values=True)
        base = {
            "protocol": "ss", "remark": remark, "_params": params,
            "plugin": _q(params, "plugin", ""),
            "network": _q(params, "type", "tcp") or "tcp",
            "tls": _q(params, "security", ""),
            "sni": _q(params, "sni", ""), "host": _q(params, "host", ""),
            "path": _q(params, "path", "") or "/",
            "fp": _q(params, "fp", ""), "alpn": _q(params, "alpn", ""),
            "allowInsecure": _truth(_q(params, "allowInsecure", _q(params,"insecure"))),
            "serviceName": _q(params,"serviceName"), "mode": _q(params,"mode"), "extra": _q(params,"extra"),
        }
        if "@" in body:                             # SIP002
            userinfo, hostport = body.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]    # strip trailing /path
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
            hostport = hostport.split("/", 1)[0]    # same, inside the b64 body
            method, password = method_pass.split(":", 1)
        address, port = _split_host_port(hostport)
        if not address or not method or not (0 < port < 65536):
            return None
        return {**base, "address": address, "port": port,
                "method": method, "password": password}
    except Exception:
        return None


def _truth(value) -> bool:
    return str(value).lower() in ("1", "true")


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
        return len(host) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in host.split("."))


def parse_config(uri: str) -> dict | None:
    uri = uri.strip()
    scheme, sep, body = uri.partition("://")
    scheme = scheme.lower()
    if not sep or not body or scheme not in SUPPORTED_SCHEMES:
        return None
    # Unsupported or opaque formats are retained as source records, never tested.
    if scheme not in TESTABLE_SCHEMES:
        return {"protocol":scheme, "remark":unquote(uri.partition("#")[2]), "_opaque":True}
    try:
        if scheme == "vmess":
            p = parse_vmess(uri)
        elif scheme == "ss":
            p = parse_ss(uri)
        else:
            p = parse_url_style(uri, scheme)
        if not p or not _valid_host(p.get("address")) or not 1 <= p.get("port", 0) <= 65535:
            # Hysteria2 multi-port/hopping forms are kept without translating.
            if scheme in ("hy2", "hysteria2"):
                return {"protocol":scheme,"remark":unquote(uri.partition("#")[2]),"_opaque":True}
            return None
        if scheme in ("vmess", "vless", "trojan") and not isinstance(p.get("uuid"),str):
            return None
        if scheme in ("vmess", "vless", "trojan") and not p.get("uuid"):
            return None
        p["address"] = p["address"].strip("[]")
        return p
    except (TypeError, ValueError, UnicodeError, AttributeError, OverflowError):
        return None


def fingerprint(p: dict, uri: str = "") -> tuple:
    # Conservative: strip only the presentation label, not connection fields.
    if p.get("_format") == "json" and not p.get("_external_query"):
        data = dict(p["_json"])
        data.pop("ps", None)
        return ("vmess-json", json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",",":")))
    if uri:
        base = uri.partition("#")[0]
        scheme, _, body = base.partition("://")
        return (scheme.lower(), body)
    return (json.dumps({k:v for k,v in p.items() if k != "remark"}, sort_keys=True, default=str),)


def _uri_id(uri: str) -> str:
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()[:16]


def parse_and_dedupe(raw_uris: list[str]) -> tuple[list[tuple[str, dict]], Counter]:
    unique, seen, skipped, failures = [], set(), Counter(), []
    for uri in raw_uris:
        scheme = uri.split("://", 1)[0].lower()
        p = parse_config(uri)
        if p is None:
            skipped[f"{scheme} (parse failed)"] += 1
            if len(failures) < 100:
                failures.append(f"{scheme} id={_uri_id(uri)} PARSE_FAILED")
            continue
        fp = fingerprint(p, uri)
        if fp in seen:
            continue
        seen.add(fp)
        if p.get("_opaque"):
            skipped[f"{scheme} (retained, not testable)"] += 1
        unique.append((uri, p))
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    _write(LOG_DIR / "parse_failed.txt", failures)
    return unique, skipped


def load_configs_from_file(path: Path) -> tuple[list[tuple[str, dict]], Counter]:
    # Same normalization as the fetch path (b64 dumps, mixed lines, etc.)
    text = path.read_text(encoding="utf-8-sig")
    return parse_and_dedupe(extract_configs(normalize_to_text(text)))


# ---------------------------------------------------------------- xray config
def build_stream(p: dict) -> dict:
    network = (p.get("network") or "tcp").lower()
    network = {"raw":"tcp", "websocket":"ws", "splithttp":"xhttp"}.get(network, network)
    tls = (p.get("tls") or "none").lower()
    host, path = p.get("host") or "", p.get("path") or "/"
    if network not in {"tcp","ws","grpc","h2","http","httpupgrade","xhttp","hysteria"}:
        raise ValueError("UNSUPPORTED_TRANSPORT")
    if tls not in {"none","tls","reality"}:
        raise ValueError("UNSUPPORTED_SECURITY")
    if p.get("allowInsecure") and not ALLOW_INSECURE:
        raise ValueError("INSECURE_NOT_ALLOWED")
    if tls == "reality" and (not p.get("pbk") or network not in {"tcp","grpc","xhttp"}):
        raise ValueError("INVALID_REALITY")
    stream = {"network":network, "security":tls}
    if network in {"ws","httpupgrade"}:
        settings = {"path":path}
        if host:
            if network == "ws":
                settings["headers"] = {"Host":host}
            else:
                settings["host"] = host
        stream["wsSettings" if network == "ws" else "httpupgradeSettings"] = settings
    elif network == "grpc":
        gs = {"serviceName":p.get("serviceName") or ""}
        if p.get("mode") == "multi": gs["multiMode"] = True
        if p.get("authority"): gs["authority"] = p["authority"]
        stream["grpcSettings"] = gs
    elif network in ("h2","http"):
        stream["network"] = "h2"  # legacy Xray; runtime validation may reject it
        stream["httpSettings"] = {"path":path, **({"host":[h.strip() for h in host.split(",") if h.strip()]} if host else {})}
    elif network == "tcp" and p.get("headerType") == "http":
        stream["tcpSettings"] = {"header":{"type":"http", "request":{"path":[path], **({"headers":{"Host":[host]}} if host else {})}}}
    elif network == "xhttp":
        xs = {"path":path}
        if host: xs["host"] = host
        if p.get("mode"): xs["mode"] = p["mode"]
        if p.get("extra"):
            extra = p["extra"]
            extra = json.loads(extra) if isinstance(extra,str) else extra
            if not isinstance(extra,dict): raise ValueError("INVALID_XHTTP_EXTRA")
            xs["extra"] = extra
        stream["xhttpSettings"] = xs
    elif network == "hysteria":
        stream["hysteriaSettings"] = {"version":2,"auth":p.get("uuid") or ""}
    if tls == "tls":
        ts = {"serverName":p.get("sni") or host or p["address"]}
        if p.get("fp"): ts["fingerprint"] = p["fp"]
        if p.get("alpn"): ts["alpn"] = [a.strip() for a in str(p["alpn"]).split(",") if a.strip()]
        if p.get("allowInsecure"): ts["allowInsecure"] = True
        stream["tlsSettings"] = ts
    elif tls == "reality":
        rs = {"fingerprint":p.get("fp") or "chrome", "publicKey":p["pbk"]}
        for src,dst in (("sni","serverName"),("sid","shortId"),("spx","spiderX")):
            if p.get(src): rs[dst] = p[src]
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
    # Reject unknown connection fields rather than testing a different link.
    common = {"type","security","sni","peer","host","path","fp","alpn","flow","serviceName","pbk","sid","spx","headerType","mode","authority","extra","encryption","allowInsecure","insecure"}
    allowed = common | ({"aid","scy","alterId","obfs","obfsParam","tls","remarks"} if proto == "vmess" else set()) | ({"plugin"} if proto == "ss" else set())
    params = p.get("_params", {})
    if set(params) - allowed or any(len(v) != 1 for v in params.values()):
        raise ValueError("UNSUPPORTED_OR_REPEATED_QUERY_FIELD")
    if p.get("_format") == "json":
        known = {"v","ps","add","address","port","id","aid","scy","net","type","host","path","tls","sni","alpn","fp","serviceName","mode","authority","allowInsecure","pbk","sid","spx","extra"}
        if set(p["_json"]) - known:
            raise ValueError("UNSUPPORTED_VMESS_JSON_FIELD")
    if p.get("plugin"):
        raise ValueError("UNSUPPORTED_SS_PLUGIN")
    if p.get("headerType") not in (None,"","none","http","multi","gun"):
        raise ValueError("UNSUPPORTED_HEADER_TYPE")
    if p.get("extra") and (p.get("network") or "").lower() not in {"xhttp","splithttp"}:
        raise ValueError("UNSUPPORTED_TRANSPORT_EXTRA")
    stream = build_stream(p)
    server = {"address":p["address"],"port":int(p["port"])}
    if proto in ("vmess","vless"):
        if not p.get("uuid"): raise ValueError("INVALID_AUTH")
        user = {"id":p["uuid"]}
        if proto == "vmess":
            user.update(alterId=int(p.get("alterId") or 0),security=p.get("security") or "auto")
        else:
            user["encryption"] = p.get("encryption") or "none"
            if p.get("flow"): user["flow"] = p["flow"]
        return {"protocol":proto,"settings":{"vnext":[{**server,"users":[user]}]},"streamSettings":stream}
    if proto == "trojan":
        if not p.get("uuid"): raise ValueError("INVALID_AUTH")
        server["password"] = p["uuid"]
    elif proto == "ss":
        if not p.get("method") or not p.get("password"): raise ValueError("INVALID_AUTH")
        server.update(method=p["method"],password=p["password"])
        proto = "shadowsocks"
    elif proto in ("hy2","hysteria2"):
        if p.get("tls") != "tls": raise ValueError("INVALID_HYSTERIA_SECURITY")
        return {"protocol":"hysteria","settings":{**server,"version":2},"streamSettings":stream}
    elif proto in ("socks","socks5","socks5h"):
        if p.get("username") or p.get("password"):
            server["users"] = [{"user":p.get("username") or "","pass":p.get("password") or ""}]
        proto = "socks"
    else:
        raise ValueError("UNSUPPORTED_PROTOCOL")
    return {"protocol":proto,"settings":{"servers":[server]},"streamSettings":stream}


def build_outbound(p: dict) -> dict | None:
    try:
        return _outbound_checked(p)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None


# ---------------------------------------------------------------- xray process
def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(proc: subprocess.Popen, port: int, timeout: float = 5.0) -> bool:
    """Wait until OUR xray answers a SOCKS5 greeting on the port.
    Bails out immediately if the process died (bad config)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4) as s:
                s.settimeout(0.4)
                s.sendall(b"\x05\x01\x00")          # SOCKS5 hello, no-auth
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


@contextmanager
def xray_proxy(p: dict):
    outbound = build_outbound(p)
    if outbound is None:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="xray_") as tmp:
        cfg_path = Path(tmp) / "c.json"
        for _attempt in range(XRAY_START_ATTEMPTS):
            if STOP.is_set() or deadline_exceeded():
                break
            port = free_port()                      # fresh port each attempt
            cfg = {
                "log": {"loglevel": "none"},
                "inbounds": [{
                    "port": port, "listen": "127.0.0.1",
                    "protocol": "socks", "settings": {"udp": False},
                }],
                "outbounds": [outbound],
            }
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            if _attempt == 0:
                try:
                    validation = subprocess.run([XRAY_BIN, "run", "-test", "-c", str(cfg_path)],
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=XRAY_START_TIMEOUT)
                    if validation.returncode:
                        raise CoreConfigError("CORE_CONFIG_REJECTED")
                except subprocess.TimeoutExpired as exc:
                    raise CoreConfigError("CORE_CONFIG_CHECK_TIMEOUT") from exc
            proc = subprocess.Popen(
                [XRAY_BIN, "run", "-c", str(cfg_path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if wait_port(proc, port, XRAY_START_TIMEOUT):
                proxy_url = f"socks5h://127.0.0.1:{port}"
                try:
                    yield {"http": proxy_url, "https": proxy_url}
                finally:
                    _terminate(proc)
                return
            _terminate(proc)                        # died or port stolen -> retry
        yield None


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
            digest_response = requests.get(url + ".dgst", headers=HEADERS, proxies=FETCH_PROXIES, timeout=(10, 30))
            digest_response.raise_for_status()
            expected = re.search(r"(?im)^\s*SHA(?:2-)?256\s*[:=]\s*([a-f0-9]{64})\s*$", digest_response.text)
            if expected is None or hashlib.sha256(data).hexdigest().lower() != expected.group(1).lower():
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


def socks_support_available() -> bool:
    try:
        import socks  # noqa: F401
        return True
    except ImportError:
        return False


# ---------------------------------------------------------------- results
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
    kbps: float              # KB/s (bytes/1000 per second); 0.0 if nothing arrived
    received: int            # bytes actually downloaded (<= SPEED_TEST_BYTES)
    seconds: float           # wall-clock seconds (incl. connect/TLS setup)
    complete: bool           # full 100 KB arrived within the 3 s target


@dataclass
class Outcome:
    alive: bool
    enrich: EnrichResult | None = None
    speed: SpeedResult | None = None
    reason: str = "PASS"


# ---------------------------------------------------------------- tests
def _probe_get(url, **kwargs):
    session = getattr(_LOCAL, "session", None)
    return session.get(url, **kwargs) if session is not None else requests.get(url, **kwargs)


def endpoint_check(proxies: dict) -> bool:
    """Any expected-status probe passing = alive. One full retry round."""
    for _round in range(ENDPOINT_ROUNDS):
        for url, expected, marker in TEST_ENDPOINTS:
            if STOP.is_set() or deadline_exceeded():
                return False
            try:
                r = _probe_get(url, proxies=proxies, timeout=TEST_TIMEOUT,
                                 allow_redirects=False)
            except requests.RequestException:
                continue
            if r.status_code != expected:
                continue
            if marker and marker not in (r.text or "").lower():
                continue
            return True
    return False


def speed_check(proxies: dict) -> SpeedResult:
    """Download 100 KB through the SAME xray session; target 3 seconds.

    Called right after the endpoint probe passes (same worker, same session —
    no extra step, no extra concurrency). Partial downloads still count:
    speed = bytes received / elapsed wall-clock time.
    """
    start = time.monotonic()
    received = 0
    try:
        with _probe_get(SPEED_TEST_URL, headers=HEADERS, proxies=proxies,
                          timeout=(SPEED_TIMEOUT, SPEED_TIMEOUT), stream=True) as r:
            r.raise_for_status()
            for chunk in r.iter_content(SPEED_CHUNK):
                received += len(chunk)
                if (received >= SPEED_TEST_BYTES
                        or time.monotonic() - start >= SPEED_TIMEOUT
                        or STOP.is_set() or deadline_exceeded()):
                    break
    except requests.RequestException:
        pass                                  # keep whatever bytes arrived
    elapsed = max(time.monotonic() - start, 1e-6)
    received = min(received, SPEED_TEST_BYTES)
    return SpeedResult(
        kbps=(received / 1000.0) / elapsed,
        received=received,
        seconds=elapsed,
        complete=received >= SPEED_TEST_BYTES and elapsed <= SPEED_TIMEOUT,
    )


def _normalize_for_match(s: str) -> str:
    return (
        s.replace("\u2018", "'").replace("\u2019", "'")
         .replace("\u02BC", "'").lower()
    )


def _gemini_normalize(body: str) -> str:
    body = unescape(body or "")
    body = body.replace("\\u0027", "'").replace("\\x27", "'").replace("\\u2019", "'")
    return _normalize_for_match(body)


def _response_excerpt(body: str, marker: str | None = None) -> str:
    text = re.sub(r"\s+", " ", unescape(body or "")).strip()
    if not text:
        return "<empty response body>"
    if marker:
        lower_text = _normalize_for_match(text)
        lower_marker = _normalize_for_match(marker)
        pos = lower_text.find(lower_marker)
        if pos >= 0:
            start = max(0, pos - 100)
            end = min(len(text), pos + len(marker) + 180)
            return text[start:end][:BODY_PREVIEW_CHARS]
    return text[:BODY_PREVIEW_CHARS]


def gemini_request(proxies: dict) -> SiteResult:
    try:
        r = _probe_get(GEMINI_TEST_URL, headers=GEMINI_HEADERS, proxies=proxies,
                         timeout=GEMINI_TIMEOUT, allow_redirects=True)
    except requests.RequestException as e:
        return SiteResult(False, f"Unreachable: {type(e).__name__}",
                          "unreachable", f"request_exception={type(e).__name__}")
    body = r.text or ""
    norm = _gemini_normalize(body)
    final = urlparse(r.url)
    host = (final.hostname or "").lower()
    fpath = final.path.lower()
    marker = next((m for m in GEMINI_BLOCK_MARKERS
                   if _normalize_for_match(m) in norm), None)
    details = (
        f"HTTP {r.status_code} | final_host={host} | "
        f"content_type={r.headers.get('Content-Type', 'unknown')}"
    )
    if (host.startswith(("consent.google.", "sorry.google."))
            or fpath.startswith("/sorry") or "unusual traffic" in norm):
        return SiteResult(False, f"Challenge/consent page ({host})", "challenge", details)
    if marker:
        return SiteResult(False, "Geo-blocked", "blocked",
                          details + f" | matched_marker={marker!r}")
    if r.status_code >= 400:
        return SiteResult(False, f"HTTP {r.status_code}", "http_error", details)
    if 200 <= r.status_code < 300 and host == "gemini.google.com" and "gemini" in norm and "text/html" in r.headers.get("Content-Type", "").lower():
        return SiteResult(True, f"Gemini landing page reachable (HTTP {r.status_code})", "allowed", f"HTTP {r.status_code}; expected host")
    return SiteResult(False, f"Unexpected HTTP {r.status_code}", "other", details)


def geo_lookup(proxies: dict) -> str | None:
    try:
        with _probe_get(GEO_TRACE_URL, proxies=proxies, timeout=GEO_TIMEOUT) as r:
            if r.status_code == 200:
                fields = dict(ln.split("=",1) for ln in r.text.splitlines() if "=" in ln)
                cc = (fields.get("loc") or "").strip().upper()
                if re.fullmatch(r"[A-Z]{2}",cc):
                    return cc
    except requests.RequestException:
        pass
    return None


def enrich_with_proxies(proxies: dict) -> EnrichResult:
    gemini = gemini_request(proxies)
    country = geo_lookup(proxies)
    return EnrichResult(gemini, country)


def test_worker(p: dict, do_endpoint: bool, do_enrich: bool) -> Outcome:
    _check_stop()
    with xray_proxy(p) as proxies, requests.Session() as session:
        session.trust_env = False
        _LOCAL.session = session
        if proxies is None:
            _check_stop()
            return Outcome(False, reason="STARTUP_FAILED")
        speed: SpeedResult | None = None
        if do_endpoint:
            if not endpoint_check(proxies):
                _check_stop()
                return Outcome(False, reason="ENDPOINT_FAILED")
            # 100 KB / 3 s speed probe: SAME xray session, SAME worker.
            # Part of step 2 — not an extra step, no extra concurrency.
            speed = speed_check(proxies)
        elif do_enrich:
            # Enrich-only mode: cheap liveness probe so dead nodes get DEAD,
            # not a misleading NOGEMINI.
            if not endpoint_check(proxies):
                _check_stop()
                return Outcome(False, EnrichResult.make_dead("Endpoint probe failed"), reason="ENDPOINT_FAILED")
        if not do_enrich or STOP.is_set() or deadline_exceeded():
            return Outcome(True, speed=speed)
        try:
            res = enrich_with_proxies(proxies)      # same session as step 2
        except Exception as e:
            res = EnrichResult(SiteResult(False, f"Test exception: {type(e).__name__}",
                                          "other"))
        return Outcome(True, res, speed)


# ---------------------------------------------------------------- progress / io
def _render_bar(prefix: str, done: int, total: int, start: float, extra: str) -> None:
    pct = done / total if total else 1.0
    filled = int(30 * pct)
    bar = "█" * filled + "░" * (30 - filled)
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
    path.write_text("\n".join(uris) + ("\n" if uris else ""), encoding="utf-8")


class LineWriter:
    """Incremental, crash-safe output. Flush per line, fsync once on close."""

    def __init__(self, path: Path):
        self._f = path.open("w", encoding="utf-8", newline="\n")

    def write(self, line: str) -> None:
        self._f.write(line + "\n")
        self._f.flush()

    def __enter__(self) -> LineWriter:
        return self

    def __exit__(self, *exc) -> bool:
        try:
            self._f.flush()
            os.fsync(self._f.fileno())
        finally:
            self._f.close()
        return False


def _write_speed_log(path: Path, entries: list[tuple[str, SpeedResult]]) -> None:
    ordered = sorted(entries, key=lambda t: t[1].kbps, reverse=True)   # fastest first
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, (uri, s) in enumerate(ordered, 1):
            state = "full" if s.complete else ("partial or late" if s.received else "no data")
            f.write(f"[{i}] {s.kbps:9.1f} KB/s  {s.received:6d}/{SPEED_TEST_BYTES} B  "
                    f"{s.seconds:4.2f}s  {state}\n")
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
                  "| PASS | FAIL | Unsupported | Skipped |", "|---|---|---|---|",
                  f"| {ep['pass']} | {ep['fail']} | {ep['unsupported']} | {ep['skipped']} |", ""]
    sp = SUMMARY.get("speed")
    if sp:
        lines += ["### Download speed (100 KB, 3 s target)", "",
                  f"- Tested: {sp['tested']} | Full: {sp['complete']} | No data: {sp['no_data']}",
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


# ---------------------------------------------------------------- interactive (local only)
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


# ---------------------------------------------------------------- step runs
def run_source_fetch() -> list[tuple[str, dict]] | None:
    log("[Step 1] Fetch")
    try:
        urls = load_urls()
    except FileNotFoundError as e:
        log(f"[Step 1] ERROR: {e}")
        return None
    if not urls:
        log(f"[Step 1] ERROR: {LINKS_FILE} contains no URLs.")
        return None

    results: dict[str, tuple[bool, str]] = {}
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futs = {ex.submit(fetch_with_retries, u): u for u in urls}
        for f in as_completed(futs):
            results[futs[f]] = f.result()

    raw_uris: list[str] = []
    failures: list[tuple[str, str]] = []
    for url in urls:
        ok, content = results[url]
        if not ok:
            failures.append((url, content))
            log(f"[Step 1]   FAILED source={_uri_id(url)}: {content}")
            continue
        extracted = extract_configs(normalize_to_text(content))
        log(f"[Step 1]   {len(extracted):5d} configs  source={_uri_id(url)}")
        raw_uris.extend(extracted)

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
    configs, skipped = load_configs_from_file(path)
    log(f"[Step 1] Loaded {len(configs)} unique configs")
    if skipped:
        log(f"[Step 1]   Skipped: " + ", ".join(f"{k}={v}" for k, v in skipped.most_common()))
    if any("(parse failed)" in k for k in skipped):
        log(f"[Step 1]   Parse-failure samples: {LOG_DIR / 'parse_failed.txt'}")
    _write(ALIVE_DIR / "all.txt", [canonical_uri(u, p) for u, p in configs])
    log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")
    SUMMARY["source"] = {"custom_file": str(path), "raw": len(extract_configs(normalize_to_text(path.read_text(encoding="utf-8-sig")))),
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
    testable = []
    reasons = Counter()
    for u, p in configs:
        try:
            _outbound_checked(p)
            testable.append((u,p))
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as e:
            reason = str(e) if re.fullmatch(r"[A-Z_]+", str(e)) else "INVALID_CONFIG"
            reasons[reason] += 1
    unsupported = len(configs) - len(testable)
    if unsupported:
        log(f"[{label}]   {unsupported} configs skipped (unsupported protocol/network/plugin)")
    if not testable:
        log(f"[{label}] Nothing testable.")
        if do_endpoint:
            _write(ALIVE_DIR / "working.txt", [])
            _write(LOG_DIR / "speed_test.txt", [])
            SUMMARY["endpoint"] = {"pass":0,"fail":0,"unsupported":unsupported,"skipped":0,"reasons":dict(reasons)}
        if do_enrich:
            _write(ALIVE_DIR / "enriched.txt", [])
            _write(LOG_DIR / "enrich_checks.txt", [])
            SUMMARY["enrich"] = {"gemini":{k:0 for k in ("GEMINI","NOGEMINI","GEMERR")},"dead":0,"skipped":0,"reasons":dict(reasons)}
        return []

    log(f"[{label}] Testing {len(testable)} configs (workers={args.workers})...")

    passed_pairs: list[tuple[str, dict]] = []
    enriched_pairs: list[tuple[str, dict]] = []
    diag_entries: list[tuple[str, EnrichResult, SpeedResult | None]] = []
    speed_entries: list[tuple[str, SpeedResult]] = []
    passed = failed = skipped_budget = dead = idx = 0
    speed_sum = 0.0
    speed_n = 0
    gtags: Counter = Counter()
    start = time.time()

    with ExitStack() as stack:
        ww = stack.enter_context(LineWriter(ALIVE_DIR / "working.txt")) if do_endpoint else None
        ew = stack.enter_context(LineWriter(ALIVE_DIR / "enriched.txt")) if do_enrich else None
        ex = stack.enter_context(ThreadPoolExecutor(max_workers=args.workers))
        futures = {}
        queue = iter(testable)
        def fill():
            while len(futures) < args.workers and not STOP.is_set() and not deadline_exceeded():
                item = next(queue, None)
                if item is None: break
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
                except CoreConfigError as e:
                    failed += 1
                    reasons[str(e)] += 1
                except Exception as e:
                    failed += 1
                    reasons["WORKER_ERROR"] += 1
                    _endline()
                    log(f"[{label}]   ERR id={_uri_id(uri)}: {type(e).__name__}")
                else:
                    reasons[outcome.reason] += 1
                    if outcome.speed is not None:
                        speed_entries.append((uri, outcome.speed))
                        if outcome.speed.received > 0:
                            speed_sum += outcome.speed.kbps
                            speed_n += 1
                    if do_endpoint:
                        if outcome.alive:
                            passed += 1
                            # Emit vmess share links in strict
                            # 'vmess://<base64(JSON)>' form: no '#fragment'.
                            out_uri = canonical_uri(uri, p)
                            passed_pairs.append((out_uri, p))
                            ww.write(out_uri)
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
                extra_parts = []
                if do_endpoint:
                    extra_parts.append(f"PASS {passed} FAIL {failed}")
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
    if do_endpoint:
        log(f"[{label}] Endpoint: PASS {passed}  FAIL {failed}  "
            f"UNSUPPORTED {unsupported}  SKIPPED {skipped_budget}  ({elapsed:.0f}s)")
        log(f"[{label}] Saved: {ALIVE_DIR / 'working.txt'}")
        SUMMARY["endpoint"] = {"pass": passed, "fail": failed,
                               "unsupported": unsupported, "skipped": skipped_budget, "reasons":dict(reasons)}
    if do_endpoint:
        speed_path = LOG_DIR / "speed_test.txt"
        _write_speed_log(speed_path, speed_entries)
        oks = [s.kbps for _, s in speed_entries if s.received > 0]
        full = sum(1 for _, s in speed_entries if s.complete)
        no_data = sum(1 for _, s in speed_entries if s.received == 0)
        SUMMARY["speed"] = {
            "tested": len(speed_entries), "complete": full, "no_data": no_data,
            "avg_kbps": round(statistics.mean(oks), 1) if oks else 0.0,
            "median_kbps": round(statistics.median(oks), 1) if oks else 0.0,
            "max_kbps": round(max(oks), 1) if oks else 0.0,
        }
        sp = SUMMARY["speed"]
        log(f"[{label}] Speed (100KB/3s): avg {sp['avg_kbps']}  median {sp['median_kbps']}  "
            f"max {sp['max_kbps']} KB/s  |  full {full}/{len(speed_entries)}  no-data {no_data}")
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
            "dead": dead, "skipped": skipped_budget, "reasons":dict(reasons),
        }
    return enriched_pairs if do_enrich else passed_pairs


# ---------------------------------------------------------------- pipeline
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
        log("Example:  python proxy-pipeline.py --steps '1+2+3'")
        return None
    if steps & {STEP_ENDPOINT, STEP_ENRICH} and STEP_SOURCE not in steps:
        log("ERROR: a source step (1) is required when running tests.")
        return None
    return steps


def run_pipeline(args: argparse.Namespace, steps: set[int]) -> int:
    global FETCH_PROXIES, ALLOW_INSECURE, DEADLINE
    ensure_dirs()
    pipeline_start = time.time()
    SUMMARY.clear()
    SUMMARY["steps"] = sorted(steps)
    STOP.clear()
    DEADLINE = None
    FETCH_PROXIES = None
    # Clear only artifacts produced by selected steps, never an input file.
    selected = [ALIVE_DIR / "all.txt", LOG_DIR / "parse_failed.txt", LOG_DIR / "failed.txt", LOG_DIR / "summary.json", LOG_DIR / "fatal.txt"]
    if STEP_ENDPOINT in steps: selected += [ALIVE_DIR / "working.txt", LOG_DIR / "speed_test.txt"]
    if STEP_ENRICH in steps: selected += [ALIVE_DIR / "enriched.txt", LOG_DIR / "enrich_checks.txt"]
    # Resolve the interactive source before cleaning old artifacts. A user can
    # select a prior working.txt or all.txt as the next run's input.
    interactive_choice = None
    if not args.custom_file and IS_TTY and not IN_CI and not args.steps and not os.environ.get("PROXY_STEPS"):
        interactive_choice = prompt_source()
        if interactive_choice is None:
            return 1
    custom = Path(args.custom_file).resolve() if args.custom_file else (interactive_choice[1].resolve() if interactive_choice and interactive_choice[1] else None)
    for output in selected:
        if custom == output.resolve() or (args.custom_file and (SCRIPT_DIR / args.custom_file).resolve() == output.resolve()):
            continue
        output.unlink(missing_ok=True)

    fetch_proxy = args.fetch_proxy or os.environ.get("FETCH_PROXY") or ""
    if fetch_proxy:
        FETCH_PROXIES = {"http": fetch_proxy, "https": fetch_proxy}
        log("Fetch proxy configured (address redacted)")
    ALLOW_INSECURE = args.allow_insecure
    if args.time_budget and args.time_budget > 0:
        DEADLINE = time.monotonic() + args.time_budget * 60
        log(f"Time budget: {args.time_budget:g} minutes")

    # ---- Step 1: source ----
    if args.custom_file:
        path = Path(args.custom_file)
        if not path.exists():
            path = SCRIPT_DIR / args.custom_file
        if not path.exists():
            log(f"ERROR: custom file not found: {args.custom_file}")
            return 1
        loaded = run_source_custom(path)
    elif interactive_choice is not None:
        choice = interactive_choice
        if choice is None:
            log("Source cancelled — aborting.")
            return 1
        kind, path = choice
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

    # ---- Steps 2/3 ----
    if steps & {STEP_ENDPOINT, STEP_ENRICH}:
        if not socks_support_available():
            log("ERROR: SOCKS proxy support is missing.")
            log("       Install it with: python -m pip install 'requests[socks]'")
            return 1
        if not ensure_xray_ready(auto_install=not args.no_install_xray):
            return 1
        result = run_tests(current, STEP_ENDPOINT in steps, STEP_ENRICH in steps, args)
        if result is None:
            return 1
        current = result

    write_summary_files(time.time() - pipeline_start)
    log(f"Pipeline complete. Final configs: {len(current)}")
    return 130 if STOP.is_set() else 0


# ---------------------------------------------------------------- main
def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Proxy config pipeline: source -> endpoint test -> enrich (CI-friendly)."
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
                        help="Honor allowInsecure=1 links (self-signed certs). "
                             "Off by default; enables MITM-able tests for those nodes.")
    parser.add_argument("--no-install-xray", action="store_true",
                        help="Do not auto-download xray when it is missing.")
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    if not math.isfinite(args.time_budget) or args.time_budget < 0:
        parser.error("--time-budget must be finite and nonnegative")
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
        ensure_dirs()
        fatal_log = LOG_DIR / "fatal.txt"          # separate from fetch failed.txt
        fatal_log.write_text(type(e).__name__ + "\n", encoding="utf-8")
        log(f"Fatal error: {type(e).__name__}")
        log(f"Traceback logged to: {fatal_log}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
