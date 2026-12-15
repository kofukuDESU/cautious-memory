#!/usr/bin/env python3
"""Proxy config scanner — simplified, no-retry edition.
Pipeline
1 = Source   : subscription URLs (sub_links.txt) and/or a local config file
2 = Endpoint : single-pass multi-endpoint HTTPS probes + egress/geo fingerprint
               + ONE 200 KB download probe on ONE xray session per config
3 = Enrich   : geolocation only (country code). No Gemini / site checks.
PASS rule (step 2)
* TEST_ENDPOINTS are tried in list order until ENDPOINT_CONFIRM_ENDPOINTS of
  them answer as expected; the remaining links are not tested. It also stops
  once the remaining links can no longer reach that number.
* exit IP differs from this machine's own exit IP.
* the full 200 KB probe completes within 3.0 s wall clock (single download,
  no mirror fallback, no retry). Raw KB/s is logged but NOT gated.
No retries anywhere in the testing path: one xray start attempt, one endpoint
pass, one speed probe, one node attempt.
Certificates: Xray removed allowInsecure, so for TLS links that set it (and carry
no pin) the server certificate is fetched first. If it fails normal verification
its SHA-256 is pinned, and the saved link gets pcs= (pinSHA256= for Hysteria2).
Pins already in a link (pcs / pinSHA256, vcn) are honored.
Output (./ALIVE and ./logs)
all.txt / working.txt / enriched.txt
working_<proto>.txt / enriched_<proto>.txt  (per-protocol splits:
    vmess, vless, trojan, ss, hy2, socks5, socks4, http, ...)
enriched remark: {flag}-{CC}-{idx}-{speed}KB  (dead in enrich-only: {flag}-{CC}-DEAD-{idx})
logs/endpoint_checks.txt, endpoint_live.jsonl, speed_test.txt, enrich_checks.txt,
parse_failed.txt, failed.txt, fatal.txt, summary.json
Exit status 2: partial scan, zero results, or otherwise non-publishable scan. Previous
complete working/enriched outputs are preserved; new results use *.partial.txt.
Plain proxies: socks5://, socks4://, socks4a://, http://, https:// (host:port
required, optional user:pass@).
* socks4/socks4a: Xray's SOCKS outbound speaks only SOCKS5, so a local
  SOCKS5->SOCKS4 bridge sits between Xray and the proxy.
* https: TLS to the proxy. An unverifiable certificate is pinned (output gets
  allowInsecure=1 and pcs=); a proxy that does not speak TLS is tried as plain HTTP
  (output is rewritten to http://).
sub_links.txt: http(s) lines are auto-classified (explicit port + no path => proxy,
otherwise subscription). Force with 'proxy:<uri>' / 'sub:<url>' line prefixes.
Requires: Python 3.10+, requests; requests[socks] recommended.
Optional: aioquic, to pin certificates of QUIC links (Hysteria2, XHTTP over h3).
"""
from __future__ import annotations
import argparse, asyncio, base64, hashlib, io, ipaddress, json, math, os, platform, re, shutil
import selectors, socket, ssl, statistics, subprocess, sys, tempfile, threading, time, zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from contextlib import ExitStack, contextmanager, redirect_stdout
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator
from urllib.parse import parse_qs, quote, unquote, urlsplit
try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.poolmanager import PoolManager
    from urllib3.exceptions import NewConnectionError
except ImportError as exc:
    raise SystemExit("requests (and urllib3) are required: pip install requests") from exc
try:  # optional: only needed to read certificates of QUIC servers
    from aioquic.asyncio.client import connect as quic_connect
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.tls import verify_certificate
except ImportError:
    quic_connect = None
SCRIPT_DIR = Path(__file__).resolve().parent
LINKS_FILE = SCRIPT_DIR / "sub_links.txt"
ALIVE_DIR = Path("ALIVE")
LOG_DIR = Path("logs")
BIN_DIR = SCRIPT_DIR / "bin"
FETCH_TIMEOUT = (5, 20)
FETCH_WORKERS = 8
MAX_SUB_BYTES = 50_000_000
FETCH_PROXIES: dict | None = None
BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
HEADERS = {"User-Agent": BROWSER_UA}
XRAY_BIN = "xray"
XRAY_VERSION_STR = "unknown"
XRAY_START_TIMEOUT = 8.0
TEST_ENDPOINTS = [  # (url, expected status), tried in this order
    ("https://cp.cloudflare.com/generate_204", 204),
    ("https://www.gstatic.com/generate_204", 204),
]
TEST_TIMEOUT = (2, 3)
ENDPOINT_CONFIRM_ENDPOINTS = 1  # how many links must pass
ENDPOINT_BUDGET = 10.0
TEST_WORKERS = 40
# Single 200 KB probe; PASS = full payload within the wall-clock budget.
SPEED_TEST_BYTES = 300_000
SPEED_DEADLINE = 3.0
SPEED_READ_TIMEOUT = 1.0
SPEED_CHUNK = 8192
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=300000"
TRACE_URL = os.environ.get("TRACE_URL", "https://www.cloudflare.com/cdn-cgi/trace")
GEO_FALLBACK_URLS = ["https://ipinfo.io/country", "https://api.country.is/"]
GEO_TIMEOUT = 2
EGRESS_CHECK = True
DIRECT_IP: str | None = None
DIRECT_IP_SAMPLES = 3
STRICT_PARAMS = False
PROXY_CONNECT_TIMEOUT = 3.0   # TCP connect to a socks4 proxy / certificate probe
PROXY_HANDSHAKE_TIMEOUT = 3.0 # SOCKS4 reply / TLS handshake
BRIDGE_IDLE_TIMEOUT = 30.0
SOCKS_IMPL = "builtin"
STEP_SOURCE, STEP_ENDPOINT, STEP_ENRICH = 1, 2, 3
IS_TTY = sys.stdout.isatty()
IN_CI = bool(os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"))
STOP = threading.Event()
DEADLINE: float | None = None
SUMMARY: dict = {}
LAST_PARSE_ERROR = ""
MAX_DECODE_LAYERS = 3
def ensure_dirs() -> None:
    ALIVE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)
def deadline_exceeded() -> bool:
    return DEADLINE is not None and time.monotonic() >= DEADLINE
class TaskSkipped(Exception):
    pass
def _check_stop() -> None:
    if STOP.is_set() or deadline_exceeded():
        raise TaskSkipped()
def _uri_id(uri: str) -> str:
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()[:16]
def _sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()
def _classify_line(line: str) -> tuple[str, str]:  # fix: force prefixes + testable classification
    """Return (bucket, value): 'link' (inline proxy) or 'url' (subscription);
    value strips any proxy:/sub: force prefix."""
    low = line.lower()
    if low.startswith("proxy:"):
        return "link", line[6:].strip()
    if low.startswith("sub:"):
        return "url", line[4:].strip()
    m = CONFIG_RE.search(line)
    # an http proxy nested inside a subscription URL's query is not an inline link
    inline = bool(m) and (m.start() == 0 or not m.group(0).lower().startswith("http"))
    return ("link" if inline else "url"), line
def load_urls() -> tuple[list[str], list[str]]:
    if not LINKS_FILE.exists():
        raise FileNotFoundError(f"Links file not found: {LINKS_FILE}")
    urls, links, seen = [], [], set()
    for raw in LINKS_FILE.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line in seen:
            continue
        seen.add(line)
        bucket, value = _classify_line(line)  # fix: proxy:/sub: escape hatches
        (links if bucket == "link" else urls).append(value)
    return urls, links
def b64decode_lenient(data: str) -> bytes:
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
_GLUE = ".,;:!?'\""
_CLOSERS = ")]}"
def sanitize_uri(raw: str) -> str:
    """Parse-aware trim: keep legitimate trailing characters when the link
    already parses; only strip sentence glue / wrapper brackets when needed."""
    uri = raw.strip().strip("\u200b")
    if not uri:
        return uri
    head, sep, frag = uri.partition("#")
    frag = frag.strip()
    def rebuild(h: str) -> str:
        return h + ("#" + frag if sep else "")
    if parse_config(rebuild(head)) is not None:
        return rebuild(head)
    h = head
    while h and (h[-1] in _GLUE or h[-1] in _CLOSERS):
        h = h[:-1]
        if parse_config(rebuild(h)) is not None:
            return rebuild(h)
    return rebuild(head.rstrip(_GLUE + _CLOSERS))
def repair_uri(uri: str) -> str: #added from claude to fix ss:// issue that were vmess configs labeled as ss by source
    head, sep, frag = uri.partition("#")
    head = head.replace("&amp;", "&")
    if head[:5].lower() == "ss://":
        body = head[5:]
        if re.match(r"[0-9a-fA-F-]{36}@", body) and "encryption=" in body:
            head = "vless://" + body
        elif body.startswith(("eyJ", "ew")) and _vmess_json(body.split("?")[0]):
            head = "vmess://" + body
    return head + sep + frag
def extract_configs(text: str) -> list[str]:
    out = []
    for m in CONFIG_RE.finditer(text):
        uri = sanitize_uri(repair_uri(m.group(0)))
        if uri:
            out.append(uri)
    return out
def clean_inline(line: str) -> list[str]:
    """Inline links from sub_links.txt: repair, and pull links out of surrounding text."""
    uri = repair_uri(line)
    return [uri] if parse_config(uri) else extract_configs(line) or [line]
def fetch_once(url: str) -> tuple[bool, str]:
    try:
        with requests.get(url, headers=HEADERS, proxies=FETCH_PROXIES,
                          timeout=FETCH_TIMEOUT, stream=True) as r:
            r.raise_for_status()
            chunks, size = [], 0
            for chunk in r.iter_content(65536):
                size += len(chunk)
                if size > MAX_SUB_BYTES:
                    raise ValueError(f"subscription exceeds {MAX_SUB_BYTES:,}-byte size cap (received {size:,} bytes)")
                chunks.append(chunk)
            text = b"".join(chunks).decode("utf-8-sig").strip()
            return (True, text) if text else (False, "Empty response")
    except requests.HTTPError as e:
        return False, f"HTTPError: HTTP {e.response.status_code}" if e.response is not None else "HTTPError"
    except UnicodeError as e:
        return False, f"{type(e).__name__}: response is not UTF-8 (byte {e.start})"
    except requests.RequestException as e:
        return False, f"{type(e).__name__}: request failed (URL redacted)"
    except ValueError as e:
        return False, (f"ValueError: {e}" if str(e).startswith("subscription exceeds ")
                       else "ValueError: invalid request or response (details redacted)")
    except Exception as e:
        return False, type(e).__name__
def country_flag(code: str) -> str:
    code = (code or "").upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)
def set_remark(uri: str, new_remark: str, protocol: str) -> str:
    base = uri.split("#", 1)[0]
    if protocol == "vmess":
        raw = base.split("://", 1)[1]
        payload, sep, _q = raw.partition("?")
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
def canonical_protocol_name(proto: str) -> str:
    """Stable, filename-friendly protocol bucket (for per-protocol exports)."""
    p = (proto or "").lower().strip()
    if p in ("hy2", "hysteria2", "hysteria"):
        p = "hy2"
    elif p in ("socks", "socks5", "socks5h"):
        p = "socks5"
    elif p in ("socks4", "socks4a"):
        p = "socks4"
    elif p in ("http", "https"):
        p = "http"
    p = re.sub(r"[^a-z0-9_]", "", p)
    return p or "other"
def build_enriched_remark(res: "EnrichResult", idx: int,
                          speed: "SpeedResult | None" = None) -> str:
    cc = (res.country or "UN").upper()
    flag = country_flag(res.country)
    head = f"{flag}-{cc}" if flag else cc
    if res.dead:
        return f"{head}-DEAD-{idx:03d}"
    tail = f"-{speed.kbps:.0f}KB" if speed is not None and speed.received > 0 else ""
    return f"{head}-{idx:03d}{tail}"
CONFIG_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:vmess|vless|trojan|ssr|ss|hysteria2|hysteria|hy2|hy|tuic5|tuic"
    r"|wireguard|wg|anytls|socks5h|socks5|socks4a|socks4|socks)://[^\s\"'<>`]+"
    # http/https count as proxies only with an explicit port and no path, so
    # ordinary web links and subscription URLs are not picked up.
    r"|(?<![A-Za-z0-9+.=/-])https?://(?:[^\s/@?#\"'<>`]+@)?(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)"
    r":[0-9]{1,5}/?(?:\?(?:(?:allowInsecure|insecure|sni|pcs|vcn)=[A-Za-z0-9._,-]*&?)+)?"
    r"(?:#[^\s\"'<>`]*)?(?![A-Za-z0-9/?&=%:@_-])",
    re.IGNORECASE,
)
SOCKS5_SCHEMES = {"socks", "socks5", "socks5h"}
SOCKS4_SCHEMES = {"socks4", "socks4a"}
HTTP_SCHEMES = {"http", "https"}
PLAIN_PROXY_SCHEMES = SOCKS5_SCHEMES | SOCKS4_SCHEMES | HTTP_SCHEMES
TESTABLE_SCHEMES = {"vmess", "vless", "trojan", "ss", "hy2", "hysteria2"} | PLAIN_PROXY_SCHEMES
SUPPORTED_SCHEMES = TESTABLE_SCHEMES | {"ssr", "hysteria", "hy", "tuic", "tuic5",
                                        "wireguard", "wg", "anytls"}
PROTOCOL_BUCKETS = {canonical_protocol_name(s) for s in TESTABLE_SCHEMES}
CONNECTION_PARAMS = {
    "type", "security", "sni", "host", "path", "fp", "alpn", "flow", "servicename",
    "pbk", "sid", "spx", "headertype", "mode", "authority", "extra", "encryption",
    "allowinsecure", "aid", "scy", "obfs", "obfs-password", "plugin", "tls", "pcs", "vcn",
}
PARAM_ALIASES = {
    "publickey": "pbk", "public_key": "pbk", "pubkey": "pbk",
    "shortid": "sid", "short_id": "sid", "spiderx": "spx", "spider_x": "spx",
    "servername": "sni", "server_name": "sni", "peer": "sni", "fingerprint": "fp",
    "obfsparam": "host", "obfs_param": "host", "obfs-host": "host",
    "alterid": "aid", "alter_id": "aid",
    "service_name": "servicename",
    "header_type": "headertype", "network": "type",
    "allow_insecure": "allowinsecure", "insecure": "allowinsecure",
    "obfs_password": "obfs-password",
    "pinsha256": "pcs", "pinnedpeercertsha256": "pcs", "verifypeercertbyname": "vcn",
}
REMARK_PARAMS = {"remark", "remarks", "ps", "name", "alias", "label"}
IGNORED_PARAMS = {"tag", "group", "desc", "des", "description", "title", "note", "provider",
                  "uot", "tfo", "mld", "ed", "eh", "up", "down", "udp", "ip", "ipv6", "dns"}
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
def _as_str(value) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(_as_str(v) for v in value)
    return str(value)
def clean_pins(value) -> str:
    """Comma-separated SHA-256 hex digests; malformed entries are discarded."""
    pins = (re.sub(r"[:\s-]", "", v).lower() for v in _as_str(value).split(","))
    return ",".join(v for v in pins if re.fullmatch(r"[0-9a-f]{64}", v))
def normalize_params(raw: dict) -> tuple[dict, set[str]]:
    params, dropped = {}, set()
    for key, values in raw.items():
        lk = key.strip().lower()
        if not lk or not values or lk in REMARK_PARAMS:
            continue
        canon = PARAM_ALIASES.get(lk, lk)
        if canon in IGNORED_PARAMS:
            dropped.add(lk); continue
        if canon not in CONNECTION_PARAMS:
            if STRICT_PARAMS:
                raise ValueError(f"UNSUPPORTED_QUERY_FIELD:{lk}")
            dropped.add(lk); continue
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
        tls_raw = data.get("tls")
        t = str(tls_raw).strip().lower()
        tls = t if t in ("tls", "reality") else ("tls" if _truth(tls_raw) else "")
        known = {"v","ps","add","address","port","id","aid","scy","net","type","host","path",
                 "tls","sni","alpn","fp","servicename","mode","authority",
                 "allowinsecure","pbk","sid","spx","extra","pcs","vcn"}
        dropped = {k.lower() for k in data} - known
        return {"protocol": "vmess",
                "address": _as_str(data.get("add") or data.get("address")),
                "port": _safe_int(data.get("port")), "uuid": _as_str(data.get("id")),
                "alterId": _safe_int(data.get("aid")), "security": _as_str(data.get("scy") or "auto"),
                "network": network, "headerType": _as_str(data.get("type")),
                "host": _as_str(data.get("host")), "path": _as_str(data.get("path") or "/"),
                "tls": tls, "sni": _as_str(data.get("sni")), "alpn": alpn, "fp": _as_str(data.get("fp")),
                "remark": unquote(fragment) if fragment else _as_str(data.get("ps")),
                "serviceName": _as_str(data.get("serviceName") or data.get("servicename")
                                       or (data.get("path") if network.lower() == "grpc" else "")),
                "mode": _as_str(data.get("mode") or ("multi" if network.lower() == "grpc"
                                                     and data.get("type") == "multi" else "")),
                "authority": _as_str(data.get("authority")),
                "allowInsecure": _truth(data.get("allowInsecure") or data.get("allowinsecure")
                                        or data.get("insecure")),
                "pcs": clean_pins(data.get("pcs")), "vcn": _as_str(data.get("vcn")),
                "pbk": _as_str(data.get("pbk")), "sid": _as_str(data.get("sid")),
                "spx": _as_str(data.get("spx")), "extra": data.get("extra"),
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
    network = {"websocket": "ws", "ws": "ws", "http": "h2", "h2": "h2",
               "grpc": "grpc", "none": "tcp"}.get(obfs, obfs)
    tls = "tls" if _truth(_q(params, "tls", "0")) else ""
    return {"protocol": "vmess", "address": address, "port": port, "uuid": uuid,
            "alterId": _safe_int(_q(params, "aid", "0")), "security": method or "auto",
            "network": network, "tls": tls, "host": _q(params, "host"),
            "path": _q(params, "path", "/"), "serviceName": _q(params, "servicename"),
            "sni": _q(params, "sni"), "alpn": _q(params, "alpn"), "fp": _q(params, "fp"),
            "allowInsecure": _truth(_q(params, "allowinsecure")),
            "pcs": clean_pins(_q(params, "pcs")), "vcn": _q(params, "vcn"),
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
        "network": _q(params, "type", "tcp") or "tcp", "tls": security,
        "sni": _q(params, "sni"), "host": _q(params, "host"),
        "path": _q(params, "path", "/") or "/", "fp": _q(params, "fp"),
        "alpn": _q(params, "alpn"), "flow": _q(params, "flow"),
        "serviceName": _q(params, "servicename"), "pbk": _q(params, "pbk"),
        "sid": _q(params, "sid"), "spx": _q(params, "spx"),
        "headerType": _q(params, "headertype"), "mode": _q(params, "mode"),
        "authority": _q(params, "authority"), "extra": _q(params, "extra"),
        "encryption": _q(params, "encryption", "none"),
        "allowInsecure": _truth(_q(params, "allowinsecure", "0")),
        "pcs": clean_pins(_q(params, "pcs")), "vcn": _q(params, "vcn"),
        "obfs": _q(params, "obfs"), "obfsPassword": _q(params, "obfs-password"),
        "_params": params, "_dropped": dropped,
    }
    if protocol in ("hy2", "hysteria2"):
        result["network"] = "hysteria"
    if protocol in PLAIN_PROXY_SCHEMES:
        result["username"] = unquote(p.username or "")
        result["password"] = unquote(p.password or "")
    if protocol in HTTP_SCHEMES:
        if p.path not in ("", "/"):
            return None  # a web page, not a proxy
        result["network"] = "tcp"
        result["tls"] = "tls" if protocol == "https" else ""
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
    try:
        body = uri[len("ss://"):].split("#", 1)[0]
        remark = unquote(uri.partition("#")[2])
        if "?" in body:
            body, query = body.split("?", 1)
            params, dropped = normalize_params(parse_qs(query, keep_blank_values=True))
        else:
            params, dropped = {}, set()
        base = {"protocol": "ss", "remark": remark, "_params": params, "_dropped": dropped,
                "plugin": _q(params, "plugin", ""), "obfs": _q(params, "obfs"),
                "network": _q(params, "type", "tcp") or "tcp", "tls": _q(params, "security", ""),
                "sni": _q(params, "sni", ""), "host": _q(params, "host", ""),
                "path": _q(params, "path", "") or "/", "fp": _q(params, "fp", ""),
                "alpn": _q(params, "alpn", ""),
                "allowInsecure": _truth(_q(params, "allowinsecure", "0")),
                "pcs": clean_pins(_q(params, "pcs")), "vcn": _q(params, "vcn"),
                "serviceName": _q(params, "servicename"), "mode": _q(params, "mode"),
                "extra": _q(params, "extra")}
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]
            userinfo = unquote(userinfo)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            else:
                decoded = b64decode_lenient(userinfo).decode("utf-8")
                if ":" not in decoded:
                    return None
                method, password = decoded.split(":", 1)
        else:
            decoded = b64decode_lenient(unquote(body)).decode("utf-8")
            method_pass, hostport = decoded.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]
            method, password = method_pass.split(":", 1)
        address, port = _split_host_port(hostport)
        if not address or not method or not (0 < port < 65536):
            return None
        return {**base, "address": address, "port": port, "method": method, "password": password}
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
            for part in host.split("."))
def parse_config(uri: str) -> dict | None:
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
            LAST_PARSE_ERROR = ("UNPARSEABLE_PAYLOAD" if p is None
                else "INVALID_HOST" if not _valid_host(p.get("address"))
                else "INVALID_PORT")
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
    if p.get("_opaque"):
        return ("opaque", uri.partition("#")[0])
    auth = _as_str(p.get("uuid") or p.get("password") or "")
    return (
        _as_str(p.get("protocol", "")), _as_str(p.get("address") or "").lower(),
        _as_str(p.get("port") or ""), _sha(auth)[:16] if auth else "",
        _as_str(p.get("network") or "tcp").lower(), _as_str(p.get("tls") or "none").lower(),
        _as_str(p.get("sni") or "").lower(), _as_str(p.get("host") or "").lower(),
        _as_str(p.get("path") or ""), _as_str(p.get("serviceName") or ""),
        _as_str(p.get("method") or ""), _as_str(p.get("alterId") or 0),
        _as_str(p.get("security") or ""), _as_str(p.get("flow") or ""),
        _as_str(p.get("encryption") or ""), _as_str(p.get("headerType") or ""),
        _as_str(p.get("mode") or ""), _as_str(p.get("authority") or ""),
        _as_str(p.get("pbk") or ""), _as_str(p.get("sid") or ""), _as_str(p.get("spx") or ""),
        _as_str(p.get("fp") or ""), _as_str(p.get("alpn") or "").lower(),
        _as_str(p.get("allowInsecure") or ""), _as_str(p.get("extra") or ""),
        _as_str(p.get("plugin") or ""), _as_str(p.get("obfs") or ""), #Changed by claude
        _as_str(p.get("obfsPassword") or ""), _as_str(p.get("pcs") or ""),
        _as_str(p.get("vcn") or ""),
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
def build_stream(p: dict) -> dict:
    network = (p.get("network") or "tcp").lower()
    network = {"raw": "tcp", "websocket": "ws", "splithttp": "xhttp"}.get(network, network)
    tls = (p.get("tls") or "none").lower()
    host, path = p.get("host") or "", p.get("path") or "/"
    if network not in {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "hysteria"}:
        raise ValueError("UNSUPPORTED_TRANSPORT")
    if tls not in {"none", "tls", "reality"}:
        raise ValueError("UNSUPPORTED_SECURITY")
    if tls == "reality" and (not p.get("pbk") or network not in {"tcp", "grpc", "xhttp"}):
        raise ValueError("INVALID_REALITY")
    stream = {"network": network, "security": tls}
    if network in {"ws", "httpupgrade"}:
        settings = {"path": path}
        if host:
            settings["host"] = host
        stream["wsSettings" if network == "ws" else "httpupgradeSettings"] = settings
    elif network == "grpc":
        gs = {"serviceName": p.get("serviceName") or ""}
        if p.get("mode") == "multi":
            gs["multiMode"] = True
        if p.get("authority"):
            gs["authority"] = p["authority"]
        stream["grpcSettings"] = gs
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
        # never emit allowInsecure: Xray rejects the whole config
        if p.get("pcs"):
            ts["pinnedPeerCertSha256"] = p["pcs"]
        if p.get("vcn"):
            ts["verifyPeerCertByName"] = p["vcn"]
        stream["tlsSettings"] = ts
    elif tls == "reality":
        rs = {"fingerprint": p.get("fp") or "chrome", "publicKey": p["pbk"]}
        for src, dst in (("sni", "serverName"), ("sid", "shortId"), ("spx", "spiderX")):
            if p.get(src):
                rs[dst] = p[src]
        stream["realitySettings"] = rs
    return stream
def _is_private_host(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        name = address.lower().rstrip(".")
        return "." not in name or name.endswith((".lan", ".local", ".localhost", ".internal", ".home.arpa"))
    return ip.is_private or ip.is_loopback or ip.is_link_local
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
    if proto == "ss" and _as_str(p.get("obfs")).lower() not in ("", "none"):
        raise ValueError("UNSUPPORTED_SS_OBFS")
    if proto in ("hy2", "hysteria2") and (p.get("obfs") or p.get("obfsPassword")):
        raise ValueError("UNSUPPORTED_HY2_OBFS")
    if p.get("headerType") not in (None, "", "none", "http", "multi", "gun"):
        raise ValueError("UNSUPPORTED_HEADER_TYPE")
    if p.get("extra") and (p.get("network") or "").lower() not in {"xhttp", "splithttp"}:
        raise ValueError("UNSUPPORTED_TRANSPORT_EXTRA")
    stream = build_stream(p)
    # Xray refuses these outright (vless may use its own "encryption" instead of TLS)
    if (stream["security"] == "none" and not _is_private_host(p["address"])
            and (proto == "trojan" or proto == "vless" and (p.get("encryption") or "none") == "none")):
        raise ValueError("UNSUPPORTED_PLAINTEXT_TO_PUBLIC_ADDRESS")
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
    elif proto in PLAIN_PROXY_SCHEMES:
        # socks4 never reaches Xray as-is: xray_proxy() points it at the local bridge.
        if proto in SOCKS4_SCHEMES:  # fix: SOCKS4 has no password auth; userid must be NUL-free
            if p.get("password"):
                raise ValueError("UNSUPPORTED_SOCKS4_PASSWORD")
            if "\x00" in (p.get("username") or ""):
                raise ValueError("INVALID_AUTH")
        if p.get("username") or p.get("password"):
            server["users"] = [{"user": p.get("username") or "", "pass": p.get("password") or ""}]
        if proto in HTTP_SCHEMES:
            proto = "http"
            if stream["security"] == "tls":
                ts = stream["tlsSettings"]
                ts["alpn"] = ["http/1.1"]
        else:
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
    try:
        _outbound_checked(p)
        return "ok", ""
    except ValueError as e:
        code = str(e).split(":")[0]
        return ("unsupported", code) if code.startswith("UNSUPPORTED") else ("invalid", code)
    except (TypeError, KeyError, AttributeError, OverflowError) as e:
        return "invalid", type(e).__name__
def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
def wait_port(proc: subprocess.Popen, port: int, timeout: float = 5.0) -> bool:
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
@dataclass
class ProxyHandle:
    ok: bool
    port: int | None = None
    reason: str = ""
    detail: str = ""
    mode: str = ""  # "http": an https:// proxy turned out to be plain HTTP
    pin: str = ""   # certificate SHA-256 captured by this scan
CONFIG_ERROR_MARKERS = ("failed to parse", "invalid config", "unknown field", "cannot unmarshal",
                        "error unmarshalling", "invalid json", "unsupported", "not found in",
                        "failed to build")
def _classify_xray_error(text: str) -> str:
    low = (text or "").lower()
    return "CORE_CONFIG_REJECTED" if any(m in low for m in CONFIG_ERROR_MARKERS) else "STARTUP_FAILED"
# ---- SOCKS4 bridge: Xray --SOCKS5--> 127.0.0.1 --SOCKS4--> remote proxy ----
class Socks4Bridge:
    def __init__(self, p: dict):
        self.server = (p["address"], int(p["port"]))
        self.remote_dns = p["protocol"] == "socks4a"
        self.userid = (p.get("username") or "").encode("utf-8")
        self.port = 0
        self._socks: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._closed = False
        self._thread: threading.Thread | None = None  # fix: guard __exit__ if __enter__ failed
    def __enter__(self) -> "Socks4Bridge":
        listener = self._track(socket.socket())
        try:  # fix: don't leak the listener socket if bind/listen fails
            listener.bind(("127.0.0.1", 0))
            listener.listen(32)
        except OSError:
            self._drop(listener)
            raise
        self._listener = listener
        listener.settimeout(0.2)
        self.port = listener.getsockname()[1]
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()
        return self
    def __exit__(self, *exc) -> bool:
        with self._lock:
            self._closed = True
            socks = list(self._socks)
            self._socks.clear()
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()
        if self._thread is not None:
            self._thread.join(timeout=1)
        return False
    def _track(self, sock: socket.socket) -> socket.socket:
        with self._lock:
            if self._closed:
                sock.close()
                raise OSError("bridge closed")
            self._socks.add(sock)
        return sock
    def _drop(self, sock: socket.socket) -> None:
        with self._lock:
            self._socks.discard(sock)
        sock.close()
    def _accept(self) -> None:
        while not self._closed:
            try:
                client, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._track(client)
            except OSError:
                break
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()
    def _serve(self, client: socket.socket) -> None:
        upstream = None
        try:
            client.settimeout(PROXY_CONNECT_TIMEOUT + PROXY_HANDSHAKE_TIMEOUT)
            host, port = self._read_socks5_request(client)
            try:
                upstream = self._track(socket.create_connection(self.server, PROXY_CONNECT_TIMEOUT))
                self._socks4_connect(upstream, host, port)
            except (OSError, Socks5Error):
                client.sendall(b"\x05\x01\x00\x01" + bytes(6))  # general failure
                return
            client.sendall(b"\x05\x00\x00\x01" + bytes(6))
            self._relay(client, upstream)
        except (OSError, ValueError, KeyError, Socks5Error):
            pass
        finally:
            self._drop(client)
            if upstream is not None:
                self._drop(upstream)
    @staticmethod
    def _read_socks5_request(client: socket.socket) -> tuple[str, int]:
        ver, count = _recv_exact(client, 2)
        _recv_exact(client, count)
        if ver != 5:
            raise Socks5Error("not SOCKS5")
        client.sendall(b"\x05\x00")
        ver, cmd, _rsv, atyp = _recv_exact(client, 4)
        if ver != 5 or cmd != 1:
            raise Socks5Error("only CONNECT is supported")
        if atyp == 3:
            host = _recv_exact(client, _recv_exact(client, 1)[0]).decode("ascii")
        else:
            size, family = {1: (4, socket.AF_INET), 4: (16, socket.AF_INET6)}[atyp]
            host = socket.inet_ntop(family, _recv_exact(client, size))
        return host, int.from_bytes(_recv_exact(client, 2), "big")
    def _socks4_connect(self, sock: socket.socket, host: str, port: int) -> None:
        sock.settimeout(PROXY_HANDSHAKE_TIMEOUT)
        tail = b""
        try:
            ip = socket.inet_pton(socket.AF_INET, host)
        except OSError:
            if ":" in host:
                raise Socks5Error("SOCKS4 cannot reach IPv6 targets")
            if self.remote_dns:  # SOCKS4a: the proxy resolves the name
                ip, tail = b"\x00\x00\x00\x01", host.encode("ascii") + b"\x00"
            else:                # SOCKS4: resolve here
                ip = socket.inet_aton(socket.gethostbyname(host))
        sock.sendall(b"\x04\x01" + port.to_bytes(2, "big") + ip + self.userid + b"\x00" + tail)
        reply = _recv_exact(sock, 8)
        if reply[0] != 0 or reply[1] != 0x5A:
            raise Socks5Error(f"SOCKS4 CONNECT refused (code {reply[1]})")
    @staticmethod
    def _relay(a: socket.socket, b: socket.socket) -> None:
        a.settimeout(BRIDGE_IDLE_TIMEOUT)
        b.settimeout(BRIDGE_IDLE_TIMEOUT)
        with selectors.DefaultSelector() as sel:
            sel.register(a, selectors.EVENT_READ, b)
            sel.register(b, selectors.EVENT_READ, a)
            while sel.get_map():
                events = sel.select(BRIDGE_IDLE_TIMEOUT)
                if not events:
                    return
                for key, _ in events:
                    data = key.fileobj.recv(65536)
                    if data:
                        key.data.sendall(data)
                    else:  # half-close: pass EOF on, keep the other direction open
                        sel.unregister(key.fileobj)
                        key.data.shutdown(socket.SHUT_WR)
# ---- certificates: stand-in for the removed allowInsecure ----
def probe_tls(address: str, port: int, name: str, alpn: list[str]) -> tuple[str, str]:
    """Return (mode, pin). ("", "") verified or inconclusive TLS; ("", sha256)
    certificate fails verification; ("http", "") server does not speak TLS.
    Raises OSError if TCP connect fails."""
    def handshake(ctx: ssl.SSLContext) -> bytes | None:
        ctx.set_alpn_protocols(alpn)
        with socket.create_connection((address, port), PROXY_CONNECT_TIMEOUT) as raw:
            raw.settimeout(PROXY_HANDSHAKE_TIMEOUT)
            try:
                with ctx.wrap_socket(raw, server_hostname=name) as tls:
                    return tls.getpeercert(binary_form=True)
            except ssl.SSLCertVerificationError:
                raise
            except TimeoutError:
                return None  # fix: slow TLS handshake is inconclusive, not "plain HTTP"
            except ssl.SSLError as e:
                if "timed out" in str(e).lower():
                    return None
                return b""  # TCP is up but there is no TLS behind it
            except OSError:
                return b""
    try:
        der = handshake(ssl.create_default_context())
    except ssl.SSLCertVerificationError:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        der = handshake(ctx)
        if der is None:
            return "", ""
        return ("", _sha_bytes(der)) if der else ("http", "")
    if der is None:  # handshake timed out: ask the port whether it is a plain proxy
        return ("http" if speaks_http_proxy(address, port) else ""), ""
    return ("", "") if der else ("http", "")
def speaks_http_proxy(address: str, port: int) -> bool:
    """True only for a 200/407 reply to a plaintext CONNECT. A TLS server answers
    plaintext with 400 or nothing, so a merely slow one is not misread."""
    try:
        with socket.create_connection((address, port), PROXY_CONNECT_TIMEOUT) as s:
            s.settimeout(PROXY_HANDSHAKE_TIMEOUT)
            s.sendall(b"CONNECT www.gstatic.com:443 HTTP/1.1\r\nHost: www.gstatic.com:443\r\n\r\n")
            reply = _recv_exact(s, 12)
        return reply.startswith(b"HTTP/1.") and reply[9:12] in (b"200", b"407")
    except (OSError, Socks5Error):
        return False
def probe_quic(address: str, port: int, name: str) -> str:
    """Return the pin for a QUIC server whose certificate fails verification, else ""."""
    from cryptography.hazmat.primitives.serialization import Encoding

    async def run() -> str:
        conf = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                                 server_name=name, verify_mode=ssl.CERT_NONE)
        async with quic_connect(address, port, configuration=conf) as client:
            tls = client._quic.tls  # aioquic has no public accessor
            cert, chain = tls._peer_certificate, tls._peer_certificate_chain
            try:
                import certifi
                verify_certificate(certificate=cert, chain=chain, server_name=name,
                                   cafile=certifi.where())
                return ""
            except Exception:
                return _sha_bytes(cert.public_bytes(Encoding.DER))

    async def bounded() -> str:
        loop = asyncio.get_running_loop()
        prev = loop.get_exception_handler()

        def handler(lp, ctx):
            if isinstance(ctx.get("exception"), ConnectionError):
                return  # expected teardown noise from aioquic
            if prev is not None:
                prev(lp, ctx)
            else:
                lp.default_exception_handler(ctx)

        loop.set_exception_handler(handler)
        return await asyncio.wait_for(run(), PROXY_HANDSHAKE_TIMEOUT)

    return asyncio.run(bounded())
def uses_quic(p: dict) -> bool:
    network = (p.get("network") or "").lower()
    return network == "hysteria" or (network in ("xhttp", "splithttp")
                                     and _as_str(p.get("alpn")).strip() == "h3")
def needs_probe(p: dict) -> bool:
    # fix: respect an explicit verify-by-name (vcn) as well as a pin (pcs)
    if p.get("pcs") or p.get("vcn") or (p.get("tls") or "").lower() != "tls":
        return False
    # https:// is always probed, because many such links are really plain HTTP
    return p.get("protocol") == "https" or bool(p.get("allowInsecure"))
def prepare_tls(p: dict) -> tuple[dict, str, str]:
    """Return (config to run, mode, pin). Raises OSError if a TCP server is down."""
    if not needs_probe(p):
        return p, "", ""
    host = _as_str(p.get("host")).split(",")[0].strip()
    name = p.get("sni") or (host if p.get("protocol") != "https" else "") or p["address"]
    mode = pin = ""
    if uses_quic(p):
        if quic_connect is not None:
            try:
                pin = probe_quic(p["address"], int(p["port"]), name)
            except Exception:
                pass  # let Xray try with normal verification
    else:
        network = (p.get("network") or "tcp").lower()
        alpn = [a.strip() for a in _as_str(p.get("alpn")).split(",") if a.strip()]
        if p.get("protocol") == "https" or network in ("ws", "websocket", "httpupgrade"):
            alpn = ["http/1.1"]
        mode, pin = probe_tls(p["address"], int(p["port"]), name, alpn or ["h2", "http/1.1"])
        if p.get("protocol") != "https":
            mode = ""  # only plain proxies may be retried without TLS
    q = dict(p, tls="" if mode == "http" else "tls")
    if pin:
        q.update(pcs=pin, vcn="")
    return q, mode, pin
def adjust_uri(uri: str, p: dict, mode: str, pin: str) -> str:
    """Make the saved link describe how the server actually worked."""
    base, sep, frag = uri.partition("#")
    if mode == "http":
        return "http://" + base.split("://", 1)[1].split("?", 1)[0] + sep + frag
    if not pin:
        return uri
    if p.get("protocol") == "vmess" and p.get("_format") == "json":
        data = dict(_vmess_json(base.split("://", 1)[1].split("?")[0]) or {})
        data["pcs"] = pin
        raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return "vmess://" + base64.b64encode(raw).decode("ascii") + sep + frag
    head, _, query = base.partition("?")
    keep = [kv for kv in query.split("&") if kv and
            PARAM_ALIASES.get(kv.split("=")[0].lower(), kv.split("=")[0].lower()) != "pcs"]
    if p.get("protocol") == "https" and not p.get("allowInsecure"):
        keep.append("allowInsecure=1")
    keep.append(("pinSHA256=" if p.get("protocol") in ("hy2", "hysteria2") else "pcs=") + pin)
    return head + "?" + "&".join(keep) + sep + frag
@contextmanager
def xray_proxy(p: dict) -> Iterator[ProxyHandle]:
    proto = p.get("protocol")
    if proto in SOCKS4_SCHEMES:
        with ExitStack() as stack:  # fix: bind failure -> STARTUP_FAILED, not WORKER_ERROR
            try:
                bridge = stack.enter_context(Socks4Bridge(p))
            except OSError as e:
                yield ProxyHandle(False, reason="STARTUP_FAILED", detail=f"bridge listen failed: {e}")
                return
            local = dict(p, protocol="socks5", address="127.0.0.1", port=bridge.port,
                         username="", password="")
            with _xray_session(local) as handle:
                yield handle
        return
    try:
        p, mode, pin = prepare_tls(p)
    except (OSError, ValueError) as e:
        yield ProxyHandle(False, reason="PROXY_UNREACHABLE", detail=type(e).__name__)
        return
    with _xray_session(p) as handle:
        handle.mode, handle.pin = mode, pin
        yield handle
@contextmanager
def _xray_session(p: dict) -> Iterator[ProxyHandle]:
    outbound = build_outbound(p)
    if outbound is None:
        yield ProxyHandle(False, reason="UNSUPPORTED")
        return
    with tempfile.TemporaryDirectory(prefix="xray_") as tmp:
        cfg_path = Path(tmp) / "c.json"
        err_path = Path(tmp) / "xray.err"
        if STOP.is_set() or deadline_exceeded():
            yield ProxyHandle(False, reason="STARTUP_FAILED")
            return
        port = free_port()
        cfg = {"log": {"loglevel": "warning"},
               "inbounds": [{"port": port, "listen": "127.0.0.1",
                             "protocol": "socks", "settings": {"udp": False}}],
               "outbounds": [outbound]}
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        with err_path.open("wb") as errf:
            proc = subprocess.Popen([XRAY_BIN, "run", "-c", str(cfg_path)],
                                    stdout=errf, stderr=subprocess.STDOUT)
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
        detail = ""
        if last_err:
            low = last_err.lower()
            known = CONFIG_ERROR_MARKERS + ("address already in use", "permission denied", "failed to listen",
                                            "invalid user", "invalid uuid", "not found", "failed to start")
            hits = [m for m in known if m in low]
            detail = "Xray reported: " + (", ".join(hits) if hits else "unclassified startup error")
        else:
            detail = "Xray produced no startup diagnostic"
        yield ProxyHandle(False, reason=reason, detail=detail)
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
def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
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
    try:
        r = requests.get(url, headers=HEADERS, proxies=FETCH_PROXIES, timeout=(10, 120))
        r.raise_for_status()
        data = r.content
        dg = requests.get(url + ".dgst", headers=HEADERS, proxies=FETCH_PROXIES, timeout=(10, 30))
        dg.raise_for_status()
        expected = re.search(r"(?im)^\s*SHA(?:2-)?256\s*[:=]\s*([a-f0-9]{64})\s*$", dg.text)
        if expected is None or _sha_bytes(data) != expected.group(1).lower():
            log("ERROR: Xray release SHA256 verification failed.")
            return None
    except Exception as e:
        log(f"ERROR: xray download failed: {type(e).__name__}")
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
        try:
            name = host.rstrip(".").encode("idna")
        except UnicodeError as e:
            raise Socks5Error(f"invalid hostname for SOCKS5: {e}") from e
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
    _socks_addr: tuple[str, int] = ("127.0.0.1", 1080)
    def _new_conn(self):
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
        except Socks5Error as exc:
            raw.close()
            raise NewConnectionError(self, f"SOCKS5 handshake failed: {exc}") from exc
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
        self.pool_classes_by_scheme = {"http": Socks5HTTPConnectionPool, "https": Socks5HTTPSConnectionPool}
    def _new_pool(self, scheme, host, port, request_context=None):
        if request_context is None:
            request_context = self.connection_pool_kw.copy()
        request_context["socks_addr"] = self.socks_addr
        return super()._new_pool(scheme, host, port, request_context)
class Socks5HTTPAdapter(HTTPAdapter):
    def __init__(self, socks_addr, **kwargs):
        self.socks_addr = tuple(socks_addr)
        super().__init__(**kwargs)
    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self.poolmanager = Socks5PoolManager(self.socks_addr, num_pools=connections,
                                             maxsize=maxsize, block=block, **pool_kwargs)
    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise ValueError("the SOCKS5 adapter cannot chain through an HTTP proxy")
    def close(self):
        try:
            self.poolmanager.clear()
        except Exception:
            pass
        super().close()
@dataclass
class Transport:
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
@dataclass
class EnrichResult:
    country: str | None = None
    dead: bool = False
    detail: str = ""
    @classmethod
    def make_dead(cls, reason: str) -> "EnrichResult":
        return cls(None, True, reason)
@dataclass
class SpeedResult:
    kbps: float
    received: int
    seconds: float
    complete: bool
    ttfb: float = 0.0
    throughput: float = 0.0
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
    mode: str = ""
    pin: str = ""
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
    speed: SpeedResult | None = None
@dataclass
class ProbeOutcome:
    ok: bool
    kind: str = ""
    detail: str = ""
    url: str = ""
    status: int | None = None
    latency_ms: float = 0.0
def _probe_one(transport: Transport, url: str, expected: int,
               connect: float, read: float) -> ProbeOutcome:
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
    return ProbeOutcome(True, url=url, status=r.status_code, latency_ms=latency)
def endpoint_check(transport: Transport) -> ProbeOutcome:
    """Try TEST_ENDPOINTS in order until ENDPOINT_CONFIRM_ENDPOINTS of them pass."""
    need = max(1, min(ENDPOINT_CONFIRM_ENDPOINTS, len(TEST_ENDPOINTS)))
    start = time.monotonic()
    last = ProbeOutcome(False, kind="conn", detail="no endpoint answered")
    passed: list[ProbeOutcome] = []
    evidence = []
    for idx, (url, expected) in enumerate(TEST_ENDPOINTS):
        if len(passed) + len(TEST_ENDPOINTS) - idx < need:
            break  # the links left cannot reach `need` any more
        if STOP.is_set() or deadline_exceeded():
            return ProbeOutcome(False, kind="stop", detail="stopped | " + " | ".join(evidence))
        remaining = ENDPOINT_BUDGET - (time.monotonic() - start)
        if remaining <= 0:
            return ProbeOutcome(False, kind="timeout", url=url,
                                detail="endpoint time budget exhausted | " + " | ".join(evidence))
        connect = min(TEST_TIMEOUT[0], remaining)
        read = min(TEST_TIMEOUT[1], max(remaining - connect, 0.5))
        res = _probe_one(transport, url, expected, connect, read)
        evidence.append(f"{urlsplit(url).hostname}: " + (f"HTTP {res.status} OK" if res.ok else f"{res.kind}: {res.detail}"))
        if not res.ok:
            last = res
            continue
        passed.append(res)
        if len(passed) >= need:
            best = min(passed, key=lambda o: o.latency_ms)
            return ProbeOutcome(True, url=best.url, status=best.status,
                                latency_ms=best.latency_ms, detail=" | ".join(evidence))
    detail = " | ".join(evidence) + f" | passed {len(passed)}/{need} required"
    return ProbeOutcome(False, kind=last.kind, detail=detail, url=last.url, status=last.status,
                        latency_ms=last.latency_ms)
@dataclass
class TraceInfo:
    ip: str | None = None
    country: str | None = None
    ok: bool = False
def trace_fetch(transport: Transport) -> TraceInfo:
    try:
        r = transport.get(TRACE_URL, timeout=GEO_TIMEOUT)
        if r.status_code == 200:
            fields = {}
            for line in (r.text or "").splitlines():
                if "=" in line:
                    k, _, v = line.partition("=")
                    fields[k.strip()] = v.strip()
            ip = fields.get("ip") or None
            if ip:
                try:
                    ip = str(ipaddress.ip_address(ip))
                except ValueError:
                    ip = None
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
                        try:
                            return str(ipaddress.ip_address(line.split("=", 1)[1].strip()))
                        except ValueError:
                            return None
    except requests.RequestException:
        return None
    return None
def direct_exit_ip() -> str | None:
    override = os.environ.get("LOCAL_EXIT_IP", "").strip()
    if override:
        try:
            return str(ipaddress.ip_address(override))
        except ValueError:
            log("ERROR: invalid LOCAL_EXIT_IP override")
            return None
    seen = {ip for ip in (_one_direct_ip() for _ in range(DIRECT_IP_SAMPLES)) if ip}
    if len(seen) > 1:
        log("WARNING: local exit IP rotates (NAT pool) - exit-IP check stays off.")
    return seen.pop() if len(seen) == 1 else None
def speed_check(transport: Transport) -> SpeedResult:
    """ONE 200 KB download. PASS = full payload within SPEED_DEADLINE seconds.
    No mirror fallback, no retry. KB/s is informational only."""
    start = time.monotonic()
    received = 0
    first_byte = 0.0
    try:
        with transport.get(SPEED_URL, headers=HEADERS,
                           timeout=(SPEED_DEADLINE, SPEED_READ_TIMEOUT), stream=True) as r:
            if r.status_code == 200:
                for chunk in r.iter_content(SPEED_CHUNK):
                    if first_byte == 0.0:
                        first_byte = time.monotonic()
                    received += len(chunk)
                    if (received >= SPEED_TEST_BYTES
                            or (time.monotonic() - start) >= SPEED_DEADLINE
                            or STOP.is_set() or deadline_exceeded()):
                        break
    except requests.RequestException:
        pass
    elapsed = max(time.monotonic() - start, 1e-6)
    received = min(received, SPEED_TEST_BYTES)
    transfer = max(elapsed - (first_byte - start if first_byte else 0.0), 1e-6)
    return SpeedResult(kbps=(received / 1000.0) / elapsed, received=received, seconds=elapsed,
                       complete=received >= SPEED_TEST_BYTES,
                       ttfb=(first_byte - start) if first_byte else elapsed,
                       throughput=(received / 1000.0) / transfer)
def test_worker(p: dict, do_endpoint: bool, do_enrich: bool) -> Outcome:
    _check_stop()
    with xray_proxy(p) as handle:
        if not handle.ok:
            _check_stop()
            return Outcome(False, reason=handle.reason or "STARTUP_FAILED", detail=handle.detail)
        with make_transport(handle.port) as transport:
            probe = endpoint_check(transport)
            if not probe.ok:
                if probe.kind == "stop" or STOP.is_set() or deadline_exceeded():
                    raise TaskSkipped()
                detail = f"{probe.kind}: {probe.detail}".strip(": ")
                dead = EnrichResult.make_dead(detail) if do_enrich else None
                return Outcome(False, enrich=dead, reason="ENDPOINT_FAILED", detail=detail,
                               endpoint=probe.url, latency_ms=probe.latency_ms)
            _check_stop()
            trace = trace_fetch(transport)
            _check_stop()
            if EGRESS_CHECK and (not trace.ip or not DIRECT_IP):
                return Outcome(False, reason="EGRESS_UNVERIFIED", detail="Missing verified exit IP",
                               endpoint=probe.url, latency_ms=probe.latency_ms)
            if EGRESS_CHECK and trace.ip == DIRECT_IP:
                return Outcome(False, reason="TRANSPARENT_EGRESS",
                               detail=f"exit IP {trace.ip} is this machine's own exit IP",
                               egress_ip=trace.ip, endpoint=probe.url, latency_ms=probe.latency_ms)
            speed = speed_check(transport) if do_endpoint else None
            _check_stop()
            if do_endpoint and not (speed.complete and speed.seconds <= SPEED_DEADLINE):
                return Outcome(False, speed=speed, reason="SLOW",
                               detail=(f"{speed.received}/{SPEED_TEST_BYTES} B in {speed.seconds:.2f}s "
                                       f"(need full {SPEED_TEST_BYTES} B within {SPEED_DEADLINE:g}s)"),
                               endpoint=f"{probe.url} (HTTP {probe.status})",
                               latency_ms=probe.latency_ms, egress_ip=trace.ip or "")
            enrich = EnrichResult(country=trace.country or geo_fallback(transport)) if do_enrich else None
            return Outcome(True, enrich=enrich, speed=speed, reason="PASS",
                           endpoint=f"{probe.url} (HTTP {probe.status})", detail=probe.detail,
                           latency_ms=probe.latency_ms, egress_ip=trace.ip or "", mode=handle.mode, pin=handle.pin)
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
    sys.stdout.write(f"\r  {prefix} [{bar}] {done}/{total} ({pct * 100:5.1f}%)  {extra}  ETA {eta:4.0f}s\x1b[K")
    sys.stdout.flush()
def _endline() -> None:
    if IS_TTY:
        sys.stdout.write("\n")
        sys.stdout.flush()
def _write(path: Path, uris: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(uris) + ("\n" if uris else ""))
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)
class LineWriter:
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
                    f"{s.seconds:4.2f}s  ttfb {s.ttfb:4.2f}s  throughput {s.throughput:8.1f} KB/s  {state}\n")
            f.write(f"Config ID: {_uri_id(uri)}\n")
            f.write("-" * 80 + "\n")
def _write_enrich_diagnostics(path: Path, entries: list[tuple[str, EnrichResult, SpeedResult | None]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, (uri, res, speed) in enumerate(entries, 1):
            f.write(f"[{i}] Config ID: {_uri_id(uri)}\n")
            f.write(f"Country: {res.country or 'unknown'}\n")
            if speed is not None:
                state = "full" if speed.complete else ("partial or late" if speed.received else "no data")
                f.write(f"Speed: {speed.kbps:.1f} KB/s ({speed.received}/{SPEED_TEST_BYTES} B "
                        f"in {speed.seconds:.2f}s, {state})\n")
            if res.dead:
                f.write(f"DEAD: {res.detail}\n")
            f.write("-" * 80 + "\n")
def _write_verdicts(path: Path, verdicts: list[Verdict]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, v in enumerate(verdicts, 1):
            f.write(f"[{i}] Config ID: {v.uri_id}\n")
            f.write(f"Protocol: {v.protocol} | Address: {v.address}\n")
            f.write(f"Verdict: {'ALIVE' if v.alive else 'DEAD'} | Reason: {v.reason}\n")
            if v.endpoint:
                f.write(f"Endpoint: {v.endpoint} ({v.latency_ms:.0f} ms)\n")
            if v.egress_ip:
                f.write(f"Exit IP: {v.egress_ip}\n")
            if v.country:
                f.write(f"Country: {v.country}\n")
            if v.speed is not None and v.speed.received:
                f.write(f"Speed: {v.speed.kbps:.1f} KB/s (ttfb {v.speed.ttfb:.2f}s, "
                        f"throughput {v.speed.throughput:.1f} KB/s)\n")
            if v.detail:
                f.write(f"Detail: {v.detail}\n")
            f.write("-" * 80 + "\n")
def write_summary_files(duration_s: float) -> None:
    SUMMARY["duration_s"] = round(duration_s, 1)
    SUMMARY["timestamp_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        (LOG_DIR / "summary.json").write_text(json.dumps(SUMMARY, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    gh = os.environ.get("GITHUB_STEP_SUMMARY")
    if not gh:
        return
    lines = ["## Proxy pipeline", "", f"- Steps: `{SUMMARY.get('steps')}`",
             f"- Xray: `{SUMMARY.get('xray', 'n/a')}`", f"- Duration: {SUMMARY['duration_s']}s", ""]
    src = SUMMARY.get("source")
    if src:
        lines += [f"**Source:** {src['unique']} unique / {src['raw']} raw configs ({src['failed_urls']} URLs failed)", ""]
    ep = SUMMARY.get("endpoint")
    if ep:
        lines += ["### Endpoint test", "",
                  "| PASS | FAIL | SLOW | Invalid | Unsupported | Transparent | Skipped |",
                  "|---|---|---|---|---|---|---|",
                  f"| {ep['pass']} | {ep['fail']} | {ep.get('slow', 0)} | {ep.get('invalid', 0)} | "
                  f"{ep['unsupported']} | {ep.get('transparent', 0)} | {ep['skipped']} |", ""]
        lines += [f"Speed gate: full {SPEED_TEST_BYTES} B within {SPEED_DEADLINE:g}s (single probe).", ""]
        if ep.get("reasons"):
            top = sorted(ep["reasons"].items(), key=lambda kv: -kv[1])[:8]
            lines += ["Reasons: " + ", ".join(f"{k}={v}" for k, v in top), ""]
    sp = SUMMARY.get("speed")
    if sp:
        lines += [f"### Download speed ({SPEED_TEST_BYTES // 1000} KB, {SPEED_DEADLINE:g} s, single probe)", "",
                  f"- Tested: {sp['tested']} | Full: {sp['complete']} | Within 3s: {sp['within_3s']} | No data: {sp['no_data']}",
                  f"- Avg: {sp['avg_kbps']} KB/s | Median: {sp['median_kbps']} KB/s | Max: {sp['max_kbps']} KB/s", ""]
    en = SUMMARY.get("enrich")
    if en:
        lines += ["### Enrich (geo only)", "", "| ALIVE | DEAD |", "|---|---|",
                  f"| {en['alive']} | {en['dead']} |", ""]
    for key, title in (("working_by_protocol", "Working by protocol"),
                       ("enriched_by_protocol", "Enriched by protocol")):
        bucket = SUMMARY.get(key)
        if bucket:
            lines += [f"### {title}", "", "| Protocol | Configs |", "|---|---|"]
            for proto, n in sorted(bucket.items()):
                lines.append(f"| `{proto}` | {n} |")
            lines.append("")
    try:
        with open(gh, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass
def prompt_steps() -> set[int] | None:
    print("\nSelect steps (combine with '+'):\n1 = Source\n2 = Endpoint Test\n3 = Enrich (Geo)")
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
    steps = set()
    for t in re.split(r"[+,\s]+", s.strip()):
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
    print("\nSource:\n[1] Fetch subscription URLs (sub_links.txt)  (default)\n[2] Custom config file (.txt)")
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
            return None if path is None else ("custom", path)
        print("  Invalid. Enter 1 or 2.")
def prompt_custom_file() -> Path | None:
    print(f"\nCustom config file (.txt). Looked up in:\n{SCRIPT_DIR}")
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
    results = {}
    if urls:
        with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
            futs = {ex.submit(fetch_once, u): u for u in urls}
            for f in as_completed(futs):
                results[futs[f]] = f.result()
    raw_uris, failures = [], []
    for url in urls:
        ok, content = results.get(url, (False, "not fetched"))
        if not ok:
            failures.append((url, content))
            log(f"[Step 1]   FAILED source={_uri_id(url)} url={url}: {content}")
            continue
        extracted = extract_configs(normalize_to_text(content))
        log(f"[Step 1]   {len(extracted):5d} configs  source={_uri_id(url)}")
        raw_uris.extend(extracted)
    if inline:
        log(f"[Step 1]   {len(inline):5d} configs  (inline links from {LINKS_FILE.name})")
        raw_uris.extend(u for line in inline for u in clean_inline(line))
    unique, skipped = parse_and_dedupe(raw_uris)
    log(f"[Step 1] Total: {len(raw_uris)}  Unique: {len(unique)}")
    if skipped:
        log("[Step 1]   Skipped: " + ", ".join(f"{k}={v}" for k, v in skipped.most_common()))
    if unique:
        _write(ALIVE_DIR / "all.txt", [canonical_uri(u, p) for u, p in unique])
        log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")
    else:
        log("[Step 1] No usable source configs; existing all.txt preserved.")
    if failures:
        fail_log = LOG_DIR / "failed.txt"
        with fail_log.open("w", encoding="utf-8", newline="\n") as f:
            for i, (url, err) in enumerate(failures, 1):
                f.write(f"[{i}] source={_uri_id(url)}\nURL: {url}\nERROR: {err}\n{'-' * 80}\n")
        log(f"[Step 1] Saved failure log: {fail_log}")
    SUMMARY["source"] = {"urls": len(urls), "failed_urls": len(failures), "raw": len(raw_uris),
                         "unique": len(unique), "skipped": dict(skipped)}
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
    if configs:
        _write(ALIVE_DIR / "all.txt", [canonical_uri(u, p) for u, p in configs])
        log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")
    else:
        log("[Step 1] No usable source configs; existing all.txt preserved.")
    SUMMARY["source"] = {"custom_file": str(path), "raw": len(raw_uris), "unique": len(configs),
                         "failed_urls": 0, "skipped": dict(skipped)}
    return configs
def run_tests(configs: list[tuple[str, dict]], do_endpoint: bool, do_enrich: bool,
              args: argparse.Namespace) -> list[tuple[str, dict]]:
    label = ("Step 2+3" if do_endpoint and do_enrich else "Step 2" if do_endpoint else "Step 3")
    log(f"[{label}] " + ("Endpoint + speed probe + Geo enrich (shared xray sessions)"
        if do_endpoint and do_enrich else "Endpoint + speed probe" if do_endpoint else "Geo enrich"))
    testable, reasons = [], Counter()
    unsupported = invalid = 0
    for u, p in configs:
        status, reason = config_status(p)
        if status == "ok":
            testable.append((u, p))
        elif status == "unsupported":
            unsupported += 1; reasons[reason] += 1
        else:
            invalid += 1; reasons[reason] += 1
    if unsupported or invalid:
        log(f"[{label}]   {unsupported} unsupported, {invalid} invalid links (not counted as dead nodes)")
    if not testable:
        log(f"[{label}] Nothing testable.")
        SUMMARY["scan_complete"] = False
        if do_endpoint:
            log("No testable inputs; existing working.txt preserved.")
            _write(LOG_DIR / "speed_test.txt", [])
            SUMMARY["endpoint"] = {"pass": 0, "fail": 0, "slow": 0, "invalid": invalid,
                                   "unsupported": unsupported, "transparent": 0, "skipped": 0, "reasons": dict(reasons)}
        if do_enrich:
            log("No testable inputs; existing enriched.txt preserved.")
            _write(LOG_DIR / "enrich_checks.txt", [])
            SUMMARY["enrich"] = {"alive": 0, "dead": 0, "skipped": 0, "reasons": dict(reasons)}
        return []
    if args.batch_count > 1:
        testable = [pair for pair in testable if int(_uri_id(pair[0]), 16) % args.batch_count == args.batch_index]
    if args.limit:
        testable = testable[:args.limit]
    partial_mode = args.batch_count > 1 or bool(args.limit)
    SUMMARY["selection"] = {"batch_index": args.batch_index, "batch_count": args.batch_count,
                            "limit": args.limit, "selected": len(testable)}
    if quic_connect is None:
        quic = sum(1 for _, p in testable if needs_probe(p) and uses_quic(p))
        if quic:
            log(f"[{label}]   WARNING: {quic} QUIC links set allowInsecure; without aioquic those with "
                "self-signed certificates will fail (pip install aioquic)")
    log(f"[{label}] Testing {len(testable)} configs (workers={args.workers})...")
    passed_pairs, enriched_pairs = [], []
    diag_entries, speed_entries, verdicts = [], [], []
    passed = failed = skipped_budget = dead = idx = geo_alive = 0
    transparent = slow = 0
    speed_sum = speed_n = 0.0
    start = time.time()
    # Per-protocol outputs: final file family is generated alongside the flat ones.
    working_by_proto: dict[str, list[str]] = defaultdict(list)
    enriched_by_proto: dict[str, list[str]] = defaultdict(list)
    # Drop any stale per-protocol partials from a previous interrupted run.
    if do_endpoint:
        for stale in ALIVE_DIR.glob("working_*.partial.txt"):
            stale.unlink(missing_ok=True)
    if do_enrich:
        for stale in ALIVE_DIR.glob("enriched_*.partial.txt"):
            stale.unlink(missing_ok=True)
    with ExitStack() as stack:
        ww = stack.enter_context(LineWriter(ALIVE_DIR / "working.partial.txt")) if do_endpoint else None
        ew = stack.enter_context(LineWriter(ALIVE_DIR / "enriched.partial.txt")) if do_enrich else None
        live_log = stack.enter_context(LineWriter(LOG_DIR / "endpoint_live.jsonl"))
        ex = stack.enter_context(ThreadPoolExecutor(max_workers=args.workers))
        futures = {}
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
                    yield fut, futures.pop(fut)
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
                except Exception as e:
                    failed += 1
                    reasons["WORKER_ERROR"] += 1
                    _endline()
                    log(f"[{label}]   ERR id={_uri_id(uri)}: {type(e).__name__}")
                    verdicts.append(Verdict(_uri_id(uri), p.get("protocol", "?"),
                                            f"{p.get('address', '')}:{p.get('port', '')}", False, "WORKER_ERROR", type(e).__name__))
                    live_log.write(json.dumps({"id": _uri_id(uri), "reason": "WORKER_ERROR", "alive": False, "detail": type(e).__name__}))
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
                        out_uri = adjust_uri(canonical_uri(uri, p), p, outcome.mode, outcome.pin)
                        passed_pairs.append((out_uri, p))
                        ww.write(out_uri)
                        working_by_proto[canonical_protocol_name(p.get("protocol", ""))].append(out_uri)
                    elif outcome.reason == "TRANSPARENT_EGRESS":
                        transparent += 1
                    elif outcome.reason == "CORE_CONFIG_REJECTED":
                        invalid += 1
                    elif outcome.reason == "SLOW":
                        slow += 1
                    else:
                        failed += 1
                if do_enrich and outcome.enrich is not None and (outcome.alive or not do_endpoint):
                    res = outcome.enrich
                    idx += 1
                    remark = build_enriched_remark(res, idx, outcome.speed)
                    new_uri = set_remark(adjust_uri(uri, p, outcome.mode, outcome.pin), remark, p["protocol"])
                    enriched_pairs.append((new_uri, p))
                    ew.write(new_uri)
                    enriched_by_proto[canonical_protocol_name(p.get("protocol", ""))].append(new_uri)
                    diag_entries.append((uri, res, outcome.speed))
                    if res.dead:
                        dead += 1
                    else:
                        geo_alive += 1
                verdicts.append(Verdict(
                    uri_id=_uri_id(uri), protocol=p.get("protocol", "?"),
                    address=f"{p.get('address', '')}:{p.get('port', '')}",
                    alive=outcome.alive, reason=outcome.reason, detail=outcome.detail,
                    endpoint=outcome.endpoint, latency_ms=outcome.latency_ms, egress_ip=outcome.egress_ip,
                    country=outcome.enrich.country if outcome.enrich else None,
                    speed=outcome.speed))
                v = verdicts[-1]
                live_log.write(json.dumps({"id": v.uri_id, "reason": v.reason, "alive": v.alive,
                                           "detail": v.detail, "endpoint": v.endpoint}, ensure_ascii=False))
                extra_parts = []
                if do_endpoint:
                    extra_parts.append(f"PASS {passed} FAIL {failed}")
                    if slow:
                        extra_parts.append(f"SLOW {slow}")
                    if transparent:
                        extra_parts.append(f"TRANSPARENT {transparent}")
                if do_enrich:
                    extra_parts.append(f"Geo:{geo_alive} Dead:{dead}")
                if speed_n:
                    extra_parts.append(f"Avg {speed_sum / speed_n:.0f}KB/s")
                if skipped_budget:
                    extra_parts.append(f"SKIP {skipped_budget}")
                _render_bar(label, done, len(testable), start, "  ".join(extra_parts))
        except KeyboardInterrupt:
            STOP.set()
            _endline()
            log(f"[{label}] Interrupted — cancelling queued tasks; running ones finish within their timeouts.")
            ex.shutdown(wait=False, cancel_futures=True)
    skipped_budget += max(0, len(testable) - done)
    reasons["SKIPPED"] += skipped_budget
    complete = not partial_mode and not skipped_budget and not STOP.is_set() and not reasons["WORKER_ERROR"]
    SUMMARY["scan_complete"] = complete
    SUMMARY["publishable"] = complete and (passed > 0 if do_endpoint else geo_alive > 0)
    # A file is published only by a complete scan that found at least one live node.
    good = {"working": passed, "enriched": geo_alive}
    for enabled, filename in ((do_endpoint, "working"), (do_enrich, "enriched")):
        if enabled:
            partial = ALIVE_DIR / f"{filename}.partial.txt"
            if complete and good[filename]:
                os.replace(partial, ALIVE_DIR / f"{filename}.txt")
            elif complete:
                log(f"Zero results: {partial}; previous {filename}.txt preserved (inspect logs).")
            else:
                log(f"Partial scan: {partial}; previous {filename}.txt preserved.")
    _endline()
    # --- Per-protocol split exports ---
    for prefix, groups in (("working", working_by_proto), ("enriched", enriched_by_proto)):
        if not groups:  # also covers a step that did not run
            continue
        publish = complete and good[prefix] > 0
        for proto, uris in sorted(groups.items()):
            proto_partial = ALIVE_DIR / f"{prefix}_{proto}.partial.txt"
            _write(proto_partial, uris)
            if publish:
                os.replace(proto_partial, ALIVE_DIR / f"{prefix}_{proto}.txt")
                log(f"[{label}]   {prefix}_{proto}.txt: {len(uris)} configs")
            else:
                log(f"[{label}]   {prefix}_{proto}.partial.txt: {len(uris)} configs (not published)")
        if publish:  # remove files of protocols that have no result this time
            for proto in sorted(PROTOCOL_BUCKETS - groups.keys()):
                stale = ALIVE_DIR / f"{prefix}_{proto}.txt"
                if stale.exists():
                    stale.unlink()
                    log(f"[{label}]   removed stale {stale.name}")
        SUMMARY[f"{prefix}_by_protocol"] = {k: len(v) for k, v in sorted(groups.items())}
    elapsed = time.time() - start
    verdict_path = LOG_DIR / "endpoint_checks.txt"
    _write_verdicts(verdict_path, verdicts)
    if do_endpoint:
        log(f"[{label}] Endpoint: PASS {passed}  FAIL {failed}  SLOW {slow}  TRANSPARENT {transparent}  "
            f"UNSUPPORTED {unsupported}  INVALID {invalid}  SKIPPED {skipped_budget}  ({elapsed:.0f}s)")
        log(f"[{label}] Speed gate: full {SPEED_TEST_BYTES} B within {SPEED_DEADLINE:g}s (single probe)")
        log(f"[{label}] Results: {ALIVE_DIR / ('working.txt' if complete and passed else 'working.partial.txt')}")
        log(f"[{label}] Evidence: {verdict_path}")
        SUMMARY["endpoint"] = {"pass": passed, "fail": failed, "slow": slow, "invalid": invalid,
                               "unsupported": unsupported, "transparent": transparent,
                               "skipped": skipped_budget, "reasons": dict(reasons)}
        speed_path = LOG_DIR / "speed_test.txt"
        _write_speed_log(speed_path, speed_entries)
        oks = [s.kbps for _, s in speed_entries if s.received > 0]
        full = sum(1 for _, s in speed_entries if s.complete)
        within = sum(1 for _, s in speed_entries if s.complete and s.seconds <= SPEED_DEADLINE)
        no_data = sum(1 for _, s in speed_entries if s.received == 0)
        SUMMARY["speed"] = {"tested": len(speed_entries), "complete": full, "within_3s": within,
                            "no_data": no_data,
                            "avg_kbps": round(statistics.mean(oks), 1) if oks else 0.0,
                            "median_kbps": round(statistics.median(oks), 1) if oks else 0.0,
                            "max_kbps": round(max(oks), 1) if oks else 0.0}
        sp = SUMMARY["speed"]
        log(f"[{label}] Speed ({SPEED_TEST_BYTES // 1000}KB/{SPEED_DEADLINE:g}s single): avg {sp['avg_kbps']}  median {sp['median_kbps']}  "
            f"max {sp['max_kbps']} KB/s  |  full {full}/{len(speed_entries)}  within-3s {within}  no-data {no_data}")
        log(f"[{label}] Speed log: {speed_path}")
    if do_enrich:
        diag_path = LOG_DIR / "enrich_checks.txt"
        _write_enrich_diagnostics(diag_path, diag_entries)
        log(f"[{label}] Geo: ALIVE {geo_alive}  DEAD {dead}  ({elapsed:.0f}s)")
        log(f"[{label}] Results: {ALIVE_DIR / ('enriched.txt' if complete and geo_alive else 'enriched.partial.txt')}  ({len(enriched_pairs)} configs)")
        log(f"[{label}] Diagnostics: {diag_path}")
        SUMMARY["enrich"] = {"alive": geo_alive, "dead": dead, "skipped": skipped_budget, "reasons": dict(reasons)}
    return enriched_pairs if do_enrich else passed_pairs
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
        log(f"Example:  python {Path(__file__).name} --steps '1+2+3'")
        return None
    if steps & {STEP_ENDPOINT, STEP_ENRICH} and STEP_SOURCE not in steps:
        log("ERROR: a source step (1) is required when running tests.")
        return None
    return steps
def _resolve_custom_path(arg: str) -> Path:
    p = Path(arg)
    if not p.exists():
        p = SCRIPT_DIR / arg
    return p
def run_pipeline(args: argparse.Namespace, steps: set[int]) -> int:
    global FETCH_PROXIES, DEADLINE, ALIVE_DIR, LOG_DIR, STRICT_PARAMS, EGRESS_CHECK, SOCKS_IMPL, DIRECT_IP
    base = Path(args.out_dir).expanduser() if args.out_dir else Path(".")
    ALIVE_DIR = base / "ALIVE"
    LOG_DIR = base / "logs"
    ensure_dirs()
    pipeline_start = time.time()
    SUMMARY.clear()
    SUMMARY["steps"] = sorted(steps)
    STOP.clear()
    DEADLINE = None
    FETCH_PROXIES = None
    EGRESS_CHECK = not args.no_egress_check
    STRICT_PARAMS = args.strict_params
    DIRECT_IP = None
    SOCKS_IMPL = ("pysocks" if pysocks_available() else "builtin") if args.socks_impl == "auto" else args.socks_impl
    log(f"SOCKS transport: {SOCKS_IMPL}")
    if STEP_ENDPOINT in steps:
        log(f"Speed gate: full {SPEED_TEST_BYTES} B within {SPEED_DEADLINE:g}s (single probe, no retry)")
    if SOCKS_IMPL == "pysocks" and not pysocks_available():
        log("ERROR: --socks-impl pysocks needs PySocks (pip install 'requests[socks]').")
        return 1
    custom = _resolve_custom_path(args.custom_file).resolve() if args.custom_file else None
    run_logs = ["parse_failed.txt", "failed.txt", "summary.json", "fatal.txt",
                "endpoint_checks.txt", "endpoint_live.jsonl"]
    if STEP_ENDPOINT in steps:
        run_logs.append("speed_test.txt")
    if STEP_ENRICH in steps:
        run_logs.append("enrich_checks.txt")
    interactive_choice = None
    if not args.custom_file and IS_TTY and not IN_CI and not args.steps and not os.environ.get("PROXY_STEPS"):
        interactive_choice = prompt_source()
        if interactive_choice is None:
            return 1
        if interactive_choice[0] == "custom" and interactive_choice[1]:
            custom = interactive_choice[1].resolve()
    for output in (LOG_DIR / name for name in run_logs):  # clear the last run's logs
        try:
            if custom is not None and custom == output.resolve():
                continue
        except OSError:
            pass
        output.unlink(missing_ok=True)
    fetch_proxy = args.fetch_proxy or os.environ.get("FETCH_PROXY") or ""
    if fetch_proxy:
        if fetch_proxy.lower().startswith("socks") and not pysocks_available():
            log("ERROR: a socks:// --fetch-proxy needs PySocks (pip install 'requests[socks]').")
            return 1
        FETCH_PROXIES = {"http": fetch_proxy, "https": fetch_proxy}
        log("Fetch proxy configured (address redacted)")
    if args.time_budget and args.time_budget > 0:
        DEADLINE = time.monotonic() + args.time_budget * 60
        log(f"Time budget: {args.time_budget:g} minutes")
    if args.custom_file:
        path = _resolve_custom_path(args.custom_file)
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
            DIRECT_IP = direct_exit_ip()
            if DIRECT_IP:
                log(f"Exit-IP check active (local exit IP {DIRECT_IP})")
            else:
                log("ERROR: no stable direct exit IP; cannot verify egress. Existing outputs preserved.")
                write_summary_files(time.time() - pipeline_start)
                return 1
        current = run_tests(current, STEP_ENDPOINT in steps, STEP_ENRICH in steps, args)
    write_summary_files(time.time() - pipeline_start)
    log(f"Pipeline complete. Final configs: {len(current)}")
    return 130 if STOP.is_set() else (2 if steps & {STEP_ENDPOINT, STEP_ENRICH} and not SUMMARY.get("publishable") else 0)
def _socks4_bridge_self_test(protocol: str) -> bool:  # fix: loopback bridge integration test
    """Fake upstream SOCKS4/4a server + local bridge, exercised via socks5_connect."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(1); srv.settimeout(5)
    seen = {}
    def read_cstr(c):
        out = b""
        while True:
            ch = _recv_exact(c, 1)
            if ch == b"\x00": return out
            out += ch
    def upstream():
        try:
            c, _ = srv.accept()
            with c:
                c.settimeout(5)
                head = _recv_exact(c, 8)
                seen["head"] = head
                seen["userid"] = read_cstr(c)
                if head[4:7] == b"\x00\x00\x00" and head[7]:
                    seen["domain"] = read_cstr(c)
                c.sendall(b"\x00\x5A" + bytes(6))
                seen["echo"] = c.recv(64)
                c.sendall(seen["echo"])
        except (OSError, Socks5Error):
            pass
    t = threading.Thread(target=upstream, daemon=True); t.start()
    target = "93.184.216.34" if protocol == "socks4" else "example.com"
    p = {"protocol": protocol, "address": "127.0.0.1", "port": srv.getsockname()[1], "username": "tester"}
    ok = False
    try:
        with Socks4Bridge(p) as bridge:
            with socket.create_connection(("127.0.0.1", bridge.port), timeout=5) as s:
                socks5_connect(s, target, 80, 5)
                s.sendall(b"ping")
                ok = _recv_exact(s, 4) == b"ping"
        t.join(timeout=5)
        head = seen.get("head", b"")
        ok = (ok and head[:2] == b"\x04\x01" and head[2:4] == (80).to_bytes(2, "big")
              and seen.get("userid") == b"tester" and seen.get("echo") == b"ping")
        if protocol == "socks4":
            ok = ok and head[4:8] == bytes([93, 184, 216, 34])
        else:
            ok = ok and head[4:8] == b"\x00\x00\x00\x01" and seen.get("domain") == b"example.com"
    except Exception:
        ok = False
    finally:
        srv.close()
    return ok
def _self_test_endpoints(check) -> None:
    saved = {k: globals()[k] for k in ("_probe_one", "TEST_ENDPOINTS", "ENDPOINT_CONFIRM_ENDPOINTS")}
    calls: list[str] = []
    def run(need: int, results: str) -> tuple[bool, int]:
        """results: one '1' (pass) or '0' (fail) per link; returns (ok, links tested)."""
        calls.clear()
        urls = [f"https://e{i}.test/" for i in range(len(results))]
        def fake(_transport, url, *_):
            calls.append(url)
            ok = results[urls.index(url)] == "1"
            return ProbeOutcome(ok, kind="" if ok else "conn", url=url, status=204 if ok else None)
        globals().update(_probe_one=fake, TEST_ENDPOINTS=[(u, 204) for u in urls],
                         ENDPOINT_CONFIRM_ENDPOINTS=need)
        return endpoint_check(None).ok, len(calls)
    try:
        check("need 1: first link enough", run(1, "1111") == (True, 1))
        check("need 1: falls through to next link", run(1, "0100") == (True, 2))
        check("need 2: links 1+3, link 4 skipped", run(2, "1011") == (True, 3))
        check("need 2 of 2: stops at first failure", run(2, "01") == (False, 1))
        check("need 2 of 4: stops when unreachable", run(2, "0001") == (False, 3))
    finally:
        globals().update(saved)
def _self_test_inputs(check) -> None:
    for line in ("Server1: trojan://pw@h.com:443", "trojan://pw@h.com:443 fast node"):
        check(f"inline cleanup {line}", clean_inline(line) == ["trojan://pw@h.com:443"])
    q = parse_config(clean_inline("vless://u@h.com:443?type=ws&amp;security=tls")[0])
    check("inline &amp; keeps TLS", bool(q) and q.get("tls") == "tls")
    def status(link: str) -> str:
        q = parse_config(link)
        return config_status(q)[0] if q else "unparsed"
    check("h2 unsupported", status("vless://u@h.com:443?type=h2&security=tls") == "unsupported")
    check("plain vless public unsupported", status("vless://u@h.com:80?type=ws") == "unsupported")
    check("plain trojan public unsupported", status("trojan://pw@8.8.8.8:443?security=none") == "unsupported")
    check("plain vless private allowed", status("vless://u@127.0.0.1:80?type=ws") == "ok")
    check("build error is a core rejection",
          _classify_xray_error("failed to build outbound config") == "CORE_CONFIG_REJECTED")
    saved = LINKS_FILE
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "links.txt"
        path.write_text("\ufeff# comment\nhttps://example.com/sub\n", encoding="utf-8")
        try:
            globals()["LINKS_FILE"] = path
            check("BOM ignored", load_urls() == (["https://example.com/sub"], []))
        finally:
            globals()["LINKS_FILE"] = saved
def _self_test_publishing(check) -> None:
    saved = {k: globals()[k] for k in ("ALIVE_DIR", "LOG_DIR", "test_worker")}
    saved_summary = dict(SUMMARY)
    links = ["trojan://pw@h.com:443", "vless://u@g.com:443?security=tls"]
    configs = [(u, parse_config(u)) for u in links]
    args = argparse.Namespace(batch_count=1, batch_index=0, limit=0, workers=2)
    def run(outcomes: dict, do_endpoint: bool, do_enrich: bool) -> None:
        globals()["test_worker"] = lambda p, *_: outcomes[p["protocol"]]
        with redirect_stdout(io.StringIO()):
            run_tests(configs, do_endpoint, do_enrich, args)
    ok, bad = Outcome(True), Outcome(False, reason="ENDPOINT_FAILED")
    dead = Outcome(False, enrich=EnrichResult.make_dead("x"), reason="ENDPOINT_FAILED")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            alive = Path(tmp) / "ALIVE"
            globals().update(ALIVE_DIR=alive, LOG_DIR=Path(tmp) / "logs")
            ensure_dirs()
            run({"trojan": ok, "vless": ok}, True, False)
            check("per-protocol file written", (alive / "working_trojan.txt").exists())
            run({"trojan": bad, "vless": ok}, True, False)
            check("stale per-protocol file removed", not (alive / "working_trojan.txt").exists()
                  and (alive / "working_vless.txt").exists())
            run({"trojan": bad, "vless": bad}, True, False)
            check("zero results keep old files", (alive / "working_vless.txt").exists()
                  and (alive / "working.txt").stat().st_size > 0)
            (alive / "enriched.txt").write_text("old\n", encoding="utf-8")
            run({"trojan": dead, "vless": dead}, False, True)
            check("all-dead run keeps enriched.txt",
                  (alive / "enriched.txt").read_text(encoding="utf-8") == "old\n")
    finally:
        globals().update(saved)
        SUMMARY.clear()
        SUMMARY.update(saved_summary)
def run_self_test() -> int:
    failures = []
    def check(name, cond):
        if not cond:
            failures.append(name)
    vmess = base64.b64encode(json.dumps({"v": "2", "ps": "t", "add": "example.com", "port": "443",
        "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "net": "ws",
        "host": "cdn.example.com", "path": "/ws", "tls": "tls"}).encode()).decode()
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
    check("bad vmess rejected", parse_config("vmess://not-base64!!") is None)
    bad = base64.b64encode(json.dumps({"v": "2", "ps": "t", "add": "example.com", "port": 443,
        "id": "11111111-2222-3333-4444-555555555555", "aid": 0, "net": "ws",
        "host": ["a", "b"], "path": 123, "tls": True, "sni": 42}).encode()).decode()
    p = parse_config(f"vmess://{bad}")
    check("vmess non-string fields survive parse", p is not None)
    check("vmess tls bool normalized", bool(p) and p.get("tls") == "tls")
    check("vmess host list joined", bool(p) and p.get("host") == "a,b")
    try:
        if p is not None:
            fingerprint(p)
        check("vmess non-string fields survive fingerprint", True)
    except Exception:
        check("vmess non-string fields survive fingerprint", False)
    uris = extract_configs("see vmess://abc.def.ghi?x=1, and ss://zzz. Also ss://yyy.")
    check("trailing punctuation stripped", all(not u.endswith(".") and not u.endswith(",") for u in uris))
    check("three links extracted", len(uris) == 3)
    keep = extract_configs("vless://u@h.com:443?type=ws&path=/a)")
    check("sanitize keeps legit trailing char", bool(keep) and keep[0].endswith("path=/a)"))
    a = parse_config("vless://same@example.com:443?type=ws&security=tls")
    b = parse_config("vless://same@example.com:443?security=tls&type=ws")
    check("fingerprint ignores label", bool(a) and bool(b) and fingerprint(a) == fingerprint(b))
    r1 = parse_config("vless://u@1.2.3.4:443?security=reality&sni=a.com&pbk=KEY_A&type=tcp")
    r2 = parse_config("vless://u@1.2.3.4:443?security=reality&sni=a.com&pbk=KEY_B&type=tcp")
    check("fingerprint distinguishes pbk", bool(r1) and bool(r2) and fingerprint(r1) != fingerprint(r2))
    i1 = parse_config("trojan://pw@h.com:443")
    i2 = parse_config("trojan://pw@h.com:443?allowInsecure=1")
    check("fingerprint distinguishes allowInsecure", bool(i1) and bool(i2) and fingerprint(i1) != fingerprint(i2))
    hy = parse_config("hy2://pw@h.com:443?obfs=salamander&obfs-password=x")
    check("hy2 obfs unsupported", bool(hy) and config_status(hy)[0] == "unsupported")
    gate = lambda s: s.complete and s.seconds <= SPEED_DEADLINE
    check("speed gate pass", gate(SpeedResult(500, SPEED_TEST_BYTES, 1.2, True)))
    check("speed gate incomplete fail", not gate(SpeedResult(10, 40000, 3.0, False)))
    check("speed gate late fail", not gate(SpeedResult(40, SPEED_TEST_BYTES, 3.4, True)))
    for link in ("socks5://66.42.224.229:41679", "socks4://139.255.94.123:57853",
                 "http://157.10.97.101:8181", "https://84.17.47.149:9002"):
        q = parse_config(link)
        check(f"plain proxy {link}", bool(q) and extract_configs(link) == [link]
              and config_status(q)[0] == "ok")
    pin = "ab" * 32
    q = parse_config(f"trojan://pw@h.com:443?pcs={pin}&allowInsecure=1")
    tls = build_outbound(q)["streamSettings"]["tlsSettings"]
    check("pcs honored", tls.get("pinnedPeerCertSha256") == pin and "allowInsecure" not in tls)
    q = parse_config(f"hy2://pw@h.com:443?insecure=1&pinSHA256={':'.join(['AB'] * 32)}")
    check("pinSHA256 normalized", bool(q) and q.get("pcs") == pin and not needs_probe(q))
    q = parse_config("hy2://pw@h.com:443?insecure=1#n")
    check("hy2 pin written",
          adjust_uri("hy2://pw@h.com:443?insecure=1#n", q, "", pin).endswith(f"pinSHA256={pin}#n"))
    check("web links ignored", not extract_configs(
        "https://example.com/sub http://1.2.3.4:2096/sub/abc https://t.me/x"))
    # fix: new checks for the merged fixes
    check("sub: forces subscription", _classify_line("sub:https://sub.example.com:8443") == ("url", "https://sub.example.com:8443"))
    check("proxy: forces link", _classify_line("proxy:http://1.2.3.4:8080?foo=bar") == ("link", "http://1.2.3.4:8080?foo=bar"))
    check("path sub stays url", _classify_line("https://sub.example.com/api?token=x")[0] == "url")
    check("vcn skips probe", not needs_probe(parse_config("trojan://pw@h.com:443?vcn=name&allowInsecure=1")))
    s4p = parse_config("socks4://u:p@1.2.3.4:1080")
    check("socks4 password rejected", bool(s4p) and config_status(s4p)[0] == "unsupported")
    check("socks4 bridge relay", _socks4_bridge_self_test("socks4"))
    check("socks4a bridge relay", _socks4_bridge_self_test("socks4a"))
    # per-protocol bucket mapping (used for the *_<proto>.txt exports)
    check("canonical protocol hy2", canonical_protocol_name("hysteria2") == "hy2")
    check("canonical protocol socks", canonical_protocol_name("socks5h") == "socks5")
    check("canonical protocol socks4", canonical_protocol_name("socks4a") == "socks4")
    check("canonical protocol unknown", canonical_protocol_name("weird!!") == "weird")
    check("canonical protocol empty", canonical_protocol_name("") == "other")
    _self_test_endpoints(check)
    _self_test_inputs(check)
    _self_test_publishing(check)
    print("self-test: " + ("OK" if not failures else "FAILED " + ", ".join(failures)))
    return 0 if not failures else 1
def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Proxy config scanner: source -> endpoint test -> geo enrich (no retries).")
    parser.add_argument("--steps", default=None, help="Step combo, e.g. '1+2+3'. CI default: 1+2+3. Env: PROXY_STEPS.")
    parser.add_argument("--custom-file", default=None)
    parser.add_argument("--workers", type=int, default=TEST_WORKERS)
    parser.add_argument("--time-budget", type=float, default=0, help="Minutes; stop gracefully after this (0 = unlimited).")
    parser.add_argument("--fetch-proxy", default=None, help="Proxy for fetching subscriptions/installing xray. Env: FETCH_PROXY.")
    parser.add_argument("--no-egress-check", action="store_true")
    parser.add_argument("--strict-params", action="store_true")
    parser.add_argument("--socks-impl", choices=("auto", "builtin", "pysocks"), default="auto")
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--limit", type=int, default=0, help="Test at most N selected configs (0 = all); save partial results.")
    parser.add_argument("--batch-count", type=int, default=1, help="Number of deterministic partitions of the same input snapshot.")
    parser.add_argument("--batch-index", type=int, default=0, help="Zero-based partition to test.")
    parser.add_argument("--no-install-xray", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    return parser
def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.limit < 0 or args.batch_count < 1 or not 0 <= args.batch_index < args.batch_count:
        parser.error("--limit >= 0 and 0 <= --batch-index < --batch-count required")
    if args.workers < 1:
        parser.error("--workers must be positive")
    if not math.isfinite(args.time_budget) or args.time_budget < 0:
        parser.error("--time-budget must be finite and nonnegative")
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
        fatal_log.write_text(traceback.format_exc(), encoding="utf-8")
        log(f"Fatal error: {type(e).__name__}: {e}")
        log(f"Traceback logged to: {fatal_log}")
        return 1
if __name__ == "__main__":
    sys.exit(main())
