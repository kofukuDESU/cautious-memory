# proxy-scanner

**Evidence-based proxy config scanner.** Fetch subscriptions → test each node through a real
[Xray](https://github.com/XTLS/Xray-core) session → keep only what provably works → tag with geolocation.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Xray](https://img.shields.io/badge/xray-v26.11.9-orange)
![Retries](https://img.shields.io/badge/retries-none-critical)
![Speed gate](https://img.shields.io/badge/speed%20gate-100%20KB%20%E2%89%A4%203s-success)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
<!-- CI badge (enable after first run):
![scan](https://github.com/kofukuDESU/proxy-scanner/actions/workflows/scan.yml/badge.svg)
-->

> **Design motto: no retries, no guesswork — evidence, or it's dead.**
> One Xray start attempt, one endpoint pass, one speed probe, one node attempt.
> A node that answers but crawls is `SLOW`, never "working".

---

## Features

- **Real tunnel testing** — every config runs through an actual Xray SOCKS5 session (built-in pure-Python SOCKS5 client; no PySocks required).
- **Corroborated endpoints** — a node is alive only when **≥2 distinct probe URLs from ≥2 independent providers** return their *exact* expected response. A single lucky `204` from a captive portal or DNS hijacker is not enough.
- **Honest speed gate** — the full **100 KB** probe must arrive within **3 s** wall clock (single download, no mirror fallback). Raw KB/s is logged, not gated.
- **Exit-IP transparency check** — a node whose exit IP equals your own is not tunnelling anything → dropped.
- **Geo-only enrichment** — country code + flag in the remark. No site/Gemini checks.
- **Robust parsing** — query aliases (`publicKey→pbk`, `shortId→sid`, …), tolerant of unknown/duplicate params, base64/URI sanitization, connection-fingerprint dedupe (label-independent).
- **CI-friendly** — non-interactive, auto-installs Xray (SHA256-verified), `--time-budget` graceful stop, `logs/summary.json` + `$GITHUB_STEP_SUMMARY` report.

---

## Pipeline

```mermaid
flowchart TD
    subgraph S1["Step 1 · Source"]
        A["sub_links.txt<br/>(subscription URLs + inline links)"] --> B["fetch once / read file"]
        B --> C["normalize + base64 decode"]
        C --> D["parse + fingerprint dedupe"]
        D --> ALL["ALIVE/all.txt"]
    end

    subgraph S2["Step 2 · Endpoint + Speed"]
        E["Xray session<br/>(1 start attempt)"] --> F["endpoint corroboration<br/>2 endpoints / 2 providers"]
        F --> G["exit-IP trace +<br/>transparency check"]
        G --> H["100 KB probe ≤ 3 s<br/>(single download)"]
        H --> WORK["ALIVE/working.txt"]
    end

    subgraph S3["Step 3 · Geo enrich"]
        I["country from trace<br/>(fallback: ipinfo / country.is)"] --> ENR["ALIVE/enriched.txt<br/>🇩🇪-DE-001-1234KB"]
    end

    D --> E
    H --> I
    F -. "fail" .-> LOG["logs/endpoint_checks.txt"]
    H -. "slow" .-> LOG
    G -. "transparent" .-> LOG
```

Steps are combinable: `1`, `1+2`, `1+2+3`. In **enrich-only** mode (`1+3`) the endpoint check still runs to mark dead nodes as `DEAD`.

---

## How a node earns `PASS`

Three gates, all on **one** Xray session:

1. **Endpoint corroboration** (single pass, no retries)
2. **Exit IP ≠ your own exit IP**
3. **Full 100 KB downloaded within 3 s**

### Endpoint decision logic

```mermaid
flowchart TD
    S["probe through the node's SOCKS5 session"] --> P0["1 · Cloudflare generate_204"]
    P0 --> P1["2 · gstatic (www) generate_204"]
    P1 --> C1{"≥2 endpoints OK<br/>AND ≥2 providers?"}
    C1 -- yes --> PASS["PASS → trace + speed gate"]
    C1 -- no --> P2["3 · gstatic (connectivitycheck) generate_204"]
    P2 --> C2{"rule met?"}
    C2 -- yes --> PASS
    C2 -- no --> P3["4 · Apple hotspot-detect (200 + 'success')"]
    P3 --> C3{"rule met?"}
    C3 -- yes --> PASS
    C3 -- no --> FAIL["ENDPOINT_FAILED → dead"]
```

Each probe counts **only** on its exact expected response (`204` with an *empty* body; Apple `200` containing `success`). The loop **exits early** as soon as the rule is satisfied, so a healthy node usually hits just 2 URLs. Whole stage is capped at `ENDPOINT_BUDGET = 25 s`.

| # | Probe | Expect | Provider |
|---|-------|--------|----------|
| 1 | `cp.cloudflare.com/generate_204` | 204, empty | `cloudflare.com` |
| 2 | `www.gstatic.com/generate_204` | 204, empty | `gstatic.com` |
| 3 | `connectivitycheck.gstatic.com/generate_204` | 204, empty | `gstatic.com` |
| 4 | `captive.apple.com/hotspot-detect.html` | 200 + `success` | `apple.com` |

> ⚠️ Probes 2 and 3 are the **same provider** (Google). `gstatic + gstatic` alone does **not** satisfy the cross-provider rule — one intercepted POP can't fake two independent organizations.

### Speed gate

- One request: `https://speed.cloudflare.com/__down?bytes=100000`
- **PASS ⇔ `received ≥ 100 000 B` AND `elapsed ≤ 3.0 s`.**
- No KB/s threshold, no second mirror, no retry. KB/s / TTFB / throughput are recorded for the logs only.

---

## Verdicts

```mermaid
flowchart TD
    T["config"] --> V{"parseable?"}
    V -- no --> PF["parse_failed.txt"]
    V -- yes --> SUP{"testable scheme / format?"}
    SUP -- no --> UNS["unsupported<br/>(kept in all.txt)"]
    SUP -- yes --> X{"Xray starts +<br/>config accepted?"}
    X -- no --> ST["STARTUP_FAILED /<br/>CORE_CONFIG_REJECTED"]
    X -- yes --> EP{"endpoint rule met?"}
    EP -- no --> DF["ENDPOINT_FAILED"]
    EP -- yes --> TR{"exit IP == local IP?"}
    TR -- yes --> TE["TRANSPARENT_EGRESS"]
    TR -- no --> SP{"100 KB ≤ 3 s?"}
    SP -- no --> SL["SLOW"]
    SP -- yes --> OK["PASS → working.txt"]
```

| Reason | Meaning | Counted as |
|--------|---------|-----------|
| `PASS` | All three gates satisfied | working |
| `SLOW` | Endpoints OK, but 100 KB not completed within 3 s | dropped |
| `ENDPOINT_FAILED` | Corroboration rule not met | dead |
| `TRANSPARENT_EGRESS` | Exit IP equals this machine's exit IP | dropped |
| `STARTUP_FAILED` | Xray process didn't come up | dead |
| `CORE_CONFIG_REJECTED` | Xray refused the generated config | invalid |
| `UNSUPPORTED_*` | Scheme/transport/param not testable (e.g. ss plugin, hy2 obfs) | unsupported |
| `INVALID_*` | Malformed link (bad host/port/auth/reality) | invalid |
| `WORKER_ERROR` | Unexpected exception | failed |
| `SKIPPED` | Time budget / stop reached | skipped |

Invalid links, unsupported transports, and dead nodes are **three separate buckets** — a broken link is never counted as a working proxy.

---

## One config, one session

```mermaid
sequenceDiagram
    participant W as Worker
    participant X as Xray (SOCKS5)
    participant E as Endpoints
    participant T as Trace / Geo
    participant S as Speed mirror

    W->>X: spawn (1 attempt), wait for SOCKS greeting
    W->>E: probe up to 4 URLs (single pass, early exit)
    E-->>W: ≥2 OK from ≥2 providers
    W->>T: GET trace (ip, loc)
    T-->>W: exit IP + country
    W->>S: GET 100 KB (3 s budget)
    S-->>W: full payload in time
    W->>W: PASS → working.txt + enriched remark
    W->>X: terminate
```

---

## Example results

*Illustrative data — your own runs write real numbers to `logs/summary.json`.*

```mermaid
pie showData title Verdict distribution (1000 configs)
    "PASS" : 180
    "SLOW" : 95
    "ENDPOINT_FAILED" : 520
    "TRANSPARENT" : 15
    "UNSUPPORTED" : 120
    "INVALID" : 70
```

```mermaid
xychart-beta
    title "100 KB completion time — tested nodes (example)"
    x-axis [under1s, 1to2s, 2to3s, over3s]
    y-axis "configs" 0 --> 400
    bar [210, 165, 90, 335]
```

`over3s` (and incomplete downloads) are `SLOW` and dropped from `working.txt`.

---

## Quick start

```bash
pip install requests
# put subscription URLs and/or proxy links in sub_links.txt (one per line, '#' comments ok)
python proxy_pipeline.py                 # interactive (TTY)
python proxy_pipeline.py --steps "1+2+3" # non-interactive
python proxy_pipeline.py --self-test     # offline parser/logic sanity check
```

Xray is auto-installed into `./bin/` (pinned `v26.11.9`, SHA256-verified) if missing.
Disable with `--no-install-xray`, or point at your own via `XRAY_BINARY`.

```bash
# test a local file instead of fetching
python proxy_pipeline.py --steps "1+2+3" --custom-file nodes.txt

# CI-style: bounded runtime, fewer workers, custom output dir
python proxy_pipeline.py --steps "1+2+3" --time-budget 25 --workers 16 --out-dir run1
```

---

## CLI

| Flag | Default | Description |
|------|---------|-------------|
| `--steps` | CI: `1+2+3` | Step combo (`1`, `1+2`, `1+2+3`). Env: `PROXY_STEPS`. |
| `--custom-file` | – | Load this file as the source instead of fetching. |
| `--workers` | `40` | Concurrent test workers (steps 2/3). |
| `--time-budget` | `0` | Minutes; stop gracefully after this (0 = unlimited). |
| `--fetch-proxy` | – | Proxy for fetching subscriptions / installing Xray. Env: `FETCH_PROXY`. |
| `--no-egress-check` | off | Disable the exit-IP transparency check. |
| `--strict-params` | off | Reject links with unknown query parameters. |
| `--socks-impl` | `builtin` | `builtin` (no deps) or `pysocks` (needs `requests[socks]`). |
| `--out-dir` | cwd | Base directory for `ALIVE/` and `logs/`. |
| `--no-install-xray` | off | Don't auto-download Xray when missing. |
| `--self-test` | – | Run offline self-test and exit. |

> `allowInsecure=1` is honored from the **first** attempt (there is no retry). No `--min-kbps`, `--retry-failed`, or insecure-retry flags exist in this edition.

## Environment variables

| Var | Purpose |
|-----|---------|
| `PROXY_STEPS` | Default step combo when `--steps` is absent. |
| `FETCH_PROXY` | Proxy for subscription fetch / Xray install (socks needs PySocks). |
| `TRACE_URL` | Override the exit-IP/geo echo endpoint (default Cloudflare trace). |
| `LOCAL_EXIT_IP` | Pin your expected exit IP for the transparency check. |
| `XRAY_VERSION` | Release pin (default `v26.11.9`; `latest` allowed). |
| `XRAY_BINARY` | Use an existing Xray binary instead of auto-install. |
| `GITHUB_ACTIONS` / `CI` | Detected → non-interactive, steps default `1+2+3`. |
| `GITHUB_STEP_SUMMARY` | Appended with a Markdown report automatically. |

---

## Outputs

```
ALIVE/
  all.txt         deduplicated source configs
  working.txt     configs that passed endpoint + transparency + speed gates
  enriched.txt    geo-annotated configs
logs/
  endpoint_checks.txt   per-config verdict + evidence
  speed_test.txt        speed table (fastest first) + avg/median/max
  enrich_checks.txt     geo diagnostics
  parse_failed.txt      redacted IDs of unparseable links
  failed.txt            redacted IDs of failed subscription URLs
  summary.json          machine-readable summary
```

**Enriched remark format**

```
alive : {flag}-{CC}-{idx:03d}-{kbps}KB     e.g. 🇩🇪-DE-001-1234KB
dead  : {flag}-{CC}-DEAD-{idx:03d}         (enrich-only mode)
unknown country → UN
```

---

## Supported protocols & transports

| Testable | Retained but not testable |
|----------|---------------------------|
| `vmess`, `vless`, `trojan`, `ss`, `hy2`/`hysteria2`, `socks`/`socks5`/`socks5h` | `ssr`, `hysteria`/`hy`, `tuic`/`tuic5`, `wireguard`/`wg`, `anytls`, `socks4`/`socks4a` |

- **Transports:** `tcp` (raw), `ws`, `grpc`, `h2`, `httpupgrade`, `xhttp` (splithttp), `hysteria`.
- **Security:** `none`, `tls`, `reality`.
- **Explicitly unsupported (bucketed, not "dead"):** ss plugins/obfs, hysteria2 obfs (salamander), vmess JSON with external query, REALITY without `pbk` or over an unsupported transport.

---

## GitHub Actions

```yaml
name: scan
on:
  workflow_dispatch:
  schedule:
    - cron: "0 */6 * * *"

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install requests
      - name: Run scanner
        run: python proxy_pipeline.py --steps "1+2+3" --time-budget 25 --workers 16
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: results
          path: |
            ALIVE/
            logs/
```

The job writes a report to `$GITHUB_STEP_SUMMARY` and `logs/summary.json` even when the time budget cuts testing short.

---

## Verification

- `--self-test` covers parsing, dedupe, sanitization, the speed-gate predicate, and endpoint provider diversity.
- The built-in SOCKS5 transport is validated end-to-end (HTTP, `204`, keep-alive, TLS-over-SOCKS) against urllib3 2.x.
- Offline integration runs confirm: fast nodes → `PASS`, a node stalling past 3 s → `SLOW` (dropped), dead endpoints in enrich-only → `DEAD`.

## Design trade-offs (intentional)

- **No retries** → a flaky node where only one provider answers on the first pass is `DEAD`. Strict by design.
- **Single speed mirror** (Cloudflare) → no fallback if it's unreachable from the exit.
- **Fail-closed install** → a transient GitHub hiccup during auto-install aborts the run; set `XRAY_BINARY` to a pre-installed binary if that's a problem.
- **40 workers** spawn 40 Xray processes (~1–2 GB RSS). Lower `--workers` on small runners.

## Requirements

- Python **3.10+**, `requests`
- Xray (auto-installed, or supply `XRAY_BINARY`)
- Optional: `requests[socks]` for `--socks-impl pysocks` or a SOCKS `--fetch-proxy`

## Disclaimer

Test only proxies you are authorized to use. This tool makes outbound connections through the supplied configs; respect applicable laws and the terms of the services you probe.

## License

MIT — see [LICENSE](LICENSE).
