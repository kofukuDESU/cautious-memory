# proxy-scanner

**Evidence-based proxy config scanner.** Fetch subscriptions → test each node through a real
[Xray](https://github.com/XTLS/Xray-core) session → keep only what provably works → tag with geolocation.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Xray](https://img.shields.io/badge/xray-v26.11.9-orange)
![Retries](https://img.shields.io/badge/retries-none-critical)
![Speed gate](https://img.shields.io/badge/speed%20gate-100%20KB%20%E2%89%A4%203s-success)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

> **Design motto: no retries, no guesswork — evidence, or it's dead.**
> One Xray start attempt, one endpoint pass, one speed probe, one node attempt.
> A node that answers but crawls is `SLOW`, never "working".

---

## Features

- **Real tunnel testing** — every config runs through an actual Xray SOCKS5 session (built-in pure-Python SOCKS5 client; `requests[socks]` recommended for the `auto`/`pysocks` paths).
- **Corroborated endpoints** — a node is alive only when **≥2 distinct probe URLs from ≥2 independent providers** (Cloudflare + Google) return their *exact* expected response. A single lucky `204` from a captive portal or DNS hijacker is not enough.
- **Honest speed gate** — the full **100 KB** probe must arrive within **3 s** wall clock (single download, no mirror fallback, no retry).
- **Exit-IP transparency check** — a node whose exit IP equals your own, or whose exit IP can't be verified, is dropped.
- **Geo-only enrichment** — country code + flag in the remark.
- **Robust parsing** — query aliases (`publicKey→pbk`, `shortId→sid`, …), tolerant of unknown/duplicate params, base64/URI sanitization, connection-fingerprint dedupe (label-independent; distinguishes `pbk`, `sid`, `spx`, `fp`, `alpn`, `allowInsecure`, `extra`).
- **CI-friendly** — non-interactive, auto-installs Xray (SHA256-verified), `--time-budget` graceful stop, `--batch-count`/`--batch-index` partitioning, `--limit` for dry runs, `logs/summary.json` + `$GITHUB_STEP_SUMMARY`.
- **Partial-run safety** — partial runs write `*.partial.txt`; previous `working.txt` / `enriched.txt` are preserved. Exit status **2** signals a non-publishable scan.

---

## Pipeline

```mermaid
flowchart TD
    subgraph S1["Step 1 · Source"]
        A["sub_links.txt<br/>(subscription URLs + inline links)"] --> B["fetch once / read file<br/>(50 MB cap per URL)"]
        B --> C["normalize + base64 decode"]
        C --> D["parse + fingerprint dedupe"]
        D --> ALL["ALIVE/all.txt"]
    end

    subgraph S2["Step 2 · Endpoint + Speed"]
        E["Xray session<br/>(1 start attempt)"] --> F["endpoint corroboration<br/>2 endpoints / 2 providers<br/>(single pass, 10 s budget)"]
        F --> G["exit-IP trace +<br/>transparency check"]
        G --> H["100 KB probe ≤ 3 s<br/>(single download)"]
        H --> WORK["ALIVE/working.txt<br/>(or .partial.txt)"]
    end

    subgraph S3["Step 3 · Geo enrich"]
        I["country from trace<br/>(fallback: ipinfo / country.is)"] --> ENR["ALIVE/enriched.txt<br/>🇩🇪-DE-001-1234KB"]
    end

    D --> E
    H --> I
    F -. "fail" .-> LOG["logs/endpoint_checks.txt<br/>+ endpoint_live.jsonl"]
    H -. "slow" .-> LOG
    G -. "transparent / unverified" .-> LOG
