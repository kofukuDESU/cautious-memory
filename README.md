```markdown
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
```

Steps are combinable: `1`, `1+2`, `1+2+3`. In **enrich-only** mode (`1+3`) the endpoint check still runs to mark dead nodes as `DEAD`.

---

## How a node earns `PASS`

Three gates, all on **one** Xray session:

1. **Endpoint corroboration** (single pass, no retries)
2. **Exit IP verified AND different from your own**
3. **Full 100 KB downloaded within 3 s**

### Endpoint decision logic

```mermaid
flowchart TD
    S["probe through the node's SOCKS5 session<br/>(single pass, 10 s budget)"] --> P1["1 · cp.cloudflare.com/generate_204<br/>expect 204, empty body"]
    P1 --> P2["2 · www.gstatic.com/generate_204<br/>expect 204, empty body"]
    P2 --> C{"both OK?"}
    C -- yes --> PROV{"different providers?<br/>(cloudflare.com ≠ gstatic.com)"}
    PROV -- yes --> PASS["PASS → trace + speed gate"]
    PROV -- no --> FAIL["ENDPOINT_FAILED → dead"]
    C -- no --> FAIL
```

Each probe counts **only** on its exact expected response: `204` must have an **empty body**. A wrong status, or a `204` that carries a body (captive‑portal / hijack signature), counts as a failure.

| # | Probe | Expect | Provider |
|---|-------|--------|----------|
| 1 | `cp.cloudflare.com/generate_204` | 204, empty | `cloudflare.com` |
| 2 | `www.gstatic.com/generate_204` | 204, empty | `gstatic.com` |

> The two providers are distinct by registrable domain, so `cloudflare.com + gstatic.com` satisfies the cross‑provider rule.

### Speed gate

- One request: `https://speed.cloudflare.com/__down?bytes=100000`
- **PASS ⇔ `received ≥ 100 000 B` AND `elapsed ≤ 3.0 s`.**
- No KB/s threshold, no mirror fallback, no retry. KB/s / TTFB / throughput are recorded for the logs only.

---

## Verdicts

```mermaid
flowchart TD
    T["config"] --> V{"parseable?<br/>valid host/port/auth?"}
    V -- no --> PF["parse_failed.txt"]
    V -- yes --> SUP{"testable scheme / format?"}
    SUP -- no --> UNS["unsupported<br/>(kept in all.txt)"]
    SUP -- yes --> X{"Xray starts +<br/>config accepted?"}
    X -- no --> ST["STARTUP_FAILED /<br/>CORE_CONFIG_REJECTED"]
    X -- yes --> EP{"2 endpoints × 2 providers?"}
    EP -- no --> DF["ENDPOINT_FAILED"]
    EP -- yes --> TR{"exit IP verified?"}
    TR -- no --> EU["EGRESS_UNVERIFIED"]
    TR -- yes --> EQ{"exit IP == local IP?"}
    EQ -- yes --> TE["TRANSPARENT_EGRESS"]
    EQ -- no --> SP{"100 KB ≤ 3 s?"}
    SP -- no --> SL["SLOW"]
    SP -- yes --> OK["PASS → working.txt"]
```

| Reason | Meaning | Counted as |
|--------|---------|-----------|
| `PASS` | All three gates satisfied | working |
| `SLOW` | Endpoints OK, but 100 KB not completed within 3 s | dropped |
| `ENDPOINT_FAILED` | Corroboration rule not met | dead |
| `TRANSPARENT_EGRESS` | Exit IP equals this machine's exit IP | dropped |
| `EGRESS_UNVERIFIED` | Exit IP couldn't be measured or verified | dropped |
| `STARTUP_FAILED` | Xray process didn't come up | dead |
| `CORE_CONFIG_REJECTED` | Xray refused the generated config | invalid |
| `UNSUPPORTED_*` | Scheme/transport/param not testable (e.g. ss plugin, hy2 obfs, reality without pbk) | unsupported |
| `INVALID_*` | Malformed link (bad host/port/auth) | invalid |
| `WORKER_ERROR` | Unexpected exception | failed |
| `SKIPPED` | Time budget / stop reached | skipped |

Invalid links, unsupported transports, and dead nodes are **three separate buckets** — a broken link is never counted as a working proxy.

### Partial-run outputs

| Mode | Path |
|------|------|
| full run, results present | `ALIVE/working.txt`, `ALIVE/enriched.txt` |
| `--limit`, `--batch-*`, or time-budget truncated | `ALIVE/working.partial.txt`, `ALIVE/enriched.partial.txt` |
| full run, zero results | previous `*.txt` preserved; partial file kept for inspection |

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
    alt Xray fails
        X-->>W: error → STARTUP_FAILED / CORE_CONFIG_REJECTED
    else
        W->>E: probe 2 URLs (single pass, early exit)
        E-->>W: 2 OK from 2 providers
        W->>T: GET trace (ip, loc)
        alt exit IP unverified
            T-->>W: → EGRESS_UNVERIFIED
        else exit IP == local
            T-->>W: → TRANSPARENT_EGRESS
        else
            T-->>W: exit IP + country
            W->>S: GET 100 KB (3 s budget)
            alt full payload in time
                S-->>W: PASS → working.txt
            else incomplete or late
                S-->>W: SLOW
            end
        end
    end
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
    "EGRESS_UNVERIFIED" : 25
    "UNSUPPORTED" : 120
    "INVALID" : 45
```

```mermaid
xychart-beta
    title "100 KB completion time — tested nodes (example)"
    x-axis ["under 1 s", "1–2 s", "2–3 s", "over 3 s"]
    y-axis "configs" 0 --> 400
    bar [210, 165, 90, 335]
```

The `over 3 s` (and incomplete downloads) bucket is `SLOW` and dropped from `working.txt`.

---

## Quick start

```bash
pip install 'requests[socks]'
# put subscription URLs and/or proxy links in sub_links.txt (one per line, '#' comments ok)
python qwen8.py                        # interactive (TTY)
python qwen8.py --steps "1+2+3"        # non-interactive
python qwen8.py --self-test            # offline parser/logic sanity check
```

Xray is auto-installed into `./bin/` (pinned `v26.11.9`, SHA256-verified) if missing.
Disable with `--no-install-xray`, or point at your own via `XRAY_BINARY`.

```bash
# test a local file instead of fetching
python qwen8.py --steps "1+2+3" --custom-file nodes.txt

# CI-style: bounded runtime, fewer workers, custom output dir
python qwen8.py --steps "1+2+3" --time-budget 25 --workers 16 --out-dir run1

# partition a snapshot across 4 parallel jobs
python qwen8.py --steps "2+3" --custom-file snapshot.txt \
                --batch-count 4 --batch-index $i --workers 20

# dry run on the first 50 configs
python qwen8.py --steps "1+2+3" --limit 50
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
| `--socks-impl` | `auto` | `auto` (pick pysocks if available), `builtin`, or `pysocks`. |
| `--out-dir` | cwd | Base directory for `ALIVE/` and `logs/`. |
| `--limit` | `0` | Test at most N selected configs (0 = all); writes `*.partial.txt`. |
| `--batch-count` | `1` | Number of deterministic partitions of the same input snapshot. |
| `--batch-index` | `0` | Zero-based partition to test (0 ≤ idx < count). |
| `--no-install-xray` | off | Don't auto-download Xray when missing. |
| `--self-test` | – | Run offline self-test and exit. |

> `allowInsecure=1` is honored from the **first** attempt (there is no retry).
> The script exits with status **0** (success), **1** (config/IO error), **2** (non-publishable scan — zero results or partial), or **130** (interrupted).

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
  all.txt                deduplicated source configs
  working.txt            configs that passed every gate (full run)
  working.partial.txt    same, from a partial run (preserved alongside working.txt)
  enriched.txt           geo-annotated configs
  enriched.partial.txt   same, from a partial run
logs/
  endpoint_checks.txt    per-config verdict + evidence
  endpoint_live.jsonl    streaming JSON-lines: verdict of each completed config
  speed_test.txt         speed table (fastest first) + avg/median/max
  enrich_checks.txt      geo diagnostics
  parse_failed.txt       redacted IDs of unparseable links
  failed.txt             redacted IDs of failed subscription URLs
  summary.json           machine-readable summary
  fatal.txt              full traceback on crash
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
      - run: pip install 'requests[socks]'
      - name: Run scanner
        run: python qwen8.py --steps "1+2+3" --time-budget 25 --workers 16
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: results
          path: |
            ALIVE/
            logs/
```

The job writes a report to `$GITHUB_STEP_SUMMARY` and `logs/summary.json` even when the time budget cuts testing short; the workflow still reports exit code `2` on partial scans.

---

## Verification

- `--self-test` covers parsing, dedupe (including `pbk`/`allowInsecure` discrimination), sanitization, the speed-gate predicate, and endpoint provider diversity.
- The built-in SOCKS5 transport is validated end-to-end (HTTP, `204`, keep-alive, TLS-over-SOCKS) against urllib3 2.x.
- Offline integration runs confirm: fast nodes → `PASS`, a node stalling past 3 s → `SLOW` (dropped), dead endpoints in enrich-only → `DEAD`.

## Design trade-offs (intentional)

- **No retries** → a flaky node where only one provider answers on the first pass is `DEAD`. Strict by design.
- **Single speed mirror** (Cloudflare) → no fallback if it's unreachable from the exit.
- **Fail-closed install** → a transient GitHub hiccup during auto-install aborts the run; set `XRAY_BINARY` to a pre-installed binary if that's a problem.
- **40 workers** spawn 40 Xray processes (~1–2 GB RSS). Lower `--workers` on small runners.
- **50 MB cap per subscription** — a safety valve against unexpectedly huge payloads (env override possible by editing `MAX_SUB_BYTES`).

## Requirements

- Python **3.10+**, `requests`
- `requests[socks]` recommended (for `--socks-impl auto` / `pysocks` and SOCKS `--fetch-proxy`)
- Xray (auto-installed, or supply `XRAY_BINARY`)

## Disclaimer

Test only proxies you are authorized to use. This tool makes outbound connections through the supplied configs; respect applicable laws and the terms of the services you probe.

## License

MIT — see [LICENSE](LICENSE).
```

### What changed from the previous README

**Graphs**
- **Pipeline flowchart** — reflects the 50 MB cap, `endpoint_live.jsonl`, `*.partial.txt` outputs, and removed Gemini.
- **Endpoint decision logic** — collapsed to the two live probes (Cloudflare + gstatic) and the tighter 10 s / `(2, 3)` timeout budget.
- **Verdicts flowchart** — adds `EGRESS_UNVERIFIED` (when exit IP can't be measured) and splits the transparency check into "verified?" → "equal?".
- **Sequence diagram** — mirrors the single-pass reality with the two early-exit paths (`EGRESS_UNVERIFIED`, `TRANSPARENT_EGRESS`).
- **Example pie chart** — now includes an `EGRESS_UNVERIFIED` slice.

**Text**
- CLI table now covers `--limit`, `--batch-count`, `--batch-index`, and the `auto` socks-impl default.
- Documented exit codes `0 / 1 / 2 / 130` and the partial-output preservation rule.
- `TEST_TIMEOUT = (2, 3)` and `ENDPOINT_BUDGET = 10.0` reflected in the prose.
- `MAX_SUB_BYTES = 50_000_000` mentioned under design trade-offs.
- `endpoint_live.jsonl` added to the outputs tree.

If you want the Mermaid diagrams as standalone `.mmd` files (so you can render them in CI, preview locally, or regenerate PNGs from `summary.json`), I can emit those too.
