name: proxy-pipeline

on:
  schedule:
    - cron: '22 16 * * *'
  workflow_dispatch:
    inputs:
      steps:
        description: 'Steps: 1, 1+2, or 1+2+3'
        default: '1+2+3'
        required: true
      custom_file:
        description: 'Optional repository file (e.g. known_working.txt or ALIVE/all.txt)'
        default: ''
        required: false
      limit:
        description: 'Test at most N configs; 0 = all'
        type: number
        default: 0
        required: false
      batch_count:
        description: 'Number of partitions (use a fixed input snapshot)'
        type: number
        default: 1
        required: false
      batch_index:
        description: 'Zero-based partition to run (0..batch_count-1)'
        type: number
        default: 0
        required: false
      time_budget:
        description: 'Minutes; stop gracefully after this (0 = unlimited)'
        type: number
        default: 0
        required: false
      workers:
        description: 'Parallel workers'
        type: number
        default: 40
        required: false
      fetch_proxy:
        description: 'Optional proxy for fetching subscriptions / installing xray'
        default: ''
        required: false
      self_test:
        description: 'Run the built-in self-test instead of the pipeline'
        type: boolean
        default: false

permissions:
  contents: write

concurrency:
  group: proxy-pipeline
  cancel-in-progress: false

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 180
    env:
      PYTHONUNBUFFERED: '1'
    steps:
      - name: Checkout
        uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: true

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'
          cache: pip

      - name: Install dependencies
        run: |
          python -m pip install --upgrade pip
          pip install requests 'requests[socks]' aioquic cryptography certifi

      - name: Self-test
        if: ${{ github.event.inputs.self_test == 'true' }}
        run: python claude12.py --self-test

      - name: Run pipeline
        if: ${{ github.event.inputs.self_test != 'true' }}
        continue-on-error: true
        env:
          IN_STEPS: ${{ github.event.inputs.steps || '1+2+3' }}
          IN_CUSTOM: ${{ github.event.inputs.custom_file || '' }}
          IN_LIMIT: ${{ github.event.inputs.limit || 0 }}
          IN_BC: ${{ github.event.inputs.batch_count || 1 }}
          IN_BI: ${{ github.event.inputs.batch_index || 0 }}
          IN_TB: ${{ github.event.inputs.time_budget || 0 }}
          IN_WORKERS: ${{ github.event.inputs.workers || 40 }}
          IN_FETCH: ${{ github.event.inputs.fetch_proxy || '' }}
        run: |
          set -euo pipefail
          args=(--steps "$IN_STEPS" --workers "$IN_WORKERS")
          if [ -n "${IN_CUSTOM:-}" ]; then args+=(--custom-file "$IN_CUSTOM"); fi
          if [ "${IN_LIMIT:-0}" != "0" ]; then args+=(--limit "$IN_LIMIT"); fi
          if [ "${IN_BC:-1}" != "1" ]; then
            args+=(--batch-count "$IN_BC" --batch-index "${IN_BI:-0}")
          fi
          if [ "${IN_TB:-0}" != "0" ]; then args+=(--time-budget "$IN_TB"); fi
          if [ -n "${IN_FETCH:-}" ]; then args+=(--fetch-proxy "$IN_FETCH"); fi
          echo "Running: python claude12.py ${args[*]}"
          python claude12.py "${args[@]}"

      - name: List results
        if: always()
        run: |
          echo '=== ALIVE ==='
          ls -la ALIVE/ || true
          echo '=== logs ==='
          ls -la logs/ || true
          echo '=== summary.json ==='
          cat logs/summary.json 2>/dev/null || true

      - name: Upload artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: pipeline-output-${{ github.run_id }}
          path: |
            ALIVE/
            logs/
          if-no-files-found: warn
          retention-days: 30

      - name: Commit results
        if: always() && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')
        continue-on-error: true
        run: |
          set -euo pipefail
          git config user.name  "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          shopt -s nullglob
          # Per-protocol files (working_<proto>.txt / enriched_<proto>.txt) are
          # captured by these globs together with the flat outputs.
          files=(ALIVE/*.txt logs/*.txt logs/*.json logs/*.jsonl)
          if [ ${#files[@]} -eq 0 ]; then
            echo "No output files to commit."
            exit 0
          fi
          git add -f "${files[@]}"
          if git diff --cached --quiet; then
            echo "No changes to commit."
            exit 0
          fi
          git commit -m "chore: update proxy scan outputs ($(date -u +%Y-%m-%dT%H:%MZ))"
          git push
