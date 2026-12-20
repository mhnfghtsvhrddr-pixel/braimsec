# BraimSec PR Review Bot

GitHub Action that reviews the **diff**, not the repo. Copy
`braimsec.yml` into your repository at `.github/workflows/braimsec.yml`.

## What it does

On every pull request the bot:

1. Diffs `base...head` and scans **only changed files** (Semgrep +
   BraimSec taint rules + gitleaks).
2. Keeps a finding only if its line is an **added** line **and** the same
   rule doesn't fire on the same code in the base revision (a legacy line
   moved by refactoring is not "new"). Overlapping findings on one line
   collapse to a single comment (our taint rules first).
3. Applies the gates — a comment is posted only for:
   - severity `error`, **and**
   - `gitleaks` (leaked secret — deterministic), **or**
   - AI verdict `vulnerable` from BraimSec's AI-review layer.
   
   Warnings never comment. If the AI fails or times out, the bot stays
   silent and logs instead of commenting unreviewed.
4. Posts one inline review comment per finding, with the AI explanation
   and — for taint findings — the exploitation path (Part 3 trace).

## Setup

1. Copy the workflow file.
2. *(Recommended)* Add repository secrets so the AI gate works:
   - `BRAIMSEC_AI_API_URL` — OpenAI-compatible endpoint
   - `BRAIMSEC_AI_API_KEY`
   - `BRAIMSEC_AI_MODEL` (optional)
   
   Without them, only leaked secrets can produce comments — by design.

## Local dry-run

```bash
python scanner/prbot.py /path/to/repo --base HEAD~1 --head HEAD
```

Prints the JSON report without posting. Add `--post --repo-slug
owner/repo --pr 123` with `GITHUB_TOKEN` set to actually post.

## Honest limits (v1)

- Python taint traces are intra-file (Part 3 v1 limit propagates here).
- SCA (dependency) findings are not reviewed on diffs yet.
- The bot needs full git history (`fetch-depth: 0`); shallow clones break
  the base-branch dedup.

---

## BraimSec API scan action (`action.yml`)

A second, separate integration: a composite action that scans the
**whole repository** through the BraimSec API instead of reviewing
the PR diff locally. It zips the workspace (excluding `.git`),
uploads it to `POST /api/scans`, polls until the scan is `done` or
`failed`, downloads the SARIF report, and fails the job when a gated
severity has findings. Pick this for a merge gate + SARIF in GitHub
code scanning; pick the PR bot above for inline review comments.

> **Not published yet.** This action is not on the GitHub Marketplace.
> The `uses:` line below is a placeholder (`owner/repo/...@ref`) —
> replace it with the real repository and ref once the project owner
> publishes it. Until then you can vendor this directory into your
> own repository and reference it by local path
> (`uses: ./integrations/github-action`).

### Usage

1. Add a repository secret named `BRAIMSEC_API_KEY`
   (Settings → Secrets and variables → Actions) with your BraimSec
   API key. Never put the key inline in a workflow file.
2. Add a workflow (a ready-to-copy version is in
   `example-workflow.yml`):

```yaml
name: BraimSec API Scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write  # only for the optional upload-sarif step
jobs:
  braimsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: BraimSec API scan
        id: braimsec
        uses: owner/repo/integrations/github-action@v1  # placeholder — see above
        with:
          api-key: ${{ secrets.BRAIMSEC_API_KEY }}

      # Optional: show findings in GitHub code scanning. Runs even
      # when the gate failed, and never fails the workflow itself.
      - name: Upload SARIF
        if: always()
        continue-on-error: true
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: braimsec.sarif
          category: braimsec
```

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `api-key` | — (required) | BraimSec API key, from a secret |
| `api-url` | `https://api.braimsec.world` | API base URL |
| `fail-on` | `error,warning` | Severities that fail the job when count > 0 (`error` = critical/high) |
| `sarif-file` | `braimsec.sarif` | Where to write the SARIF report |
| `timeout-seconds` | `900` | Max wait for the scan |

### Outputs

`scan-id`, `sarif-file`, `error-count`, `warning-count` — e.g.
`${{ steps.braimsec.outputs.error-count }}`. Outputs are written
even when the gate fails, so a later `if: always()` step can still
upload the SARIF file. A failed scan or a timeout also fails the
job, with the scan id and reason in the log.
