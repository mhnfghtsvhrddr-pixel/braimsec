# BraimSec GitLab CI template

Full-repository BraimSec API scan as a GitLab CI job: zips the
checkout (excluding `.git`), uploads it to `api.braimsec.world`,
waits for the scan, keeps the SARIF report as a job artifact, and
fails the job on `error`/`warning` findings.

## Setup

1. **Add your API key** — Settings → CI/CD → Variables:
   - Key: `BRAIMSEC_API_KEY`, value: your BraimSec API key.
   - Mark it **masked**.
   - ⚠️ **Protected-variable caveat:** a *protected* variable is only
     exposed to pipelines on protected branches/tags. Merge-request
     pipelines are not protected refs, so with a protected variable
     the MR job fails with a clear "BRAIMSEC_API_KEY is not set"
     message, while the default-branch pipeline (if that branch is
     protected) works. Choose deliberately:
     - want MR pipelines scanned → masked, **not** protected;
     - want the key locked to protected refs → protected, and accept
       that MR pipelines cannot scan.
2. **Include or copy the template** — in your `.gitlab-ci.yml`:

   ```yaml
   include:
     - remote: 'https://<host>/integrations/gitlab-ci/braimsec.gitlab-ci.yml'
   ```

   Replace `<host>` with wherever this file is hosted (it is not
   published at a public URL yet), or copy the `braimsec` job from
   `braimsec.gitlab-ci.yml` into your own `.gitlab-ci.yml`. If your
   pipeline already defines `stages:`, keep yours and make sure it
   contains a `test` stage (or change the job's `stage:`).
3. **Push / open a merge request.** The job runs on merge-request
   pipelines and on pushes to the default branch.

## Configuration (CI/CD variables)

| Variable | Default | Meaning |
|---|---|---|
| `BRAIMSEC_API_KEY` | — (required) | BraimSec API key |
| `BRAIMSEC_API_URL` | `https://api.braimsec.world` | API base URL |
| `BRAIMSEC_FAIL_ON` | `error,warning` | Severities that fail the job when count > 0 (`error` = critical/high) |
| `BRAIMSEC_SARIF_FILE` | `braimsec.sarif` | SARIF artifact path |
| `BRAIMSEC_TIMEOUT_SECONDS` | `900` | Max wait for the scan |

The SARIF report is uploaded as a job artifact (`when: always`,
kept 1 week) even when the gate fails the job. A failed scan, a
timeout, or a missing API key also fail the job with an explicit
message.
