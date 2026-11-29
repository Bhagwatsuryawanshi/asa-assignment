# VulnTracker

A FastAPI service for tracking vulnerability findings, with a small Node notification service. This submission adds shared report links, security fixes, scan reports, a Docker image and a Helm chart.

## Run locally

Use Python **3.11**, Node **20+** and Docker Desktop. Run commands below in PowerShell from the repository root. Stop a running API before updating its virtual environment; Windows can lock `uvicorn.exe`.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

The API requires a signing key file. Create a development key outside the repository, once:

```powershell
$keyFile = Join-Path $env:USERPROFILE '.vulntracker-jwt-key.txt'
if (Test-Path $keyFile -PathType Container) {
    throw "$keyFile is a directory. Choose a different key file path."
}
if (!(Test-Path $keyFile -PathType Leaf)) {
    python -c "import secrets,pathlib,sys; pathlib.Path(sys.argv[1]).write_text(secrets.token_urlsafe(48), encoding='utf-8')" $keyFile
}
$env:SECRET_KEY_FILE = $keyFile
cd app
python -m uvicorn main:app --reload
```

The bare Python imports require starting inside `app/`. Open `http://localhost:8000/docs`; `/` has no route. Keep the key private and stable across restarts. Replacing it invalidates existing login tokens.

In a second terminal, from the repository root:

```powershell
cd notify
npm ci
npm start
```

Notify listens on port 3001. It is still an internal prototype: its unauthenticated webhook routes and unrestricted destinations must not be exposed publicly.

## Try shared reports

In Swagger, use **Try it out**:

1. `POST /auth/register`: supply a username, email and password.
2. `POST /auth/login`: copy `access_token`, click **Authorize**, and paste only the token.
3. `POST /scans`: create a finding and note its returned `id`.
4. `POST /scans/{scan_id}/share`: send `{}` for an unprotected link, or `{"password":"report-password"}`.
5. Open the returned `share_url` without a login token. For a protected link, pass the password in the `password` query field of `GET /share/{token}`.

Links expire after 24 hours. Unknown, expired, revoked or deleted-scan links return 404; a missing/wrong password returns 401. Public results omit `owner_id`. Explicit empty passwords and passwords over 72 UTF-8 bytes are rejected. Multiple links can exist independently for one scan.

The token has 256 bits of random input. Only its SHA-256 digest is stored; optional passwords use bcrypt. Scan deletion removes its share rows so a reused SQLite ID cannot revive an old link. Retrieval also checks the owner and creation time for inconsistent older records.

The optional `DELETE /scans/{scan_id}/share/{share_id}` route revokes a link. It requires its creator's login token. `share_id` is a database identifier, not part of the required creation response; there is no share-management UI/list endpoint in this scope.

`PUBLIC_BASE_URL` defaults to `http://localhost:8000`, the prototype URL permitted by the assignment. Set it for a different port or deployment; request Host headers are not trusted. `ALLOWED_ORIGINS` is an optional comma-separated frontend-origin allowlist. It defaults to no cross-origin access; same-origin Swagger still works.

The required password query parameter can appear in browser history or proxy logs. Application log filtering and response privacy headers reduce exposure but do not remove this risk. Use HTTPS and redact upstream logs.

## Tests

From the root, with the Python environment active:

```powershell
python -m pytest tests/ -v
Push-Location notify
npm ci
npm test
Pop-Location
```

API tests use a separate test database, a temporary signing key and a stub for notification delivery. Node tests start their own server; stop the development notify process or set another `PORT` first. Tests cover ownership, injection, credential logging, token/password storage, expiry boundaries, deletion/ID reuse and revocation. Deprecation warnings remain in some dependencies.

## Docker

After creating `$keyFile` above, build from the root:

```powershell
$keyFile = Join-Path $env:USERPROFILE '.vulntracker-jwt-key.txt'
if (!(Test-Path $keyFile -PathType Leaf)) {
    throw "Create the signing key file using the setup steps above first."
}
docker buildx build --load --metadata-file reports/build-metadata.json -t vulntracker:local .
docker volume create vulntracker-data
docker run -d --name vulntracker-local -p 127.0.0.1:8001:8000 --mount "type=bind,source=$keyFile,target=/run/secrets/jwt-key,readonly" --mount type=volume,source=vulntracker-data,target=/data -e PUBLIC_BASE_URL=http://localhost:8001 -e NOTIFY_SERVICE_URL=http://host.docker.internal:3001 vulntracker:local
docker inspect --format '{{.State.Health.Status}}' vulntracker-local
```

The health status may initially be `starting`; repeat the inspect command until it is `healthy`, then check the API:

```powershell
Invoke-RestMethod http://localhost:8001/health
```

Port 8001 avoids the local development API. The image uses a digest-pinned Python 3.11 slim base, applies available OS updates, runs as UID 10001 and includes a health check. Test packages and local databases are excluded from the image. SQLite data persists in the named volume. The health check verifies the API, not webhook delivery.

Direct dependencies are pinned, but OS repositories and transitive Python resolution can change. Build metadata identifies the actual image; the build is not claimed to be fully reproducible. Remaining image vulnerabilities are recorded in the findings.

## Helm on AWS EKS

The chart deploys the Python API only. Prerequisites:

- A cluster with a default storage class and a NetworkPolicy-capable CNI.
- External Secrets Operator with `external-secrets.io/v1` CRDs.
- An existing AWS Secrets Manager secret whose entire value is a random signing key of at least 32 bytes.
- An IAM role allowing `secretsmanager:GetSecretValue` for only that secret ARN, and `kms:Decrypt` if its key requires it. EKS OIDC trust must restrict audience to `sts.amazonaws.com` and subject to `system:serviceaccount:<namespace>:vulntracker-secret-reader` for the release name below.

For local lint/render checks after the Docker build, install Helm 3 or use the pinned Helm container commands in `.github/workflows/ci.yml`. These native CLI examples require Helm 3:

```powershell
$imageDigest = (Get-Content reports/build-metadata.json -Raw | ConvertFrom-Json).'containerimage.digest'
helm lint ./helm --set "image.digest=$imageDigest" --set aws.roleArn=arn:aws:iam::123456789012:role/vulntracker-secret-reader
helm template vulntracker ./helm --namespace vulntracker --set "image.digest=$imageDigest" --set aws.roleArn=arn:aws:iam::123456789012:role/vulntracker-secret-reader
```

The account ID above is a placeholder for validation, not a working role. For a real installation, publish the image and use your registry digest and infrastructure values:

```powershell
helm upgrade --install vulntracker ./helm --namespace vulntracker --create-namespace --set image.repository=YOUR_REGISTRY/vulntracker --set image.digest=YOUR_PUBLISHED_SHA256_DIGEST --set publicBaseUrl=YOUR_PUBLIC_HTTPS_BASE_URL --set aws.region=us-east-1 --set aws.roleArn=YOUR_IAM_ROLE_ARN --set aws.secretName=vulntracker/jwt-key
```

The chart creates an internal Service, not public ingress or TLS. Set the network peer values to match an existing HTTPS ingress controller. DNS rules assume CoreDNS's `k8s-app=kube-dns` label in `kube-system`. Notify, if used, must be separately deployed in the same namespace as service `vulntracker-notify:3001`, with pods labeled `app=vulntracker-notify`.

The operator copies the AWS value into a Kubernetes Secret, mounted read-only by the API. Restrict Kubernetes RBAC and enable encryption at rest. Restart the API after key rotation. The API itself receives no AWS credentials or Kubernetes API token.

There is one SQLite replica with Recreate updates, so updates have downtime. The PVC is retained on Helm uninstall to avoid accidental data loss; backups and restore testing remain operational work. Cloud IAM, secret retrieval, TLS and network enforcement have not been tested on a live cluster.

## Security reports and CI

Baseline reports keep their original filenames. The latest evidence is:

- `reports/sast.semgrep.final.json`
- `reports/sca.pip-audit.final.json`
- `reports/sca.npm-audit.final.json`
- `reports/container.trivy.final.json` for image package vulnerabilities
- `reports/container.trivy-config.final.json` for Dockerfile misconfigurations
- `reports/iac.checkov.final.json` and `reports/iac.rendered.final.yaml`
- `reports/build-metadata.json` for the image identity

`.github/workflows/ci.yml` contains the exact commands and pinned scanner versions. It runs Python 3.11/Node 20 tests and all four scan categories, and uploads reports even on failure. It rejects Semgrep ERROR findings/scan errors, any pip-audit advisory, high/critical npm findings, critical image package vulnerabilities and failed/empty IaC scans. Dockerfile configuration results are uploaded for review, and CI fails if no Dockerfile checks run. The critical-rated DS031 configuration alert is a false positive on the `SECRET_KEY_FILE` path, not an embedded key; see `docs/findings.md`. High package findings remain visible; there are no advisory ignores or skipped Checkov checks.

Read `docs/findings.md`, `docs/remediation-plan.md` and `docs/executive-summary.md` for results, deferred risks and the CISO summary. Local checks do not establish hosted CI success: an authorized push and a green GitHub Actions run are still required before submission.

## Assignment coverage

| Requirement | Implementation / evidence |
|---|---|
| Task 1: shared report links | Authenticated creation, public retrieval, optional password and 24-hour expiry in `app/main.py`; schema in `app/models.py`; regression tests in `tests/test_api.py` |
| Task 2: four scan categories and prioritized findings | Raw baseline, intermediate and final JSON in `reports/`; assessment, severity, business impact and starter/new-code classification in `docs/findings.md` |
| Task 3: at least three high/critical fixes, including new feature code | Injection, cross-user reads and password logging fixed; Task 1 scan-ID reuse bug also fixed (F16). Deferred risks, effort and controls are in `docs/remediation-plan.md` |
| Task 4: image and infrastructure | Pinned non-root Dockerfile with health check; Helm chart with AWS-backed secrets, restricted networking, limits and security contexts; local validation only |
| Task 5: CISO summary | Before/after posture, three residual risks and next steps in `docs/executive-summary.md` |

Local verification: 43 Python tests passed on Linux Python 3.11 and Windows Python 3.13; 10 Node tests passed on Linux Node 20. Dependency audits are clean; image high-rated package findings remain documented. Local checks are not production approval.

Before submitting, use your own fresh repository (not a fork of the starter), commit and push the included deliverables, confirm every required GitHub Actions job is green, and share your repository URL. No live AWS deployment is claimed.
