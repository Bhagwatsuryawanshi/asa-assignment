# Remediation and remaining risks

## Completed code fixes

| Findings | Change | Verification |
|---|---|---|
| F01 / F02: injection and cross-customer reads | Bound SQL parameters, literal LIKE matching and owner filters on both individual reads and search | Previously failing injection and Alice/Bob cases now pass; SQL alert removed from Semgrep |
| F03: login credential logging | Login logs omit submitted passwords and usernames | Successful/failed-login log tests; both credential-log alerts gone |
| F04: signing secret in source | Required mounted key file with minimum byte length; no hardcoded fallback | Normal authentication works with an ephemeral test key; missing key fails startup |
| F06 / F07: vulnerable dependencies | Updated Python and Node dependencies; migrated python-jose to PyJWT with HS256-only decoding; updated Node lockfile | Fresh pip-audit and npm audit reports have zero known vulnerabilities; signed login works and unsigned/expired tokens are rejected |
| F08: application leakage involving the new Task 1 feature | Excluded share URLs from application request logs; generic errors and safe failure logging; public share route adds no-store/no-referrer | Previously failing share-log/error tests pass; privacy headers checked on the public response |
| F09 / F13: browser and host trust | Explicit CORS origin allowlist, no credentialed origin reflection; configured share base URL rather than request Host | Unknown-origin and spoofed-host tests |
| F10: error disclosure | Generic Python and Node errors, no raw traceback/URL/exception output | Simulated share lookup failure and malformed Node JSON tests |
| F11: password boundary handling | Reject empty or over-72-byte share passwords; omission/null still permits unprotected links | ASCII/multibyte boundary tests |
| F14: mutable deployment image | Require an application image digest and use Always pull policy | Helm renders; Checkov passes all 92 checks |
| F15: old image packages | Refreshed pinned Python base, applied OS updates and upgraded pip/setuptools/wheel | Final Trivy report has zero critical entries; high entries remain documented |
| F16 / share lifecycle | Cascade-delete share rows with their scan; reject owner/time inconsistencies in legacy records; cap retrieval passwords at 72 bytes | Reproduced ID reuse and bcrypt truncation before fixing; tests also verify stored hashes and independent revocation |

F01, F02 and F03 are three high-severity fixes. F16 fixes a high-severity flaw in the new Task 1 feature: scan deletion can no longer leave a link pointing at a reused SQLite ID. F08 is an additional high-severity application-side credential-leak fix involving Task 1 code; the public share endpoint and its request/error handling were hardened. F08 is not considered universally closed because external URL handling remains outside the application.

The final Python suite has 43 passing cases on Windows Python 3.13 and Linux Python 3.11. Ten Node tests pass locally. Baseline, intermediate `.after` and latest `.final` reports are retained to show the remediation steps. Use the `.final` reports for the current results. The final rebuilt image is identified by `reports/build-metadata.json`.

## Deferred findings and operational work

Effort is relative engineering scope, not a promised completion time. No risk is silently accepted for unrestricted production use.

| Finding / work | Residual risk | Reason for deferral and effort | Compensating controls / next action |
|---|---|---|---|
| F05: notify authentication and outbound destination controls | Reachable callers can register arbitrary destinations, send forged events and probe internal services | Cross-service design must cover identity, webhook ownership, DNS resolution, redirects and network access together; moderate-to-substantial work | The internal key is no longer sent to arbitrary webhook receivers. Keep notify private; the Python Helm chart does not deploy or protect notify itself. Add authentication and destination enforcement before expanding access. |
| F08: proxy logs and browser URL history | A URL can contain both the share token and password | Query parameter is an explicit assignment requirement; changing it requires a different API contract. Actual proxy configuration needs deployment access; moderate integration work | Application request/error logging is protected, responses use no-store/no-referrer, links expire after 24 hours, and stored tokens/passwords are hashed. Require HTTPS, redact upstream logs and consider a body-based password exchange for production. Headers do not erase history. |
| F12: attempt limiting and password policy | Known links can be password-guessed or used to consume bcrypt CPU; account authentication also needs production-grade abuse controls | Requires an agreed attempt/lockout policy and shared state or edge enforcement; moderate integration work | High-entropy tokens limit discovery, not attacks on known links. Add per-link/IP limits without logging credentials, and monitor safe aggregate failure metrics. |
| F15: remaining image matches | Final scan has 54 high entries: 53 OS package occurrences and one declared vendored setuptools match | Many OS entries have no listed fixed version. pip's vendor manifest declares setuptools 70.3.0 while installed setuptools is 84.2.1; reachability of affected vendored functionality needs review. Vendor/reachability investigation and continuing maintenance required | No entries are suppressed. Non-root, read-only filesystem, dropped capabilities and limited networking reduce impact but do not patch code. Track vendor fixes, review the bundled-tool match and rescan regularly. |
| Historical credentials and old logs | Code changes do not invalidate externally deployed keys or remove external log copies | Requires owner access and coordination, not just repository edits; operational work | All known hardcoded secret values were removed from active source settings. Rotate any real baseline credentials and review historical access; determine whether user password resets are needed. Do not rewrite Git history without a separate authorized plan. |
| Live AWS/Kubernetes validation | Incorrect IAM trust, missing CRDs, storage permissions or unenforced network policy could prevent startup or weaken isolation | No cluster/account access was supplied; moderate deployment verification | Helm requires explicit role and image-digest values. Validate least-privilege secret access, actual TLS/ingress, secret rotation, PVC permissions and CNI enforcement in staging. Rendered-manifest scanning does not prove these controls work. |
| Availability and data durability | One SQLite replica has update downtime and a single storage dependency | A production database and backup/restore workflow are beyond this prototype; substantial operational work | Persistent storage is retained on Helm uninstall; Recreate avoids competing SQLite pods. Add tested backups/restore and migrate to a managed database before promising high availability. |
| Diagnostic depth | Generic errors intentionally omit details that could contain credentials | Safe diagnostics need a structured design and sanitized fields; small-to-moderate work | Preserve event logs and probes. Add safe request IDs and sanitized error categories rather than restoring raw URLs or exception text. |

## Scan alerts requiring context

The two remaining Semgrep alerts concern missing Express CSRF middleware and `Object.assign` metadata. Neither was established as a distinct exploit in the current non-cookie API design; missing notify authentication is the concrete high-priority finding. This is a reviewed assessment, not a rule suppression. Reassess if the authentication model changes.

The baseline JWT `none` alert has been removed by the library migration and strict algorithm allowlist. An unsigned-token bypass in the old installed library was not demonstrated; the original overstatement is corrected in `docs/findings.md` and the change tracker.

## Release and submission checks

CI implements source, dependency, container and IaC scanning with always-uploaded evidence. It rejects Semgrep ERROR findings, all pip-audit advisories, high/critical npm findings, critical image package vulnerabilities and failed/empty IaC scans. A separate Dockerfile scan must run at least one check and uploads its configuration findings for manual review. Its DS031 critical-rated alert flags only the mounted secret-file path, not a secret value; that reviewed false positive is retained without suppression. High image matches remain an explicit residual risk; they are not hidden by an ignore file or presented as remediated.

Local checks do not establish hosted CI success. An authorized push and a green GitHub Actions run remain required before submission. No AWS deployment, public exposure, commit or push was performed as part of this work.
