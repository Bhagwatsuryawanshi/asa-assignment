# Executive security summary

The original service could expose one customer's vulnerability reports to another customer, recorded login passwords in logs, and used a signing secret stored in source code. Those weaknesses have been corrected. External report sharing now uses unpredictable, expiring links with optional password protection. The service is materially safer, but it should remain a controlled pilot rather than be approved for unrestricted production use.

## What improved

- Customer report reads and searches now enforce ownership. Search input cannot change database instructions.
- Login passwords and shared-report credentials are excluded from the tested application logging/error paths. Real credentials previously exposed in logs or source still need operational review and rotation.
- Shared links expire after 24 hours, store only a digest of the access token, and hash optional passwords. Tests cover expiry boundaries, incorrect passwords, deleted reports and cross-user access.
- Application dependencies were updated. Fresh Python and Node dependency audits report no known vulnerabilities. The rebuilt image has no critical package-vulnerability matches, compared with 12 in the baseline; high-rated package findings remain. A separate build-file alert flags a secret-file path rather than an embedded secret value and was reviewed as a false positive.
- Deployment files require an external signing secret, limit network access, run without administrator privileges and set resource budgets. Automated checks and report uploads have been added to CI.

## Top three remaining risks

| Risk | Business consequence | Why it is not fully resolved |
|---|---|---|
| Notification endpoints lack authentication and destination restrictions | Someone who can reach that service can forge notifications or make it contact internal systems | Correct remediation needs service authentication, webhook ownership and safe destination/redirect handling together. Removing the outbound internal-key header closed one leak, not the underlying trust problem. Keep notify isolated until this is fixed. |
| A shared link's password is carried in its URL, and attempts are not rate-limited | Browser history or proxy logs can retain credentials; someone with a known link may guess weak passwords or consume service capacity | The assignment explicitly requires a URL password. Changing that contract and adding shared attempt limits require further product and deployment work. Application logs are protected, but external layers are not verified. |
| Runtime package exposure and operational readiness remain incomplete | Unpatched libraries or an untested deployment can lead to service interruption or compromise | The final image still lists 54 high-rated package entries, mostly OS matches without listed fixes, plus one vendored-tool match requiring investigation. The one-replica database and real cloud permissions/network controls also need operational validation. |

## Recommended next steps

1. Before wider access, authenticate and restrict notifications, configure HTTPS and proxy-log redaction, and rotate any real baseline credentials.
2. Investigate the remaining package matches, apply vendor fixes as available, and introduce password-attempt limits for known share links.
3. Test secret retrieval, network isolation and storage permissions in a real cluster. Exercise database backup/restore and plan a managed database for higher availability.
4. Push the completed repository with authorization and verify the hosted CI run is green before submission or release. Local tests and workflow validation have passed, but a hosted run and an actual cloud deployment have not been verified.

No claim of production certification or complete absence of vulnerabilities is made.
