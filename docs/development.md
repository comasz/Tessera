# Development guide

How Tessera is built, and the rules every change must follow. Read it before writing code or opening a pull request.

## Read first, in this order

1. [README.md](../README.md) for what the project is.
2. [AUTHORIZATION.md](../AUTHORIZATION.md). Its rules override anything else when they conflict.
3. [01-scanner-spec.md](01-scanner-spec.md), then [02-dashboard-spec.md](02-dashboard-spec.md).
4. [03-dev-tooling.md](03-dev-tooling.md).

## Build order

Build in this order. Each phase ends with passing tests and a short summary of what changed, so the owner can check it.

1. **Foundations.** Go module, package layout, linting, tests, CI, task runner.
2. **Authorization engine.** The warrant store, the scope chokepoint, the check-tier model, the audit log. Nothing that touches a network comes before this. It is the heart of the project.
3. **Enforced transport.** The single rate-limited HTTP and TCP layer every scanner must call. It consults the authorization engine before any request and writes an audit record for each.
4. **Passive discovery.** Certificate transparency, passive DNS and public-record collectors. No packets to the target.
5. **Active-safe enumeration.** Service and banner detection, TLS handshake inspection, HTTP header collection, all through the enforced transport.
6. **Posture checks.** TLS and certificate hygiene including post-quantum key-exchange readiness, HTTP security headers, known-CVE matching from banners. Each check declares its tier.
7. **Findings model and scoring.** Normalised findings with severity, evidence, and framework mapping (CVSS and compliance).
8. **API and dashboard.** A read-mostly API and a Next.js dashboard: attack surface, findings, warrant management, audit trail.
9. **AI analyst.** Optional. Explains and prioritises findings and drafts remediation, with sources. It never starts a scan or changes a warrant.
10. **Reports and export.** Evidence-linked reports for a point in time.

## Rules that are never broken

These restate [AUTHORIZATION.md](../AUTHORIZATION.md) for people writing code. The authorization doc wins if they ever differ.

- **The scope chokepoint is sacred.** Every outbound request passes through the enforced transport, which checks an active warrant first. No scanner opens its own socket or calls an HTTP client directly. A change that lets a request skip the check is never acceptable, whatever it enables.
- **No exploitation code.** No payloads, no access attempts, no destructive, denial-of-service or brute-force behaviour, ever. Tessera assesses posture only.
- **No autonomous escalation.** Code and AI never widen scope, raise a tier or approve an intrusive run. Only the operator does, by hand.
- **No secrets in the repo.** Keys and tokens come only from environment variables or a secrets store. Never printed, logged or committed. Never commit `.env`.
- **No scan data in the repo.** No discovered hosts, findings, captures, reports, databases or logs. Tests use small hand-written synthetic fixtures.
- **No real target data.** Use only reserved example values: `example.com`, `192.0.2.0/24`, `2001:db8::/32`. Never a real domain, IP or finding, including in tests and commit messages.
- **Settings, not constants.** Every rate limit, timeout, threshold and default lives in a settings file with documented defaults.
- **Licences.** Only add dependencies under licences compatible with Apache-2.0 (MIT, BSD, ISC, Apache-2.0, MPL-2.0). No GPL or AGPL in the application. Never copy code from other projects unless the licence allows it and the notice is added to NOTICE.

## Conventions

- **Backend:** Go, with clear module boundaries: `authz` (warrant store, scope, tiers, audit), `transport` (enforced network layer), `discovery`, `enum`, `posture`, `findings`, `analyst`, `api`.
- **Frontend:** Next.js and TypeScript, served by the Go binary. The dashboard reads the API; it never scans.
- **Tests for every rule.** Especially the scope chokepoint: prove that an out-of-scope host is refused, that an expired warrant blocks, and that tiers are honoured.
- **Plain language.** Findings and errors are written for an operator, with a clear explanation and the evidence, not a stack trace.
- **One audit record per action.** Every request and every check writes to the append-only audit log with its warrant id.
- Use the task runner commands in [03-dev-tooling.md](03-dev-tooling.md) rather than ad hoc shell commands.
