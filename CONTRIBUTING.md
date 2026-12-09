# Contributing

Thanks for helping. Please read this, the [development guide](docs/development.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and [AUTHORIZATION.md](AUTHORIZATION.md) before opening a pull request.

## Licence of contributions

Everything you contribute is licensed under the project's [Apache License 2.0](LICENSE). You keep your copyright.

## Sign your commits (DCO)

Every commit must carry a Developer Certificate of Origin sign-off, certifying that you wrote the change or have the right to submit it under the project's licence, as set out at [developercertificate.org](https://developercertificate.org). Add it with `git commit -s`.

## Welcome

- Bug fixes and tests, especially tests that harden the scope chokepoint.
- New passive and active-safe posture checks that declare their tier correctly.
- New data sources whose terms allow this use, rate-limited.
- Clearer wording, framework mappings and documentation.

## Declined

- Any exploitation, payload, access attempt, brute-force, denial-of-service or other destructive capability.
- Any way for a request to reach a host outside an active warrant, or to bypass the enforced transport.
- Any autonomous widening of scope, raising of a tier, or approval of an intrusive run.
- Multi-tenant or "manage other people's scans" features.
- Real target data (domains, IPs, findings) in code, tests, docs or commit messages.
- Dependencies under GPL or AGPL in the application, or code copied from other projects without a compatible licence and a NOTICE entry.
- Scan data, captures, reports, databases or logs committed to the repo.

## Before you open a pull request

- [ ] Commits are signed off (`git commit -s`).
- [ ] `task test`, `task lint`, `task check-secrets`, `task check-licences`, `task check-data` and `task check-scope` pass.
- [ ] No outbound network call was added outside the `transport` package.
- [ ] A new Go dependency has a compatible licence and, outside `transport`, has been reviewed so it cannot open connections (see `check-scope` in [docs/03-dev-tooling.md](docs/03-dev-tooling.md)).
- [ ] No keys, real domains, real IPs or scan results anywhere, including tests and commit messages.
- [ ] New checks declare their tier; new settings have documented defaults.

## Reporting security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
