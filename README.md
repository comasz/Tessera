<p align="center">
  <img src="docs/images/logo.png" alt="Tessera logo: a mosaic medallion with a T" width="180">
</p>

# Tessera

An authorization-first security assessment platform for your own infrastructure. Tessera maps your external attack surface, checks the security posture of what it finds, and shows the results on one dashboard. It never touches an asset you have not recorded authorization for, and it never exploits.

The name comes from the Roman *tessera*, a small token a guest carried to prove they had been granted entry. In Tessera, that token is a **warrant**: no warrant, no contact.

**This is a tool for assessing systems you own or are explicitly authorized to test.** See [AUTHORIZATION.md](AUTHORIZATION.md) before you scan anything.

## Status

Early development. The foundations and the authorization engine are being built first. Nothing is usable yet. The [`docs/`](docs/) folder describes the full system, and the [development guide](docs/development.md) sets the build order and the rules every change must follow.

## Why another scanner

Most self-hosted assessment tools treat scope as a suggestion and authorization as a line in a README. The scanner can reach any host it can route to, and nothing records who said it was allowed. Tessera inverts that:

- **Nothing runs without a warrant.** Every target is covered by an authorization record that names who approved it, which assets are in scope, how intrusive checks may be, and for how long. The scanner refuses to send a single packet to a host no active warrant covers.
- **Scope is enforced in code, not documented in prose.** Out-of-scope hosts are blocked at the point a request is made, not filtered out of a report afterwards.
- **It assesses, it does not attack.** Tessera finds and explains weaknesses. It has no autonomous exploitation, no payloads, and no way to place a destructive request.
- **Every action is evidence.** Each check writes an append-only audit record tied to its warrant, so you can prove exactly what was done, to what, and under whose authority.

## What it does

- **Attack surface mapping.** Passive discovery (certificate transparency, DNS, public records) and active-safe enumeration (service and banner detection) of the hosts, services and endpoints under a warrant.
- **Posture checks.** TLS configuration and certificate hygiene, including post-quantum key-exchange readiness; HTTP security headers; exposed services; and known-CVE matching from version banners.
- **Findings dashboard.** Every finding with a severity, a plain-language explanation, the evidence behind it, and its place in a recognised framework (CVSS, and compliance mappings).
- **AI analyst (optional).** A language model explains and prioritises findings and drafts remediation. It never starts a scan and never decides scope. Turning it off leaves a fully working rules-based platform.

## What it is not

- Not an exploitation framework. It never runs attacks or payloads.
- Not a tool for testing other people's systems. One operator, their own authorized assets.
- Not a hosted service. You run your own copy for your own infrastructure.

## Safety by design

- No host is contacted without an active authorization record covering it.
- Checks are tiered (passive, active-safe, intrusive) and intrusive checks are off by default and gated behind an explicit per-run approval.
- Rules and scanners find; the AI only explains. A failing or absent AI leaves a working platform.
- Every request is rate-limited and logged.

## Documentation

| Doc | What it covers |
| --- | --- |
| [Authorization and acceptable use](AUTHORIZATION.md) | The warrant model, check tiers, and the rules that are never broken |
| [Development guide](docs/development.md) | Build order, the rules every change follows, code conventions |
| [01 Scanner spec](docs/01-scanner-spec.md) | Authorization engine, enforced transport, discovery, posture checks |
| [02 Dashboard spec](docs/02-dashboard-spec.md) | Screens, warrant management, audit trail, front-end stack |
| [03 Dev tooling](docs/03-dev-tooling.md) | Task runner, CI checks, optional read-only MCP server |
| [04 Authorization flow](docs/04-authorization-flow.md) | How a single request is authorized, step by step |

## Contributing

Contributions are welcome under the terms in [CONTRIBUTING.md](CONTRIBUTING.md), including the Developer Certificate of Origin sign-off. Please also read the [Code of Conduct](CODE_OF_CONDUCT.md). Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

Names of scanners, data sources, frameworks and providers are used only to describe compatibility. They are trademarks of their owners, and this project is not affiliated with or endorsed by any of them.
