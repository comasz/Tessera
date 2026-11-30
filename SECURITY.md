# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button on this repository's Security tab. Do not open a public issue, and never include real keys, hostnames, IP addresses or scan results in a report.

You should get a first reply within 7 days. Please give the maintainers reasonable time to fix the problem before disclosing it publicly.

## In scope

- Any way to make Warrant contact a host that no active warrant covers.
- Any way to bypass the enforced transport or the scope chokepoint.
- Any way to escalate a check tier, widen scope, or start an intrusive run without the operator's explicit action.
- Any exploit-like or destructive behaviour reachable through the tool.
- Leaks of keys, tokens or scan data through logs, errors, the dashboard or the API.
- Any way for someone other than the operator to read the dashboard or control the scanner.

## Supported versions

Until version 1.0, only the latest release and the main branch receive fixes.

## Hardening checklist for self-hosters

- Keep keys in `.env` or a secrets manager, never in the repo, and rotate them regularly.
- Serve the dashboard over HTTPS only, behind its login with two-factor authentication.
- Keep the optional MCP server off unless you use it, and never expose it to the network.
- Run Warrant from a host and network from which reaching your in-scope assets is appropriate.
- Apply updates promptly.
