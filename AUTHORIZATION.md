# Authorization and acceptable use

**Read this before running Tessera against anything. These rules override every other document and every code path when they conflict.**

Unauthorized scanning of computer systems is illegal in most countries, including under the United States Computer Fraud and Abuse Act and the United Kingdom Computer Misuse Act, and similar laws elsewhere. Even non-destructive probing of a system you do not own or have permission to test can be a criminal offence. Tessera is built to make authorized testing provable and to make unauthorized testing hard to do by accident. It is your responsibility to use it lawfully.

## The warrant model

A **warrant** is a record the operator creates before any target is touched. No scan, probe or request of any kind is made against a host unless an active warrant covers it. A warrant records at least:

- **Scope.** The exact assets in scope: domains, hosts, IP addresses or CIDR ranges. Nothing outside this set is ever contacted.
- **Authority.** Who authorized the test and the basis for it (asset ownership, a signed engagement, a bug-bounty program's published scope).
- **Intensity.** The highest check tier permitted: passive, active-safe or intrusive (see below).
- **Window.** A start and end time. Outside the window the warrant is inactive and nothing runs.
- **Attestation.** A statement, recorded and timestamped, that the operator is authorized to test the scope.

A warrant is required for every target. There is no global "allow all" and no way to disable the check.

## Scope is enforced, not advised

Scope enforcement happens at the moment a network request is built, in a single chokepoint every scanner must pass through. A request to a host not covered by an active warrant is refused before any packet leaves the machine, and the refusal is logged. Scanners cannot open their own sockets; they ask the enforced transport layer, which checks the warrant first. This is the core safety property of the system and must never be bypassed, made optional, or moved after the fact into report filtering.

## Check tiers

Every check declares its tier, and a check may only run if its tier is at or below the warrant's permitted intensity.

- **Passive.** No packets are sent to the target. Only third-party and public sources are used (certificate transparency logs, passive DNS, public records).
- **Active-safe.** Non-destructive requests to the target: a TLS handshake, a service banner, an HTTP GET of a normal resource. Nothing that writes, deletes, floods, brute-forces or submits crafted input.
- **Intrusive.** Checks that could affect the target, such as authentication probing. Off by default. Requires both an intrusive-tier warrant and an explicit per-run approval. Even here, Tessera performs no exploitation and sends no attack payloads.

## Rules that are never broken

- **No contact without a warrant.** No code path, task, script or tool contacts a host that no active warrant covers.
- **No exploitation.** Tessera never sends exploit payloads, never attempts to gain access, and never performs destructive, denial-of-service or brute-force actions. It assesses posture; it does not attack.
- **No autonomous intensity escalation.** Neither the AI analyst nor any automation may raise a warrant's tier, widen its scope, or approve an intrusive run. Only the operator does that, by hand.
- **No credentials or secrets in the repo.** Provider keys and tokens come only from environment variables or a secrets store. Never printed, logged or committed. Never commit `.env`.
- **No scan data in the repo.** Never commit discovered hosts, findings, captures, reports, databases or logs. Tests use small synthetic fixtures written by hand.
- **No real target data anywhere in the project.** No real domains, IPs, hostnames or findings in code, tests, docs, examples or commit messages. Use reserved example values such as `example.com`, `192.0.2.0/24` (TEST-NET-1) and `2001:db8::/32`.
- **AI never acts.** AI output may explain, prioritise and draft remediation. It never starts a scan, changes a warrant or decides scope.
- **Respect data source terms.** Rate-limit every source and connector. Identify the client honestly where a source asks, without revealing the operator's identity. Never use a source in a way its terms forbid.
- **Single operator.** Tessera serves one operator and their own authorized assets. It is not for managing scans of other people's systems or for multiple tenants.

## Reporting a safety problem

Any way to make Tessera contact a host outside an active warrant, bypass the scope chokepoint, escalate a tier, or send anything exploit-like is a security vulnerability. Report it privately through the process in [SECURITY.md](SECURITY.md), not a public issue.
