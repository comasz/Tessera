# Scanner specification

> Part of Tessera, licensed under Apache-2.0. Assessment only. [AUTHORIZATION.md](../AUTHORIZATION.md) overrides this document.

## Purpose and scope

The scanner discovers an operator's external attack surface and checks the security posture of what it finds, for assets a warrant covers. It is non-destructive and never exploits. It is the back end; the dashboard in [02-dashboard-spec.md](02-dashboard-spec.md) reads what it stores.

## The authorization engine

The engine is built before anything that touches a network. It owns four things.

**Warrant store.** Warrants as described in [AUTHORIZATION.md](../AUTHORIZATION.md): scope (domains, hosts, IPs, CIDRs), authority, permitted intensity tier, time window, and a recorded attestation. Warrants are created and edited only by the operator. The store answers one question for the rest of the system: *is host H in an active warrant right now, and at what tier?*

**Scope resolver.** Turns a warrant's scope into a decision for a concrete host or IP. Handles hostnames, wildcard domains, IPv4 and IPv6, and CIDR ranges. A host matches only if it falls inside the declared scope. DNS results are re-checked: if a hostname in scope resolves to an IP, that IP is contacted only if the IP is also permitted, so a scan cannot be redirected out of scope by a hostile DNS answer.

**Tier gate.** Every check declares its tier (passive, active-safe, intrusive). A check runs only if its tier is at or below the warrant's permitted intensity, and intrusive additionally needs a per-run operator approval.

**Audit log.** Append-only. One record per outbound request and per check, each carrying the warrant id, the target, the tier, the time, and the outcome. Records are never edited or deleted.

## The enforced transport

A single network layer that every scanner must use. It is the only code allowed to open a socket or make an HTTP request.

- Before any request it asks the scope resolver about the destination. Out of scope or no active warrant: the request is refused and the refusal is logged. In scope: it proceeds.
- It rate-limits per host and globally, from settings, so a target is never flooded.
- It sets honest, non-identifying client identification where a protocol asks for it.
- It writes an audit record for every request. Each redirect is a new request, decided and recorded on its own.
- It checks the addresses a name resolves to and connects to a checked address, never to the name, so a changed or hostile DNS answer cannot steer a request out of scope.
- Scanners receive this layer as a dependency. They cannot construct their own HTTP client or dialer. A linter rule and tests enforce that no package outside `transport` imports `net/http` or `net` for outbound use.

## Discovery and enumeration

**Passive discovery (tier: passive).** No packets to the target.
- Certificate transparency logs for subdomains of in-scope domains.
- Passive DNS and public records.
- Results are candidate assets, added to the surface but marked unverified until an active-safe check confirms them.

A passive check asks a third party about a domain and sends nothing to the target. Which third parties may be asked is the operator's list in the settings (`discovery.sources`, a source name mapped to the host name of its server; the default is none), and what is asked is fixed in the transport: the collector names a warrant, a run, the domain and one of the listed sources, never a URL. The warrant is asked about the domain at the passive tier before anything is looked up, and the source's server, which is not the target, must be at a public address that the warrant does not cover. [04-authorization-flow.md](04-authorization-flow.md) has the rules.

What a passive source says is treated as untrusted text. A parser in `internal/discovery` keeps only host names at or below the domain the collector was asked about (compared label by label, so `badexample.com` is not under `example.com`). Wildcard names, IP addresses, other domains and names that are not plain ASCII or punycode host names are counted and left out, so the operator can see how noisy an answer was. How many records one answer may hold and how many names it may add are settings (`discovery.max_records`, `discovery.max_candidates`); an answer the transport cut at its size limit still yields what was read, marked truncated. A candidate is never added to a warrant's scope and is never contacted because a source named it: it stays unverified until an active-safe check, under a warrant that covers it, confirms it.

The certificate transparency collector joins the two. It is given the transport's passive lookup for one domain and nothing else: it takes the domain from that lookup instead of from its caller, asks the `certificate-transparency` source, and reads the answer with the limits above. A refusal by the transport (a domain the warrant does not cover, a warrant that has ended, a source the warrant covers or whose address is not public) stops the collection and returns no candidates. An answer that is not a list of certificate records is an error, not an empty result. One collection is one request and one audit record, and it resolves and contacts nothing but the source.

The passive DNS parser reads the other kind of answer a source gives: a database of what resolvers saw, one JSON record per line with the owner name, the record type, the data and the first and last time it was seen. It keeps the same kind of name as the certificate parser and applies the same rules, and nothing else: the owner of an A, AAAA or CNAME record and the name a CNAME, MX or NS record points at, when that name is at or below the domain. Every other kind of record is counted as unsupported. Addresses are never kept, as candidates or as evidence: an address a third party once saw is not a fact about the target, and nothing here resolves or contacts it. What a candidate carries is how many records named it, how they named it, and the earliest and latest believable time (times outside 1990 to 2100 are ignored, and a strange time never costs the operator a name). A line that is not a record is counted and skipped without losing the lines after it, a line too long to be a record is read and thrown away instead of held in memory, and an answer in which no line is a passive DNS record is an error, so an error page is never taken for "nothing found". An empty answer is an empty result.

The passive DNS collector works the same way as the certificate transparency one, through the same checks: it takes the domain from the transport's passive lookup, asks the `passive-dns` source and reads the answer with the parser above. The two collectors share one code path, so both read the domain from the lookup, accept an answer only from the source they asked, and mark a cut answer as truncated. What the source is sent is fixed in the transport and listed in [04-authorization-flow.md](04-authorization-flow.md): one GET for the names below the domain, with no key or token. An answer in the wrong form (a list of certificates, a page of markup, an error object) is an error and gives no candidates. Nothing the answer says is looked up or contacted: not a name, not an address, however private or odd it is. A collection from both sources is two requests and two audit records, each about the domain and carrying the name of its source.

The public records parser reads a registration record for the domain, in the shape registries publish over RDAP: one JSON object of class `domain` with the domain's own name and a list of name servers. It keeps the domain itself and the name servers at or below it, with the role the record gave each (`registered domain`, `name server`); name servers that belong to somebody else, such as a hosting provider's, are counted as outside. A registration record is the one passive source that can carry personal data, so the parser reads names and nothing more: contacts, the people and organisations behind them, name server addresses, links, notices and remarks are read past token by token and never held, and nothing of them reaches a candidate. A record whose domain name is not exactly the domain that was asked is an error, so a record about another domain is never filed under this one, and an answer that is not a domain object (an error object, a list, a page of markup) is an error too. A record cut off before it says which domain it is about yields nothing; one cut later yields what was read, marked truncated.

The public records collector asks the `public-records` source through the same checks and the same code path as the other two: the domain comes from the transport's passive lookup, the answer is accepted only from the source that was asked, and a cut answer is marked truncated. What the source is sent is fixed in the transport and listed in [04-authorization-flow.md](04-authorization-flow.md): one GET for the record of the domain, with the domain as the last segment of the path, and no key or token. An empty body, a list, markup, an error object, an object of another class and a record about any other name than the domain asked (a sibling, a child, the top-level domain, an address) are errors and give no candidates. The record is read in memory and dropped; its contents never reach a candidate, an error message or the audit log, and nothing it names, as a host or as an address, is looked up or contacted. A collection from all three sources is three requests and three audit records, each about the domain and carrying the name of its source.

The results of the three collectors are merged into one set before the operator sees them. There is one candidate per name, listing every source that named it (sorted, without repeats), and each source's evidence stays its own: certificate counts and passive DNS observation counts add up, the newest certificate is the one shown, the passive DNS times widen to cover both sources, and roles are joined, so one source never erases what another said. The merge also marks which names the warrant's scope would permit, so the operator can see what could ever be checked; that mark is only read from the scope, never written to it, and nothing is resolved or contacted because of it. Names beyond `discovery.max_candidates` are left out in name order and counted, record and skipped counters add up, and the merged result is truncated if any input was. A candidate with an invalid name or no known source is counted as invalid, and every candidate comes out unverified.

**Active-safe enumeration (tier: active-safe).** Through the enforced transport only.
- Resolve in-scope hostnames and confirm which are live. A name is looked up only after the warrant has been asked about it, and the answer is judged before anything is reported; see [Name lookups](04-authorization-flow.md#name-lookups).
- Detect services and read banners on common ports, without aggressive port sweeps.
- TLS handshakes to read the certificate and negotiated parameters.
- HTTP(S) requests for status, headers and server identification, fetching only normal resources.

## Posture checks

Each check declares its tier, reads only what the enforced transport returned, and produces findings.

- **TLS and certificates.** Protocol versions offered, weak cipher suites, certificate expiry and chain problems, hostname mismatches, and **post-quantum key-exchange readiness** (whether the endpoint offers a post-quantum or hybrid key exchange, flagged against the migration deadlines).
- **HTTP security headers.** Missing or weak HSTS, CSP, and related headers.
- **Exposed services.** Services and admin interfaces that are reachable and should not be, by policy from settings.
- **Known vulnerabilities.** Match software and versions seen in banners against a vulnerability feed. Report as "possible, based on version" with the evidence; never confirm by exploiting.

## Settings

Every rate limit, timeout, port list, NAT64 prefix list, passive source list, tier default and threshold lives in one settings file with documented defaults. Secrets (vulnerability-feed and AI keys) come only from the environment.

## Build phases

See the build order in [development.md](development.md). The authorization engine and enforced transport come before any collector, and every collector is written against the enforced transport from its first line.

## Acceptance checklist

- [ ] A request to a host no active warrant covers is refused before any packet is sent, and the refusal is in the audit log.
- [ ] An expired or not-yet-started warrant blocks every check against its scope.
- [ ] A hostname in scope that resolves to an out-of-scope IP is not contacted.
- [ ] An active-safe warrant never runs an intrusive check; an intrusive check needs both the tier and a per-run approval.
- [ ] No package outside `transport` makes an outbound network call, proven by test and lint.
- [ ] Every check declares its tier, and the tier gate is honoured.
- [ ] Every outbound request and every check writes exactly one audit record with its warrant id.
- [ ] A known-vulnerability finding is reported from version evidence only, with no request that could affect the target.
- [ ] Post-quantum readiness is reported for every TLS endpoint checked.
- [ ] No secret, real domain, real IP or scan result appears anywhere in the repository.
