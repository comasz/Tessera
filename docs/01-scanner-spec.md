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

The first enumeration step is a liveness check, in `internal/enum`. For each name a warrant covers it asks whether the name exists and answers. The names are the hosts the warrant lists itself (by name, or as a single address), then the discovered candidates the warrant's scope says it covers, in name order. The scope is asked again for every candidate: the `InScope` mark a merge left on it is not read, so a stale or forged mark cannot put a name on the list. A wildcard names no host and a range would have to be swept, so neither is expanded; the names under a wildcard come from discovery. Nothing here widens a scope. A name is asked about because the scope already covers it, and the transport still decides and records every lookup and every connection.

For each name the check looks the name up once, then tries the liveness ports in order (`enum.liveness_ports`, default 443 and then 80), one connection each, and stops at the first that accepts. The connection is a banner read: it connects, listens and sends nothing. A name that answers on the first port is contacted once. The check always asks about the name. The addresses a lookup reports are kept as a report and never contacted, because a name in scope can point at any number of machines that are not the operator's, and the transport looks the name up again and connects only to an address it has just checked. What a server says in its banner is dropped: an accepted connection is the finding.

What comes back is one entry per name, in the order of the plan, with a state.

| State | Meaning |
| --- | --- |
| `live` | The name resolved and a connection to a liveness port was accepted. It says nothing about what is behind it: a firewall or a proxy can accept for a machine that is not there. |
| `no-answer` | The name resolved, but nothing accepted a connection on the ports tried. |
| `no-such-name` | The resolver said the name has no address. Nothing was contacted. |
| `refused` | The transport would not ask: the warrant does not cover the name, has ended, or the name points at an address the warrant does not permit. It is not a verdict on the name. |
| `failed` | The check could not tell: a timeout, a resolver failure, the rate limit, a request the transport will not build. |
| `not-checked` | The run stopped before the name was reached. |

A refusal that concerns the whole run and not the name (the warrant ended or was revoked, the tier or an approval does not fit, the audit record could not be written, or a reason the check does not know) ends the run: the names not yet reached are `not-checked`, and the error says why, instead of the engine refusing every remaining name in turn. A cancelled run returns what it has, with the names it did not reach marked.

How much one run does is bounded by the settings: `enum.max_hosts` names (default 200; the warrant's own hosts come first and the rest are counted as left out), `enum.concurrency` at a time (default 4) and at most four liveness ports, each one of `checks.ports` (an empty list turns the check off). A name is never retried and a name given twice is asked about once, so the most a run can do is one lookup and one connection per port for each of `max_hosts` names, under the transport's rate limits. The candidate itself stays unverified: what the check finds is a fact kept in the result, with the sources that named the name, and nothing is added to a scope because a name is live.

The second step reads what runs on the names that answered. It takes the result of a liveness run and asks about the names in the state `live` and no others. A name that did not answer, was refused or was not reached is counted and left alone. It is given nothing but the names: the addresses a liveness run reported and the port it found open are not read, and the ports are the operator's list, `enum.service_ports` (default 21, 22, 25, 80, 443, 465, 587, 993, 995, 8080 and 8443; at most sixteen, each one of `checks.ports`, so a service run cannot become a port sweep; an empty list turns it off). The ports of one name are read one after another, in the order of the list, and the names run side by side up to `enum.concurrency`.

On each port the step connects and listens, and sends nothing. A server that speaks first (a mail server, an SSH server, an FTP server) is a service with a banner, and it is left alone: it has said what it will say, and a handshake would be a message it did not ask for. A server that accepts and then waits is asked for one TLS handshake, the only thing a client has to say first to a TLS server, with the name as the server name and the default offer of a normal client. If it completes, the certificate and what was negotiated are kept. If it does not, the port is reported as open and silent. A service that begins in plain text and moves to TLS on request (STARTTLS) is shown by its banner and its TLS is not examined, because asking for it would mean sending a message of Tessera's own.

What a server says is untrusted, so only a cleaned copy is kept. The banner is printable ASCII on one line: line breaks and blanks become one space, a run of any other bytes (control characters, an escape sequence, the bytes of a letter outside ASCII) becomes one `.`, and the text is cut at `enum.max_banner_chars` (default 200) with a flag saying so. The bytes themselves are dropped. A certificate is reduced to its subject and issuer (the common name, or the first organisation when there is none), its dates, the DNS names it lists (at most `enum.max_cert_names`, default 16, with the full count beside them) and the chain's length; the negotiated version and cipher suite are written from numbers, and whether the chain verified against the roots and why not is a bounded sentence. Every text of that kind has its control and invisible characters taken out and is cut to a fixed length. A name that a certificate lists is a fact about the certificate: it is not looked up, contacted or added to a scope.

Each port ends in one state, and each name has one entry per port in the list, so a port that was not reached shows as that.

| State | Meaning |
| --- | --- |
| `open` | A connection was accepted. The service holds what the server said first or the certificate it showed, and the reason when a handshake could not be made. |
| `no-answer` | Nothing accepted a connection on the port. |
| `refused` | The transport would not ask and nothing was sent: the warrant does not cover the name, has ended, or the name now points at an address the warrant does not permit. It is not a verdict on the port. |
| `failed` | The step could not tell: the rate limit, a request the transport will not build, or a name that no longer has an address. |
| `not-checked` | The port was never reached, because the check of the name ended before it or the run stopped. |

Refusals are told apart as they are in a liveness run. A refusal that is about the name, the rate limit, a request the transport will not build and a name that no longer has an address each end the check of that name: its remaining ports are `not-checked` and say where it ended, and the run goes on with the next name. Any other refusal (the warrant ended or was revoked, the tier or an approval does not fit, the audit record could not be written, or a reason the step does not know) stops the run, the names not yet reached are left unchecked, and the error says why. A cancelled run returns what it has. A port is never retried, so the most a run can do is a connection for each of `max_hosts` names and `service_ports` ports, and a handshake on each of them that accepted and stayed silent, under the transport's rate limits. Nothing found here is added to a scope, and a port that is open is a fact in the result and not a finding.

The third step reads what the web servers on those names say about themselves. It takes the result of a liveness run, as the service step does, and asks about the names in the state `live` and no others, always by name and never by an address a lookup reported. The ports are the operator's two lists: `enum.https_ports` (default 443 and 8443), asked for over TLS, and `enum.http_ports` (default 80 and 8080), asked for in plain HTTP. Together they hold at most eight ports, each one of `checks.ports` and none in both lists, so a web run cannot become a port sweep, and two empty lists turn it off. The ports of one name are asked one after another, the TLS ones first and each list in the order written, and the names run side by side up to `enum.concurrency`.

On each port the step makes one request: a GET of `/`, with an `Accept` header and the User-Agent from the settings, and nothing else. It cannot ask for another path, use another method, send a cookie, a credential, a query or a body, or add a header. The answer is read as far as its header block and the connection is closed, so the body is never read and what a server was going to send is not pulled in. A redirect is never followed: where a server points is a fact about the server and is reported as one, and nothing it names (a host, an address, another port) is looked up, requested or added to a scope. An answer over TLS is read only over a connection whose certificate verifies against the trusted roots; a server whose certificate does not is reported as `failed` with the reason, nothing is said to it, and the service step is where the certificate itself is shown.

What a page keeps is the status, the protocol and a fixed list of response headers, in this order: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator` and `Via` (what the server says it is), `Content-Type` and `WWW-Authenticate`, and the headers a browser is told to enforce: `Strict-Transport-Security`, `Content-Security-Policy`, `Content-Security-Policy-Report-Only`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` and the three `Cross-Origin-` policies. Any other header is dropped, and the list is in the code and not in the settings. `Set-Cookie` is not on it because its value is usually a session token, and neither is anything that can differ for each visitor or file (`ETag`, `Date`, `Last-Modified`, `Content-Length`). A header sent more than once is kept once with the number of times it was sent, since two `Strict-Transport-Security` headers are a fact of their own. What a server says is untrusted, so each value is reduced to printable ASCII on one line (a run of any other bytes becomes one `.`) and cut at `enum.max_header_chars` (default 512) with a flag saying so.

For a redirect (301, 302, 303, 307 or 308) the page also says where it points: the scheme, the host, the port, which is the written one or the scheme's own, and the path, each cleaned and bounded, and whether the host is the name that was asked about. The query, the fragment and any credentials are not kept, because a query is where tokens go. A `Location` that cannot be read as an address is reported as a redirect that points nowhere readable.

Each port ends in one state, and each name has one entry for every port in the lists, so a port that was not reached shows as that.

| State | Meaning |
| --- | --- |
| `answered` | The server gave an HTTP answer of any status. The page holds what it said. |
| `no-answer` | Nothing accepted a connection on the port. |
| `refused` | The transport would not ask and nothing was sent: the warrant does not cover the name, has ended, or the name now points at an address the warrant does not permit. It is not a verdict on the port. |
| `failed` | No answer could be had, and why is said in words: the server did not speak HTTP (or TLS), its certificate did not verify, its headers were too large, it was too slow, the rate limit held the request back, or the name no longer has an address. It says nothing about what is behind the port. |
| `not-checked` | The port was never reached, because the check of the name ended before it or the run stopped. |

Refusals are told apart as in the other steps: one about the name, the rate limit, a request the transport will not build and a name that no longer has an address each end the check of that name, and any other refusal stops the run. A port is never retried, so the most a run can do is one request for each of `max_hosts` names and web ports, under the transport's rate limits. Nothing found here is added to a scope, a name a redirect or a header mentions is not asked about, and a page is a fact in the result and not a finding.

The three steps are run together as one run, in `internal/enum`, over a plan of names. The run is handed one prober, bound to one warrant, one run and one tier, and the record it returns takes its warrant, its run and its tier from that prober, so it cannot name another. The steps go one after another, liveness first and then the services and the front pages of the names it found live, so the rate limits are shared among them in turn. The two later steps are given the liveness result as it is and read from it what they always read: the name, its state, its origin and the sources that named it. A step whose port list is empty is off and asks nothing. The service and web steps cannot be on while the liveness check is off, because they ask only about names it found answering, and that combination is refused, like a bad limit in any step, before anything is asked. A run id is used once: if the audit log already holds records for it, the run is refused before anything is asked, because a second run under it could not be told from the first.

The record of a run holds the warrant, the run and the tier, when it began and ended, and how it ended: `complete`, `stopped` (a refusal that applies to the whole run ended a step) or `cancelled`. For each step it holds the state (`done`, `stopped`, `not-run` because an earlier step ended the run, or `off`), when the step began and ended, a sentence saying why when it did not run to the end, and the step's result. A stopped or cancelled run still comes back with what its steps found, the step that was cut marked as stopped, what it did not reach marked in its result and the steps after it not run. The record holds the three results and text this package writes and nothing else, so nothing a target said is in it beyond what the steps keep. `Enumerate` returns the record and stores nothing; keeping it is the job of the run store, described below.

The record is held against the audit log, because the log is the one account of what was sent that the steps do not write themselves. Each step's calls to the prober are counted at the prober's door and set beside the records the log gained during the step, kind of ask by kind of ask: every ask that reached a decision has one record, an answer refused after its decision has a second (`dns-recheck`), and an ask turned away before a decision (the rate limit, a request the transport will not build, a decision that could not be recorded, or the end of the context) has none. Where the two disagree, the step says so in words, the record lists it and the error wraps `ErrAuditMismatch`; the results still come back, since they are facts and the disagreement is another one. The same holds for a record the log gained that no step asked for, whether between the steps or after the last, and for a count that a step keeps in its own result when it differs from the count at the door. [04-authorization-flow.md](04-authorization-flow.md) has the rules.

A finished run is kept so that what comes after it (the posture checks, the findings, the dashboard) reads what was found and does not ask the network again. The record is written as one JSON record in a single form and read back as untrusted input, in `internal/enum`, which still imports nothing that can touch a file; the store that keeps it, `internal/enum/runstore`, holds it in memory or as one file for each run. A record is evidence of what was found at a time, so the store never replaces one and never deletes one to make room: a run that is stored already, one that would be more than `run_store.max_runs` and one bigger than `run_store.max_run_bytes` are refused with the setting to raise. A run is named by its warrant id and its run id together, and the file is named for a hash of the two, so no id ever becomes a path. Every read decodes the record again and checks all of it, so a file that was edited or damaged after the store opened is not believed because it was fine before; a file the store does not accept is listed, left where it is and never served. Runs can be listed by warrant, newest first, as short summaries that do not read the records.

The record is the whole `Run`: the three steps with their states and times, what each found, and the accounting against the audit log, disagreements included. Nothing a target said is in it beyond what the steps keep, cleaned and bounded, and the checks on a record read back hold every text to the shape its cleaner gives it. [04-authorization-flow.md](04-authorization-flow.md) has the rules.

## Posture checks

Each check declares its tier, reads only what the enforced transport returned, and produces findings.

- **TLS and certificates.** Protocol versions offered, weak cipher suites, certificate expiry and chain problems, hostname mismatches, and **post-quantum key-exchange readiness** (whether the endpoint offers a post-quantum or hybrid key exchange, flagged against the migration deadlines).
- **HTTP security headers.** Missing or weak HSTS, CSP, and related headers.
- **Exposed services.** Services and admin interfaces that are reachable and should not be, by policy from settings.
- **Known vulnerabilities.** Match software and versions seen in banners against a vulnerability feed. Report as "possible, based on version" with the evidence; never confirm by exploiting.

## Settings

Every rate limit, timeout, port list, NAT64 prefix list, passive source list, enumeration limit, tier default and threshold lives in one settings file with documented defaults. Secrets (vulnerability-feed and AI keys) come only from the environment.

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
