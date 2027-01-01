# Authorization flow

> Part of Tessera, licensed under Apache-2.0. A diagram-friendly summary of how a scan is authorized. [AUTHORIZATION.md](../AUTHORIZATION.md) is the authority.

```
Operator creates a warrant
  scope + authority + tier + window + attestation
            │
            ▼
A scan is requested within that warrant
            │
            ▼
Scanner asks the enforced transport for a host
            │
            ▼
   Scope resolver: is this host in an active warrant, and at what tier?
      │                                   │
   in scope                          out of scope / expired
      │                                   │
   Tier gate: is the check's tier      Refuse the request
   <= the warrant's tier?              Write an audit record
   (intrusive also needs a                 (nothing leaves the machine)
    per-run approval)
      │
   allowed
      │
      ▼
   Send the non-destructive request,
   return the response (the request waited for its
   rate-limit slot before it was decided: see below)
      │
      ▼
   Posture check turns the response into findings
```

Every box that touches a target sits behind the scope resolver. There is no path from a scanner to the network that does not pass through it.

## What the audit log holds

One record for each request that was attempted, whichever door it used (a GET, a HEAD, a banner read, a TLS handshake or a name lookup), allowed or refused, with the warrant id, the run, the tier and the host.

- **A redirect hop is a request.** A chain of three hops is three records.
- **A refusal on the name is one record.** The host is judged before it is looked up, so a refused host is never resolved.
- **A refused answer is a second record.** When a name in scope resolves to an address the warrant does not permit, the log holds the decision that allowed the request and then a `dns-recheck` refusal with the same warrant id. An allowed answer adds nothing.
- **What was never attempted is not recorded.** A method or header the layer never sends, a port the settings do not list, a host written in an ambiguous form and a request whose context had already ended all fail before a decision, so there is no record and nothing was sent.
- **No record, no request.** If the record cannot be written the request is refused.

The tests hold the transport to this on every door: a refusal is judged by whether the target's listener saw a connection, and over a mixed session the number of contacts with a server equals the number of allowed decisions less the answers refused afterwards. A warrant that ends or is revoked while the name is being looked up stops the request too.

## Rate limits

Every request, and every redirect hop, takes a slot under two limits from the settings before it goes out: one ceiling across all targets, and one for each host. The request has to fit under both, so a target is never flooded however many checks run at once. The `burst` setting is how many requests may go out back to back, to one host and across all targets, before the rates apply.

The wait comes before the decision, not after it. A request that waited after being decided could sit in the queue past the end of its warrant's window, or past a revocation, and still go out. Waiting first means the engine decides right before the send. The price is that a request the engine then refuses has used up a slot, which only ever slows scanning down.

A request whose wait would run past the time it has left is not sent. It fails with a rate-limit error, and because nothing was attempted nothing is recorded as allowed. Hosts are limited by name, with case, a trailing dot and the IPv4-in-IPv6 spelling of an address treated as the same host.

Limiting by name is not enough on its own: a wildcard scope can hold any number of names that all point at one machine, and each name would have a budget of its own. So every connection also takes a slot under a third limit, `per_address_per_second`, keyed on the IP address the name resolved to (an IPv4-in-IPv6 spelling and an IPv6 zone count as the same address). The slot is taken after the address has been checked against the warrant and just before the connection is made. The socket-level address check that follows judges the warrant again, so a warrant that ended or was revoked while the connection queued still stops it. This wait comes out of the dial timeout: if the address is too busy to be reached within it, the connection fails with the same rate-limit error and nothing is sent. If a name resolves to several addresses, one that is held back is skipped in favour of the next. Rate-limited connections are not audited, for the same reason as above. A name lookup (see below) takes its slot under the global and the per-host limit like any request; it makes no connection, so it takes none under the address limit.

## Redirects and DNS answers

The flow above runs for every request, including each redirect a server sends. A redirect to a host outside the warrant is refused and recorded like any other request, so a server in scope cannot lead the scanner out of it.

A host name in scope is not enough on its own. After the name is resolved, every address in the answer is checked against the warrant, and the connection is made to a checked address rather than to the name. A hostile or changing DNS answer therefore cannot steer a request to loopback, private or other space the warrant does not cover. A refusal at this step is written to the audit log with the same warrant id.

### What counts as a public address

A host name in scope vouches only for addresses that are publicly routable. Any other address in the answer has to be named in the warrant, written the way it appears in the answer, or the whole answer is refused.

- **IPv4.** Refused: "this network" (`0.0.0.0/8`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), shared address space (`100.64.0.0/10`), loopback, link-local (which holds cloud metadata services), the IETF protocol block (`192.0.0.0/24`), the retired 6to4 relay block (`192.88.99.0/24`), benchmarking (`198.18.0.0/15`), multicast and the reserved class E block (`240.0.0.0/4`, which holds the broadcast address).
- **IPv6.** Only `2000::/3`, the space assigned for public use, counts. Anything outside it is refused, whatever it looks like: loopback, unspecified, IPv4-compatible and discard-only addresses, unique local, link-local, multicast and space nobody has been given. Inside it, `2001::/23` is refused too (Teredo, benchmarking and other protocol assignments).
- **Addresses that carry an IPv4 address.** A NAT64 address (`64:ff9b::/96`), a 6to4 address (`2002::/16`) and an address under a NAT64 prefix the operator declared (see below) are judged by the IPv4 address inside them, because that is where the traffic ends up. `64:ff9b::a9fe:a9fe` is the cloud metadata address reached through a gateway and is refused. The same form of a public address is fine, so a scanner on an IPv6-only network with DNS64 still reaches public targets.
- **Documentation ranges.** `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32` stay public on purpose. They are not routed on the internet, and they are the only addresses examples and tests may use.

Naming an address in the warrant permits exactly that address. A warrant that names `127.0.0.1` does not permit a NAT64 address that leads to it, and one that names a NAT64 address does not permit the IPv4 address inside it.

A range does not name what is inside a translation prefix unless it is at least as specific as the prefix. The operator's own IPv6 allocation is the natural thing to put in a warrant, and a NAT64 prefix is usually carved out of it, so a range that merely covers the prefix would otherwise vouch for any IPv4 address a hostile answer put behind the gateway, private ones included. Such an address is judged by the IPv4 address inside it like any other. To permit it on purpose, name the address itself or a range inside the prefix. This applies to the well-known prefix, to 6to4 and to the prefixes declared below.

The refusal says which kind of address it was, for example that the address is the NAT64 form of a link-local one, and the audit record carries the same text.

### Declaring the network's own NAT64 prefixes

A network can use a NAT64 prefix of its own, taken from ordinary global space. An address under it looks like any other IPv6 address, so nothing in the address says the traffic ends up at an IPv4 address behind a gateway, and without help a hostile answer could name `10.0.0.1` through it and pass for a public address. Tessera cannot tell such a prefix from any other, so the operator says which they are, in the settings:

```json
{
  "network": {
    "nat64_prefixes": ["2001:db8:64::/96"]
  }
}
```

An address under a listed prefix is judged by the IPv4 address inside it, exactly like one under `64:ff9b::/96`. The prefix length tells where the IPv4 address sits, following RFC 6052: the lengths are `/32`, `/40`, `/48`, `/56`, `/64` and `/96`, and for the shorter ones the IPv4 address starts after the prefix and skips bits 64 to 71. An address under the prefix that a gateway would not produce, because a bit that must be zero is set, is refused: there is no telling which IPv4 address it leads to.

The default is no prefix, and the list can only make the check stricter, with one exception. `64:ff9b:1::/48` is the space RFC 8215 sets aside for NAT64 inside one network, and it is refused until the operator lists a prefix inside it; the prefix then opens only itself, and only for addresses whose IPv4 part is public. A prefix is refused at start-up, with a message, if it:

- is not written as an IPv6 prefix of one of those lengths, or has stray bits beyond its length (`2001:db8:64::1/96` is probably a typo for `2001:db8:64::/96`);
- lies outside `2000::/3` and `64:ff9b:1::/48`, so declaring `fe80::/64` or `::/32` cannot turn refused space into space judged by whatever bits happen to sit in it;
- touches `2001::/23`, `2002::/16` or `64:ff9b::/96`, which are already judged on their own terms;
- overlaps another listed prefix, because where the IPv4 address sits would be ambiguous;
- would make the list longer than 16.

The settings and the engine have to agree. The engine decides every request, and an engine that was not told about the prefixes would treat an address behind the gateway as an ordinary one, so the transport refuses to start on an engine whose list differs from the settings and prints both.

## Banners and TLS handshakes

Active-safe enumeration also needs two things HTTP cannot give: the banner a service volunteers, and the certificate and negotiated parameters from a TLS handshake. These go through the same transport, in the same order as a request: a slot under the rate limits, then the decision and its audit record, then the address check, and only then the connection. Each probe is one audit record.

Two rules are specific to raw connections.

- **A probe never writes.** A banner read connects and listens; it sends nothing. A handshake sends the opening of the TLS exchange and nothing after it. The transport never hands a scanner the connection, only what the server showed, so no scanner can put bytes of its own on the wire.
- **Only listed ports.** A probe connects only to the ports in the settings (`checks.ports` and `checks.exposed_ports`), so a scan cannot turn into a port sweep. The settings also bound how much of a banner is read and for how long (`tcp.max_banner_bytes`, `tcp.banner_timeout`), so a server cannot keep a probe reading.

A handshake reads the certificate whatever it is, including one that has expired, is self-signed or belongs to another name. It does not stop there: the chain is checked against the trusted roots afterwards and the reason it is not trusted is reported with the certificate. A host name must be written as a plain name or in the usual form of an address; forms such as `127.1` that different systems read differently are refused.

## TLS offers

Which old protocol versions and weak cipher suites a server still accepts cannot be read from the one handshake a service read makes, because that handshake offers what a normal client offers and the server picks the best of it. Finding out means asking a different question of the server: *if this is all I offer, do you complete a handshake?* That is a door of its own, `Prober.Offer`, and it is the only way a scanner gets a handshake that offers anything but the normal list. The same question serves a key exchange: a server that completes a handshake when the only group offered is the post-quantum hybrid has used it.

**What the caller chooses.** A host, a port and the *name* of an offer, and nothing else. An offer is a fixed question the transport owns. What it holds (the protocol versions, the cipher suites, the key exchange group) is written in the transport from the constants of Go's `crypto/tls` package, and there is no way to give a version range, a list of suites, a group or a byte of the hello. The names are these, in the order they are asked.

| Offer | What the client offers |
| --- | --- |
| `tls-1.0`, `tls-1.1`, `tls-1.2` | That one protocol version alone, with every cipher suite the client has for it, the weak ones included. |
| `tls-1.3` | TLS 1.3 alone. A TLS 1.3 client has no say in its suites. |
| `suites-rc4` | TLS 1.0 to 1.2, and only the suites that encrypt with RC4. |
| `suites-3des` | TLS 1.0 to 1.2, and only the suites that encrypt with Triple DES. |
| `suites-rsa-kex` | TLS 1.0 to 1.2, and only the suites whose key exchange is a secret encrypted to the server's RSA key, which keep no forward secrecy. |
| `group-x25519mlkem768` | TLS 1.3 alone, and one key exchange group only: X25519MLKEM768, the hybrid of X25519 and ML-KEM-768 (FIPS 203). |

A protocol version is offered with every suite, not with the default list, on purpose: the default leaves the weak suites out, so a server that speaks TLS 1.0 only through RC4 would answer "no" to the very version it accepts. The negotiated version and suite come back with an accepted offer, so a server that accepts TLS 1.0 can also be seen to have chosen RC4. A test holds each weak offer to Go's own list of suites with known problems, so a suite added to that list shows up as a failing test and not as a gap.

**The settings choose which names may be asked.** `tcp.tls_offers` lists them (default: all eight, in the order above; an empty list turns offers off; a name may be listed once; a name Tessera does not know is refused when the settings are loaded). A name that is not on the list is refused at the door before anything is attempted, so it is not recorded and nothing is sent. Each offer is one handshake, so the list is also the most handshakes a scanner can spend on one port. The layer keeps its own copy of the list, so changing the settings value afterwards does not switch an offer on.

**The same rules as every probe.** The host has to be a plain name or an address in its usual form, and the port one of `checks.ports` or `checks.exposed_ports`; anything else fails before a decision. The offer takes a slot under the rate limits, then the engine decides it and writes the record, then the name is looked up and the answer checked, and only then is the connection made. The tier is the check's own and must be at least active-safe. The server name sent is the host when it is a name, and none when it is an address. The check of the address is the one every door uses, so a name that points somewhere the warrant does not permit is refused with a `dns-recheck` record and nothing is dialled.

**One record per offer.** The record's action is `tls-offer` (not `tls-handshake`, so that the log tells an offer from the handshake that reads a certificate), and its detail names the offer, the port and, in fixed words, what was offered. It holds nothing from the target. An offer that the server declines is recorded exactly as one it accepts, since the connection was made either way.

**Nothing is sent after the handshake.** A completed handshake is closed and nothing is written over it, and a handshake the client will not go on with (a server that named a version it did not offer) ends the way TLS ends one, with the one alert that says so and nothing else. Each offer is a fresh connection with a fresh configuration: no session is kept, so a server cannot answer an offer by resuming an earlier one. A test reads the source to keep it that way: the suites are assigned in one place and only from the offer, no session cache, key log, client certificate or other state is set on a probe's TLS configuration, the key exchange groups are set in one place and only from the offer, and the options of the general handshake still carry only a server name and a version range.

**What comes back.** An answer says the server *accepted* (with the version and suite it negotiated, as the `tls` package names them), or *declined*, and how:

- by an alert that says it cannot agree: handshake failure, protocol version or insufficient security;
- by closing or resetting the connection after the hello without an alert. This is weaker evidence, because an overloaded server or a middlebox does the same, and it is reported as its own kind of decline;
- by naming a version below the lowest the offer held. A server written to RFC 5246 appendix E answers a hello it cannot meet with a ServerHello at the highest version it has that is not above the client's, so a TLS 1.0 server that is asked for TLS 1.2 alone says it will speak TLS 1.0, and many old servers and devices do this and never send an alert. The `tls` package, as a client, then ends the handshake itself, with a protocol_version alert and a local error that holds the version as hex digits. The door reads the version out of that one message, and only if it is exactly the message the package writes, in an error the client made and not one that came from the network, with the digits written the way the package writes them (lower case, no zeros in front). The version counts only if it is SSL 3.0 or a TLS version below the lowest the offer held: a version at or above it, or a number that is no version, is not a server saying it will speak something older, and ends as an error. The result holds the number the server named and says which version it is, in words made here. It is not a version the server accepted: no handshake was made at it, and no version or cipher suite is reported as negotiated. If the `tls` package ever words that error differently, the door reads nothing from it and the offer ends as an error, which is the safe side; a test makes a real handshake with a server that names a lower version, so the change is seen the day the toolchain moves.

Any other alert (an internal error, an unknown name, a message out of order) says nothing about the offer and is an error, as are a timeout, a server that is not TLS, a connection that could not be made, and a context that ended. An error is never to be read as a decline. A decline is also not proof that the server never accepts the offer: it is only known not to have accepted it from this client at this time, and a check that reports on it must say so. The limits are those of the client: a server that accepts an old version only through a suite Go does not implement (export suites, anonymous suites, DH key exchange) is reported as declining.

The offers for a version and for a family of suites leave the key exchange groups as the client has them: an offer of TLS 1.3 carries the key shares of an ordinary TLS 1.3 client.

**The group offer.** `group-x25519mlkem768` asks whether a server takes the hybrid key exchange X25519MLKEM768, which combines a classical X25519 exchange with the ML-KEM-768 key encapsulation (FIPS 203), so that an attacker who records a connection now and has a quantum computer later cannot work out its key from the exchange alone. It offers TLS 1.3 and lists that one group, and the client's key share is for that group and for no other. Three things follow, and a test holds each to the bytes the client puts on the wire.

- *Completing the handshake proves the group.* The client accepts a server's key share only if it is for a group it sent a key share for, and it sent one. So a server that completed the handshake used the hybrid, and the result does not need to read the group the server chose. (The `tls` package reports the negotiated group only from Go 1.25 on, and the module builds with 1.24; the offer does not depend on it.)
- *A decline says the server did not take this group when it was offered alone.* A server with no hybrid group answers with a handshake failure, as one that has TLS 1.3 but only other groups does, and one that has no TLS 1.3 answers with a protocol version alert or names an older version. It does not say the server has no post-quantum key exchange at all: another hybrid, or a group that a later standard names, is not offered. A check that reports on the decline has to say so.
- *The hello is larger than an ordinary one.* The hybrid key share is 1216 bytes. Some servers and devices on the path cannot cope with a hello of that size and close the connection, which is read as a decline by closing, and is the weakest kind of decline for this offer: it may be the server's group or its inability to read a long hello, and a check must not tell the two apart.

The offer is one handshake like the others, with the same rate limits, decision, record and address check, and it is on by default. An operator who does not want it leaves `group-x25519mlkem768` out of `tcp.tls_offers`.

## Name lookups

Enumeration starts by asking which names in scope exist and where they point. That is a door of its own, `Prober.Resolve`, because a lookup is an operation the audit log has to show: the name goes to a resolver, and from there to whatever name servers answer for it. It opens no connection and sends nothing to any address it finds.

It starts exactly as a probe does: a slot under the rate limits, then the engine decides it and writes the record (action `dns-resolve`), and only then is the name looked up. A name the warrant does not cover is therefore never handed to a resolver, a lookup that cannot be recorded is not made, and a warrant that ended or was revoked while the lookup queued stops it. The tier is the check's own, so a passive check gets no prober and cannot ask.

The answer is judged the way an answer is before a connection (see [What counts as a public address](#what-counts-as-a-public-address)). Every address in it must be public or named by the warrant, and one that is not refuses the whole answer: nothing is reported, the refusal is a second record (`dns-recheck`, with the same warrant id), and the error says which kind of address it was. An answer with no address in it is refused as well, as when connecting. A host written as an address is not looked up but judged: it is reported as itself if the warrant permits it, under the same two records, and the record says that no lookup was needed.

Three outcomes are told apart.

- **A report.** The addresses, in order, each once, an IPv4 address that arrived as IPv4-in-IPv6 written as IPv4. At most `network.max_resolved_addresses` are reported (default 16); the rest are marked as left out. The cut is only in what is reported: the whole answer is judged first, so an address past the limit can still refuse it.
- **A name that does not exist.** When the resolver answers definitely that the name has no address (`ErrNoSuchHost`), one record shows the decision and there is nothing to re-check. It is not a refusal. A timeout or a server failure is neither this nor a refusal, just an error, and the lookup is held to `timeouts.dial` like the lookup before a connection.
- **A refusal.** As above, wrapping the engine's reason.

A host that is not a plain name or an address in its usual form (the same rule as for probes), and a lookup whose context had already ended, fail before a decision, so nothing is recorded and nothing was asked.

A report is not a permit. A name in scope vouches for any public address it points at, which for a name that someone else controls can be any number of machines, so nothing in Tessera takes an address from a report as a reason to contact it. A probe or request for the name looks it up again and connects to an address that was checked then; a scanner that wants to know whether a name is live asks about the name, never about each of its addresses.

```json
{
  "network": {
    "max_resolved_addresses": 16
  }
}
```

## Liveness runs

The liveness check (see the scanner spec) is a client of the prober's two doors and adds none of its own. It is handed a prober that the transport bound to one warrant, one run and the active-safe tier, and it can call two things on it, a name lookup and a banner read. It cannot pick a tier, build a request or hold a connection, and a test reads its source to keep it that way: it imports nothing that reaches a network, it asks for a lookup in one place and for a connection in one place, and the host it asks about is always the name it was given.

Each name costs the records those doors write: one `dns-resolve` record for the lookup, and one `tcp-banner` record for each port tried, which is one when the first port answers. A refusal after the decision, because the answer held an address the warrant does not permit, adds a `dns-recheck` record as it does anywhere else. A name the plan took from a source but the warrant does not cover is never put on the list. If one gets onto a list built by hand, the engine refuses it at the lookup: one refused record, no name lookup, no connection.

What a refusal ends depends on what it is about. A refusal that concerns one name (the warrant does not cover it, or it points at an address the warrant does not permit) leaves that name `refused` and the run goes on. Any other refusal applies to every name, so the run stops at once and the names not yet reached are `not-checked`. A reason the check does not recognise is treated this way too. This includes a record that cannot be written, because then nothing may be sent. A warrant that ends or is revoked while a run is in progress stops it at the next decision, whether that is a lookup or a connection.

```json
{
  "enum": {
    "max_hosts": 200,
    "concurrency": 4,
    "liveness_ports": [443, 80]
  }
}
```

`max_hosts` is between 1 and 5000, `concurrency` between 1 and 32, and `liveness_ports` lists up to four ports, each one of `checks.ports`, tried in the order written. An empty list turns the check off, which is what to do after emptying `checks.ports` to probe nothing. The rate limits above still hold however many names are open at once.

The result counts the lookups and the connections the run asked for. They match the audit log when nothing was turned away before a decision; a request the transport never accepts (a form of name or a port it does not list) or one held back by the rate limit writes no record, and a refusal after a decision writes two.

## Service runs

The service step (see the scanner spec) is a client of the prober's two connection doors and adds none of its own. It is handed a prober that the transport bound to one warrant, one run and the active-safe tier, and it can call two things on it, a banner read and a TLS handshake. It cannot look a name up, pick a tier, build a request or hold a connection. A test reads its source to keep it that way: it imports nothing that reaches a network, it asks for a banner in one place and for a handshake in one place, the host it asks about is always the name it was given and the handshake options are the empty default, and a port is asked about from one place, inside one loop over the configured ports, so a port is not asked twice and a name is not swept. A second test pins that the handshake is asked for only after a banner that held no bytes, so a server that has already spoken is not sent a client hello, and a third that the only things read from a liveness result are the name, its state, its origin and its sources.

Each port costs the records those doors write: one `tcp-banner` record, and one `tls-handshake` record when the server stayed silent. A refusal after the decision, because the name now points at an address the warrant does not permit, adds a `dns-recheck` record as it does anywhere else. A name the warrant does not cover that gets into a result built by hand is refused by the engine at its first connection: one refused record, no name lookup, no connection, and its other ports are not asked about. A warrant that ends or is revoked while a run is in progress stops it at the next decision. Because a connection looks the name up again, an address that changed since the liveness run is judged again, on its own.

```json
{
  "enum": {
    "service_ports": [21, 22, 25, 80, 443, 465, 587, 993, 995, 8080, 8443],
    "max_banner_chars": 200,
    "max_cert_names": 16
  }
}
```

`service_ports` lists up to sixteen ports, each one of `checks.ports` and none twice, read in the order written, and an empty list turns the step off, so emptying `checks.ports` to probe nothing means emptying this list as well. `max_banner_chars` is between 16 and 1024 and `max_cert_names` between 1 and 100. `max_hosts` and `concurrency` bound a service run as they do a liveness run.

The result counts the banner reads and the handshakes the run asked for. As in a liveness run they match the audit log when nothing was turned away before a decision, and a refusal after a decision writes two records.

## Front pages and web runs

Enumeration also asks what a web server says about itself. That is one more door on the prober, `Prober.Page`, and it is the narrowest way Tessera puts an HTTP request on a target: a GET of `/`, and nothing else the caller can shape.

**What the caller chooses.** A host, a port, and whether to use TLS. The transport builds the request: the URL is the scheme, the host, the port when it is not the scheme's own, and the path `/`; the headers are `Accept` and the User-Agent from the settings. There is no way to name another path, add a query, use another method, send a cookie or a credential, or give a body. The host has to be a plain name or an address in its usual form, as for a probe, and the port one the settings list (`checks.ports` or `checks.exposed_ports`). Anything else fails before a decision, so nothing is recorded and nothing was sent.

**The order is the order of every HTTP request.** The request takes its slot under the rate limits, the engine decides it and writes the record (action `http-get`, the detail `GET http://name:port/`, with the query left out as always), the name is looked up and every address in the answer is checked against the warrant, and only then is a connection made, to a checked address, with the socket-level check as a second guard. A refusal on the name is one record and the name is never looked up; a refusal on the answer is a second `dns-recheck` record. A page asked for at a port nothing accepts on is an allowed request that nobody answered, so it has its one record too.

**Ports.** A warrant covers hosts, not ports, and the general HTTP client, which nothing in enumeration uses, still takes any port. The front page door does not. It is held to the settings' port lists in two places, once by the door before anything is attempted, and once more by the client it uses, which admits only a GET of the root path at a plain host on a listed port and turns anything else away before the rate limit and the decision. A scan therefore cannot turn into a port sweep through the web step, however its ports are chosen. The ports the step asks on are the operator's two lists (see below), which must themselves be probe ports.

**Redirects are not followed.** A redirect answer is reported with where it points (scheme, host, port and path, never a query or credentials) and nothing more is requested, so there is no redirect hop to decide and nothing a server says can lead the scan to another host, another name in the warrant or another port. This also means a server whose `Location` is odd still gives its page.

**Nothing is read past the headers.** The answer is read as far as its header block, which the settings bound (`http.max_header_bytes`), and the connection is closed. The body is not read, and the whole request has the budget of `timeouts.request`, so a server that sends nothing, or promises a body that never comes, holds the request no longer than any other. Compression is not asked for, a connection is not reused and no cookie is kept.

**TLS is read over a verified connection.** An https page is read only if the certificate verifies against the trusted roots for the name. A server whose certificate does not is an error (the step reports the port as failed and says why), nothing is sent to it, and the request still has its record. Reading a certificate that does not verify is what the handshake door is for. It is also the only place that skips verification, and the front page door never does.

Three outcomes are told apart in the error, as for a lookup: a name that does not exist (`ErrNoSuchHost`), a port nothing accepts on (`ErrNoConnection`), and a refusal. None of the first two is a refusal; any other failure (a server that does not speak HTTP, a header block over the limit, a timeout) is an ordinary error.

**The web step** (see the scanner spec) is a client of this one door. It is handed a prober the transport bound to one warrant, one run and the active-safe tier, and it can call one thing on it, `Page`. A test reads its source to keep it that way: it imports nothing that reaches a network, it asks in one place, the host it asks about is always the name it was given, the port and the scheme are those of the endpoint from the settings, each endpoint is asked about once from inside one loop, and the headers of an answer are read in one place, which keeps only the names on the fixed list.

Each request costs one `http-get` record. A refusal after the decision, because the name now points at an address the warrant does not permit, adds a `dns-recheck` record. A name the warrant does not cover that gets into a result built by hand is refused by the engine at its first request: one refused record, no name lookup, no connection, and its other ports are not asked. A warrant that ends or is revoked while a run is in progress stops it at the next decision. Because a request looks the name up again, an address that changed since the liveness run is judged again, on its own.

```json
{
  "enum": {
    "https_ports": [443, 8443],
    "http_ports": [80, 8080],
    "max_header_chars": 512
  }
}
```

`https_ports` and `http_ports` list at most eight ports between them, each one of `checks.ports`, none twice and none in both lists, asked in the order written with the TLS ports first, and two empty lists turn the step off, so emptying `checks.ports` to probe nothing means emptying these as well. `max_header_chars` is between 16 and 4096. `max_hosts` and `concurrency` bound a web run as they do the others.

The result counts the pages the run asked for. As in the other runs they match the audit log when nothing was turned away before a decision, and a refusal after a decision writes two records.

## TLS offers runs

The TLS offers step (see the scanner spec) is a client of one door, `Prober.Offer`, and adds none of its own. It is handed a prober that the transport bound to one warrant, one run and the active-safe tier, and it can call one thing on it: put a named offer to a port. It cannot give a version range, a list of suites or a byte of the hello, it cannot look a name up, pick a tier, build a request or hold a connection. A test reads its source to keep it that way: it imports nothing that reaches a network, the offer is put in one place, which is inside no loop, and its caller is inside one loop over the offers of the settings, whose caller is inside one loop over the ports of the name. The host it asks about is always the name it was given, the port is the one it was given for that name, and the offer is the one of the loop. A second test pins that the only things read from a service result are the name, its origin and sources, and, for each port, its number, its state and whether the server said anything or completed a TLS handshake: the address a service run connected to, the banner and the certificate are not read. A third pins that the condition which leaves out a port whose server spoke first is the one written, and that a port is kept asking only when the service run saw TLS on it or an offer was accepted or answered with a TLS alert.

Each offer costs the records the door writes: one `tls-offer` record, and a `dns-recheck` record when the answer is refused after its decision because the name now points at an address the warrant does not permit. An offer that is declined is recorded as one that is accepted, since the connection was made either way. An offer the transport turns away before a decision (the rate limit, a port that is not listed, an offer the settings do not list) writes none. A name the warrant does not cover that gets into a result built by hand is refused by the engine at its first offer: one refused record, no name lookup, no connection, and the rest of its offers and ports are not asked about. A warrant that ends or is revoked while a run is in progress stops it at the next decision, and because every offer looks the name up again, an address that changed since the service run is judged again, on its own.

In a run the step comes last. The run hands it the services result as it is, through the same counter at the prober's door that every step is given, and holds its offers against the audit log the way it holds the others: the step makes one kind of ask, `tls-offer`, so the log may gain `tls-offer` records and `dns-recheck` records for it and nothing else, and the count the step keeps of the offers it asked is held against the count at the door. An answer that an offer cannot give is not read as an acceptance either: a server that was asked TLS 1.0 alone cannot have chosen TLS 1.3, and one that was asked only RC4 suites cannot have chosen an AES suite, so such an answer is `failed`, with the reason, whatever put it there.

What comes back is read by what the door says and by nothing else. A completed handshake is `accepted`, and the version and the suite are written from the numbers the door returns. An alert that says the server cannot agree is `declined-alert`, a server that named a version below the lowest the offer held is `declined-version` (the version it named is written from the number the door returns, as one of `SSL 3.0` to `TLS 1.2`; a version the offer could not have been declined with is `failed`, like an acceptance an offer cannot give), a connection the server ended without one, after the hello or by resetting it as it was being made, is `declined-closed` (a reset that arrives while the dial is returning and one that arrives on the first read are the same event, so they are the same answer; a refusal in the dial is never made into one), and every error is `failed`, `no-answer` (the door says nothing accepted a connection) or `refused`: an error is never read as a decline, and neither is an answer the door never gives or one for another offer than the one asked. The words kept with a state are written here from what the error said, then cleaned and cut as a whole, so they are plain text of a bounded length and what a record accepts. A port nothing accepts on ends the check of that port, since the other offers would meet the same closed port; the check of the name goes on with its next port.

```json
{
  "tcp": {
    "tls_offers": ["tls-1.0", "tls-1.1", "tls-1.2", "tls-1.3", "suites-rc4", "suites-3des", "suites-rsa-kex", "group-x25519mlkem768"]
  },
  "enum": {
    "max_hosts": 200,
    "concurrency": 4
  }
}
```

`tls_offers` is both what the transport will accept and what the step puts, in that order; an empty list turns the step off. If the step's list holds a name that the transport's own copy of the list does not have, the transport turns that offer away before a decision, so nothing is recorded; the offer is `failed`, and the check of that name ends there. The two lists have to agree, which they do when both come from the same settings. `max_hosts` and `concurrency` bound the step as they do the others. The result counts the offers the run asked for, which match the audit log when nothing was turned away before a decision, and counts the names it left out for the limit, the ones with no port to ask about, and the names and ports it did not accept as plain.

## Enumeration runs

The four enumeration steps run together as one run (see the scanner spec). It adds no door of its own and no way to ask for anything the steps could not: it takes one prober, bound by the transport to one warrant, one run and one tier, and hands each step a thin counter in its place that passes every call through, with the arguments it was given, and returns what came back. The record of the run reads its warrant, run and tier from the prober, so it cannot claim a run the prober was not bound to.

**A run is checked against the log.** The audit log keeps a count of the records it stored for each run of each warrant, by action and outcome, and a run can read it and nothing else: it cannot write a record or change one. A record is counted only after the sink took it, so a decision that could not be recorded is not in the count, and a log resumed from a file counts the records it resumed from. Before a run asks anything it reads the count for its run id, and refuses to start if it is not zero: a run id is used once, and a second run under it could not be told from the first.

During each step the counter notes every call the step makes at each door, and after the step the log's count is read again. For each kind of ask the step used, the records the log gained must be

- no more than the asks, because each ask that reaches a decision has exactly one record: more means something else wrote under this run;
- no fewer than the asks less those that were turned away, because an ask that reached a decision and has no record is a request that went out unrecorded. An ask can be turned away without a record only in a few ways, and the counter knows them: the rate limit, a request the transport will not build, a decision that could not be written to the log, and the end of the run's context. An ask that ended in one of these can also have a record, so they only widen what is allowed, never narrow it.

A `dns-recheck` record belongs to a refused ask, so the log may gain no more of them than the step had refused asks. A record whose action is none the step asks for (a handshake in the liveness step, say) is a disagreement too, and its text goes through the same cleaning as any text a record carries. The number the step keeps in its own result (lookups, connections, handshakes, requests) is held against the count at the door, since that is the number other code will read. Finally, after the last step, the log's count for the run less what the steps account for must be zero: a record that landed between two steps, or after the last, is no step's.

Where any of this fails, the step's accounting lists the problem in words made of numbers and the fixed action labels, the record carries it, and the run returns an error that wraps `ErrAuditMismatch` along with the whole record. It is not a refusal, because the engine has already decided every ask; it says that the log and the run cannot both be right, and a missing record in particular is the one thing the rule "no record, no request" exists to prevent.

**How a run ends.** A step that ran to the end is `done`. A step that the context or a refusal about the whole run cut short is `stopped`, and the later steps are `not-run`: after such a refusal the engine would refuse each of them in turn, and after a cancel they would only ask for what the cancel is meant to stop. A refusal about one name never stops a run. A run whose last name was the one that drew a whole-run refusal has nothing left unreached and ends `complete`, as the steps do.

```json
{
  "enum": {
    "liveness_ports": [443, 80],
    "service_ports": [22, 443],
    "https_ports": [443],
    "http_ports": [80]
  }
}
```

The step limits above are all a run needs. A step whose list is empty is off, which is what to do after emptying `checks.ports` to probe nothing: empty all of the liveness, service, https and http lists, and `tcp.tls_offers`, and the run is a record of four steps that are off and asks nothing. The service and web lists cannot be filled while `liveness_ports` is empty, because those steps ask only about names the liveness check found answering, and `tcp.tls_offers` cannot list an offer while `service_ports` is empty, because the offers step asks only about the open ports a service run found. A configuration that does either is refused before anything is asked, and the refusal names the settings.

### Keeping finished runs

A finished run is kept so that the stages after it read what was found and never ask the network again. A run id is used once in the audit log, so a kept run is the one account of what that run found, and the rules below are about not losing it and not believing a file that is not it.

**One way to write a record.** A run is written as one compact JSON record, with lower-case field names fixed in the code, and read back as untrusted input: the file may have been edited, damaged or planted, and what it says reaches a screen. Reading a record is strict.

- The length of every list is bounded before anything is decoded, by the most the settings allow, so a few megabytes of `{}` cannot become gigabytes of hosts. Nesting deeper than a record nests is refused, and so is a list under a key that has none.
- An unknown field is refused. So is a key given twice, a key in another case, a value written another way or anything after the record: the record must be exactly the bytes that would be written for the values read, apart from white space between its parts.
- Every value is checked. States come from the known sets; a name is in the one spelling a run keeps; what a server said is printable ASCII on one line within its limit, and any other text has the shape its cleaner gives it; times are in UTC within the years 1 to 9999; ports and counts are in range; a certificate's names are no more than the settings allow at their highest.
- The parts must agree. The names the service and web steps took are the live names of the liveness result, in its order, with its origins and sources; every name has the same ports in the same order; a live name says where the connection was accepted and a name that was not live does not; a step that did not run holds nothing; the states of the steps tell one story with the state of the run (the steps that are on run in order until one is stopped, and the rest do not run, and the offers step is off whenever the services step is, and may also be off when no offer is listed); and accounting that disagrees with a step's own counts, or has a count outside what the rule allows, must say so in its list of problems, so a record cannot show the log agreeing when its numbers do not.
- The offers step is held to the services result it was given. Its names and ports are the ones the step takes from it (the open ports whose server stayed silent), in its order, each with the origin and sources the service result gives it and with whether a handshake completed on the port; its counts of names left out for the limit, names with no such port, and names or ports that were not plain are the ones that rule gives; and every port lists the same offers, each one Tessera knows and each once, in the same order. An offer that was answered has the address that answered it, and a reason or a version or a suite only where they belong: an accepted offer reports a version and a cipher suite the offer can have produced (TLS 1.0 alone is accepted at TLS 1.0, an offer of RC4 suites with an RC4 suite), a decline reports neither, a decline by version reports the version the server named, which is below the lowest the offer held and which no other state may give, and every other state gives a reason and no address. Nothing is put after the check of a port or a name has ended: the offers after one that found no server, was refused or was not reached are not checked, a refusal ends the name's later ports as well, and a silent port on which no handshake completed was asked its first offer and no more unless that answer showed a TLS server. The count of offers asked is no more than the offers the record lists across its ports and no fewer than those with an answer. In a step that ran to the end it equals the latter; a step that was stopped may have asked more, each offer that the end of the run cut having no answer.
- The bounds are the ceilings the settings accept (`enum.max_hosts` at 5000, `enum.max_banner_chars` at 1024 and so on), not the limits in force when the record is read, so lowering a limit later does not make an older record unreadable.
- A refusal is described in words made of the record's own field names and numbers. It never repeats what the record said, since by then it is untrusted text of any length.

**A run can always be kept.** The checks refuse only what a run could not have produced, and the run takes care to produce nothing they refuse. It does not begin under a warrant or run id that is not plain text of at most 128 characters. A certificate time that is not in a year a record can write is held to the nearest moment that is, which is also what a certificate with no end date says. An address is kept in its shortest form without a zone. A list of disagreements with the audit log is cut at 64, the last entry saying how many were left out. A run the log disagrees with in many ways is the record most worth keeping, so it must not be the one that cannot be.

**Where records live.** `internal/enum/runstore` has a memory store and a directory store that behave alike. A run is named by its warrant id and run id together, because the audit log keeps a count for each pair and the same run id can be used under two warrants. A record is held as the same bytes in both and every read goes through the same checks, so the memory store refuses what the directory store would.

- **Ids never become a path.** A record's file is named for a hash of the two ids, in lower-case hex with an ending of `.json`, and the ids are read from inside the record. An id with slashes, dots or any text at all cannot name another place, and the framing of the two ids in the hash cannot make two pairs share a name.
- **A record appears whole or not at all, and is never replaced.** It is written to a temporary file in the directory, synced, and then linked to its name, which fails if the name is taken. A second run under the same ids, or a file that is in the way, is refused with `ErrExists` and the file is left as it was. A failed write leaves no temporary file behind and uses up neither the id nor a place.
- **Nothing is deleted to make room.** A run past `run_store.max_runs` (default 200) is refused with the setting to raise, and so is a record over `run_store.max_run_bytes` (default 16 MiB, line break included). There is no way to remove or edit a record through the store.
- **A file that is not accepted is left alone.** At the start every file in the directory is read with a size limit and checked. One that is damaged, too big, a link, named for no record, or a valid record under another record's name is not served, not replaced and not deleted: it is listed by `Problems`, in words that do not repeat its content, and the store still opens, so one bad file does not hide the rest. More records than the limit are all kept readable after the limit is lowered, and `Put` refuses another until some are moved out.
- **Reading is checked again.** `Get` reads the file with a limit, decodes it, checks all of it every time and checks that it holds the run that was asked for. A file edited, swapped for another valid record, removed, or replaced by a link after the store opened is refused with `ErrUnreadable`.
- **Only the owner.** The directory is made readable by its owner only and so is each record's file, and a directory that other users can write to is refused, since a record put there by someone else would be read as evidence.

The store is not a tamper-proof record. Someone who can write to the directory as its owner can change a record, and the record would still be a valid one. The audit log is the part that is hash-chained and checked: a record carries the number of records the log held for its run, so whatever reads it can compare the two.

```json
{
  "run_store": {
    "max_runs": 200,
    "max_run_bytes": 16777216
  }
}
```

`max_runs` is between 1 and 10000 and `max_run_bytes` between 64 KiB and 256 MiB. A default run (200 names, eleven service ports) is a few megabytes at most; a run over many more names, or with the limits on kept text at their highest, needs `max_run_bytes` raised, and the refusal says so.

## Posture checks

A posture check reads a finished run and says what it saw. It sends nothing: it has no prober, no network and no clock, and what it is given is a copy of a record. It is still an action under a warrant, so it goes through the same kind of decision as a request, with one audit record, before it is called.

**A check says what it is.** Every check declares a name (lower-case words joined by hyphens, at most 40 characters), a tier and the steps of a run it reads (`liveness`, `services`, `web`, `tls`). The registry reads the declaration once, when it is built, and keeps its own copy, so a check cannot say one thing then and another later. A registry with a declaration that breaks a rule is refused when it is built, not when it is needed.

**The tier is held to the evidence.** Every step of a run is the result of active-safe asks, so a check that reads any of them is at least active-safe, and a declaration of passive is refused: a check cannot call its evidence less intrusive than it was. The intrusive tier is refused too. It takes an approval from the operator for one run, and a check over a stored record has none to give; nothing in the registry takes an approval or could make one. The registry has no way to raise a tier or to widen what a warrant covers.

**A check is decided, and recorded, once.** Before a check is called the registry asks the engine about it, and the engine writes one record, allowed or refused, before it answers. If the record cannot be written the check is refused, so no check runs without a record of it. The record says what the action was about:

| Field | Value |
| --- | --- |
| `action` | `posture-check` |
| `target` | the check's name |
| `warrant_id`, `run_id` | the warrant and the run the record names, so the log shows which run each check read |
| `tier` | the tier the check declared |
| `detail` | the steps it reads and how many names the run holds |

The engine allows a check only if the warrant exists and is active when it runs, the warrant permits the check's tier, and the check is not intrusive. It also asks whether **every name the run holds** is inside the warrant's scope, not only those the check reads. A run is read back from storage as untrusted input, and one that holds a name the warrant does not cover is not one this warrant produced: the first check is refused with the name in the reason, no check reads it, and the others are not run. A warrant that has ended or been revoked runs no new checks. What was stored stays readable, because reading a stored run is not a check; running a check again later needs the warrant to be active again.

A refusal that is about one check (its tier is above the warrant's) leaves that check `refused` and the others go on. Any other refusal would come back for every check, so the rest are `not-run` and the error says why, as it does when the context ends.

**A check that has nothing to read is skipped, not clean.** A check only runs if the run made the asks behind the steps it reads. A step that is off, or never began because an earlier step ended the run, leaves the check `skipped`, with a reason; it is not called, and since nothing was attempted it has no audit record. A step that was stopped part way still gives the check what it has, and the result lists the steps that were cut. Each check also reports how many subjects (a name, or a name and port) it examined and how many it could not reach, so "nothing found" is never confused with "nothing looked at".

**A check reads a copy of what it declared.** It is given the run's identity and the steps it declared, and the other steps are empty. The copy shares no memory with the caller's run or with any other check's copy, so a check that sorts or edits what it reads changes nothing for anyone else.

**What a check returns is held to rules, all or nothing.** A check returns notes. The registry turns each into an observation by adding the check's name and tier from the declaration, so a check cannot say it is another check or that it ran at a lower tier. A note must be about a name the steps the check reads hold and, if it names a port, a port those steps have an entry for under that name, so a check cannot say something about a host or port the run never looked at. Its title is one line of printable ASCII (at most 120 characters), its detail may add up to 600, and it cites at least one fact and at most `posture.max_evidence`, each from a step the check declared, with a label and a value of at most `posture.max_fact_chars`. The same name, port and title twice is refused. A check that returns even one note that breaks a rule, an error, or an unexpected stop, is `failed` and everything it returned is thrown away: output that breaks one rule is not trusted for the rest. The reason names the first problem and never repeats the text it refused. Observations are kept in order of name, port and title, the first `posture.max_observations` of them, and the result says how many were left out.

```json
{
  "posture": {
    "max_observations": 1000,
    "max_evidence": 8,
    "max_fact_chars": 512
  }
}
```

`max_observations` is between 1 and 10000, `max_evidence` between 1 and 32 and `max_fact_chars` between 16 and 4096, the most a run keeps of a header.

### The security header check

The first check in the registry is `security-headers`. It declares active-safe and reads only the `web` step, so it is skipped when a run made no web asks and it leaves one audit record when it runs. It reads the headers the web run kept (see the list in the scanner spec) and nothing else; it cannot ask for another header or another page.

```json
{
  "checks": {
    "hsts_min_age_seconds": 15552000
  }
}
```

`hsts_min_age_seconds` is between 1 and 63072000 (two years). A `Strict-Transport-Security` header with a shorter `max-age` is reported as short, and the observation names the minimum so the operator can see which setting decided it. The check is built from this setting and from `posture.max_evidence` and `posture.max_fact_chars`; it keeps inside those two limits itself, because a note the registry refused would take every other note of the check with it. The facts of a note quote header values the run already cleaned, cut to `max_fact_chars` with `...` marking the cut, and end with the status of the answer and whether it was asked over TLS or plain HTTP, so when `max_evidence` is 1 the most telling fact is the one that stays.

How the check counts: an endpoint that answered with a page is examined; any other endpoint (no answer, refused, failed, not checked) is unreached. A name whose endpoints all failed to answer gets no observation, and it is the unreached count that tells an operator the name was not looked at. The check judges what a browser would act on: the first of a repeated header, the last known value of `Referrer-Policy`, a `max-age` that is digits only (a number too big for 63 bits counts as the largest), no directive twice in a `Strict-Transport-Security`. It never sends anything, never reads a body and never widens what a warrant covers.

### The certificate check

The second check is `certificates`. It declares active-safe and reads only the `services` step, so it is skipped when a run made no service asks and it leaves one audit record when it runs. It reads the handshake summaries the service run kept and nothing else.

```json
{
  "checks": {
    "cert_expiry_warn_days": 30
  }
}
```

`cert_expiry_warn_days` is between 1 and 3650 (ten years, so the count of days is always a duration that can be added to a date); a value outside that is refused when the settings load, with an error that names the setting. The check is built from it and from `posture.max_evidence` and `posture.max_fact_chars`, and keeps inside those limits itself.

How the check counts: an open port with a completed handshake is examined; an open port without one is unreached; a port that was not open is not counted. A certificate is judged at the time the run records for the name (`checked_at`), or at the end of the services step when the name has none. A check has no clock and the registry's clock never reaches it, so the answer depends on the record alone. When the record holds neither time the dates are not guessed: one observation says they could not be judged and quotes them. The edges are fixed: a certificate whose end is exactly the time of the check has expired, one whose end is exactly the warning window away is reported as expiring, and one whose start is exactly the time of the check is valid.

The name is matched the way a browser reads it: the same name in any case, or a wildcard that stands for one whole label at the front with at least two labels after it. A name with a star in it is never matched as a host. The names a certificate lists are facts about it; they are never looked up, contacted or added to a scope.

### The TLS protocols check

The third check is `tls-protocols`. It declares active-safe and reads the `services` and `tls` steps, so it is skipped when either did not run (the `tls` step is off when `tcp.tls_offers` is empty) and it leaves one audit record when it runs. It has no setting of its own: it is built from `posture.max_evidence` and `posture.max_fact_chars` and keeps inside both. It reads the answers the offers step kept, and from the services step only the handshake that the usual offer completed, if one did.

| Observation | Reported when |
| --- | --- |
| The server accepted a TLS 1.0 (or 1.1) handshake | Any accepted offer negotiated that version, whether it was the offer made for the version or a family of suites that was taken at it. The offer made for the version is the evidence when it was accepted. |
| The server accepted an RC4 cipher suite, a Triple DES cipher suite, or a key exchange without forward secrecy | The suite an accepted offer chose belongs to that family by its name (the same rule a stored record is held to). One suite can belong to two families and then each is reported. A server that picks such a suite for an ordinary version offer is reported as it would be for the family offer. |
| The usual TLS handshake did not complete, but another offer was accepted | The port's `tls_seen` is false and some offer was accepted. The certificate check reads only completed usual handshakes, so this server has not had its certificate looked at. |
| No TLS 1.2 or 1.3 handshake was accepted, only older versions | TLS 1.2 and TLS 1.3 were both offered and both declined, an older version was accepted, neither an accepted offer nor the handshake of the service run negotiated TLS 1.2 or 1.3, and no declined offer named TLS 1.2 or 1.3 (a server that said it would speak TLS 1.2 is not one that took only older versions). |
| TLS 1.3 was not seen to be accepted (information) | TLS 1.2 was seen, by an accepted offer or by the handshake of the service run, TLS 1.3 was offered and declined, and TLS 1.3 was seen nowhere. |
| The server named SSL 3.0 as the version it would use | Any offer was declined by naming SSL 3.0. No handshake is claimed: see the paragraph on what a server named. |
| The server named TLS 1.0 (or TLS 1.1) as the version it would use | Any offer was declined by naming that version and no offer, on any address, completed a handshake at it on the port. |

**What counts as a decline.** An offer the server answered with an alert, by naming a version below the offer, or by closing the connection, was declined. An offer that failed, was refused, found nothing listening or was never reached is not a decline and supports no claim: it is not read as a "no". A decline is also only a fact about that offer from this client at that time, so no title or detail says a server does not support something. A version a server only named is never an acceptance: it is not reported as a handshake at that version, and the fields of a decline are not read. The evidence says what the server named, from a short list of fixed words and never from the record's own text. The claims that rest on a decline by closing the connection say in their detail that this is weaker evidence than an alert, because a busy server or a device in the path can close a connection too.

**Answers from one server.** A name can have several addresses and each offer can be answered by a different one. The two claims that set one answer against another (only older versions; TLS 1.2 but not 1.3) are made only when every answer on the port came from one address, the handshake of the service run included, and when a port that the run says completed a handshake has one in the services step with a version of TLS 1.2 or 1.3. The claims about one accepted offer are not held to this: what one server accepted at one address is true whatever the other addresses do, and the evidence names the address that answered.

**How the check counts.** A port at least one of whose offers was answered (accepted, or declined) is examined; a port none was answered on is unreached. A run that stopped part way holds fewer answers, and the result lists the step as incomplete. Titles and details are written by Tessera and hold nothing a server said; the facts quote the negotiated version, the suite and the address, cut to `posture.max_fact_chars`, and the most telling fact is first so that it survives a limit of one.

**Servers that name their own lower version.** A server that answers an offer for a version above its own by agreeing to its own lower version, instead of sending an alert, is a decline by version, so such a server is seen to have declined TLS 1.2 and TLS 1.3 and the two claims that rest on declines can be made of it: a TLS 1.0 server that names TLS 1.0 to both is one that took only older versions, and a TLS 1.2 server that names TLS 1.2 when it is offered TLS 1.3 alone is one that took TLS 1.2 and was not seen to take TLS 1.3. The version named is not reported as a handshake, and what is reported of it is worded as what the server said (see the next paragraph). What is still not reached is a server whose answer the client could not read as a version (a number that is no version, or one above what was offered), which ends as a failed offer.

**What a server named.** A version a server named is a fact about its ServerHello and not a handshake: the client does not go on at a version it did not offer, so no cipher suite and no certificate was seen and the server was not seen to accept anything. Three versions are reported, each as what the server said it would use. SSL 3.0 is reported whenever it was named, since the `tls` package cannot complete a handshake at it and the name is the only evidence there can be; the text says that no handshake was completed and that RFC 7568 requires that it not be used. TLS 1.0 and TLS 1.1 are reported when named and no handshake at that version was seen to complete on the port, through any offer and from any address: one that was is reported as accepted and says more, so it is not said twice. Naming TLS 1.2 is not an observation of its own (the claims about TLS 1.3 read it), and a word that is none of the three is read as nothing. The evidence gives the version, the offers it was named to, for TLS 1.0 and 1.1 what became of the offer made for that very version (declined in the words above, not answered, or not put because `tcp.tls_offers` leaves it out) and the address that answered. A server can name a version and still decline a hello that offers only it, for example when they share no cipher suite, which is why the answer to that offer is shown and is not read as a contradiction. The observation is about the answers of the first address that named the version, in the order the offers were put, and lists only the offers that address answered so; it is a claim about those answers and not set against what other addresses did, which is why it is not held to the rule for the two claims above. A version is read only from an offer declined by version and only when it is exactly one of the three words, so nothing a record holds is repeated.

### The post-quantum key exchange check

The fourth check is `pq-key-exchange`. It declares active-safe and reads only the `tls` step, so it is skipped when the offers step did not run, and it leaves one audit record when it runs. It is built from `posture.max_evidence` and `posture.max_fact_chars`, like the check above, and keeps inside both. It reads one offer, `group-x25519mlkem768` (see [The group offer](#tls-offers)), and the offer for TLS 1.3 beside it, and sends nothing.

For each port where the group offer was answered it makes one observation, and which one says what the server did when the only group offered was X25519MLKEM768.

| Observation | Reported when |
| --- | --- |
| The server accepted the post-quantum hybrid key exchange X25519MLKEM768 | The group offer was accepted, at TLS 1.3. The client held a key share for that group and no other, so the handshake used it. The evidence gives the version, the suite, the offer and the address. |
| The server did not accept the post-quantum hybrid key exchange X25519MLKEM768 | The group offer was declined by an alert or by the server naming an older version. The evidence says which. |
| The server closed the connection when offered the post-quantum hybrid key exchange X25519MLKEM768 | The group offer was declined by closing the connection without an alert. |

**What each one says.** An acceptance is a fact, and its words say that the offer was only that group and that it does not mean the server prefers it; certificates and signatures are judged separately. A decline says that this group was not taken, and that another hybrid group would have been declined too, so it is not a claim that no post-quantum exchange is available. A close is the weakest: the hello that carries the hybrid share is longer than an ordinary one, and a server or a device on the path that cannot read a long hello drops it, as a busy server drops connections, so the words say that the close does not show whether the group was taken. As for the other checks, the tier is at least the tier of what the check reads, and every title and detail is written by Tessera and holds nothing a server said. The words never say that a server supports something, is vulnerable or is not safe.

**What else the run says about the server.** When the same address also answered the offer for TLS 1.3, the evidence gives what it did, and the detail of a decline adds one sentence: that the same server completed a TLS 1.3 handshake with the usual groups (so it is the group it did not take), or that it also declined TLS 1.3, which a post-quantum exchange needs. A close is given the fact and no sentence. An answer from another address, one that was not an answer, and one that says it was accepted at another version is not read, since one server's TLS 1.3 says nothing about another's group.

**How the check counts.** A port whose group offer was answered is examined. A port where it was not is unreached: an offer that failed, was refused, found no server or was not reached is not an answer, and a port the offers step never put the offer to, because the settings leave `group-x25519mlkem768` out of `tcp.tls_offers`, is unreached too, so an operator who turned the offer off sees nothing examined and not a clean result. An offer that says it was accepted at a version other than TLS 1.3 is not read either, because the group does not exist in any other version. A name and port the record lists twice are judged at the first entry.

### What the package cannot reach

**The package cannot reach what it must not.** Tests read its source: it imports nothing that reaches a network, a file or another program, uses nothing of the engine but the request, the tier and the reasons of a refusal, starts no goroutine, reads the clock only to date its decisions, keeps no state between calls, and calls a check in one place, after the one call that asks the engine.

## Passive lookups at a third-party source

A passive check sends nothing to the target. It asks somebody else, such as a certificate transparency search, what they know about a domain. That is the one case where the transport talks to a host the warrant does not name, so it is narrower than anything else the transport does.

**Where to ask is the operator's choice, what to ask is not.** The settings list the servers, each under the name of one kind of question:

```json
{
  "discovery": {
    "sources": {
      "certificate-transparency": "ct.example.net",
      "passive-dns": "pdns.example.net",
      "public-records": "rdap.example.net"
    }
  }
}
```

The default is no source, so nothing is asked until a server is listed. A host is a plain lower-case name (no scheme, port, path, credentials or address), always reached over HTTPS on port 443, and the file is refused at start-up if it is anything else or if the source name is not one Tessera knows. A collector gives the transport a warrant, a run, the domain the lookup is about and the name of a source. It never gives a URL, a path, a query or a header: the request is a fixed GET built by the transport from the domain, and the enforcer sends that one URL and nothing else. The domain has to be a plain ASCII name of at least two labels, so it cannot carry a port, a path, a query or an address into the request.

**The questions are fixed.** Each source name stands for one question, written in the transport. With `example.com` as the domain:

| Source | Request | Asks for | The answer is |
| --- | --- | --- | --- |
| `certificate-transparency` | `GET /?q=%25.example.com&output=json` | `application/json` | a JSON list of certificate records |
| `passive-dns` | `GET /pdns/query?name=%2A.example.com` | `application/x-ndjson` | one JSON record per line: `rrname`, `rrtype`, `rdata`, `time_first`, `time_last` |
| `public-records` | `GET /rdap/domain/example.com` | `application/rdap+json` | one JSON object of class `domain`, with `ldhName` and `nameservers[].ldhName` |

The shapes are Tessera's own and kept plain, so the server listed for a source is one that answers them: a store the operator runs, or a small gateway in front of a service. Nothing else is sent with them, no key or token included. A service that needs a credential cannot be listed until sending one has been designed and reviewed as a change of its own. The registration record is the one question that has no query: the domain is the last segment of the path. It is written as one escaped segment, so a domain cannot read as a slash, a step up the path, a query or a fragment, whatever it says; a domain is a plain ASCII name before it gets that far, and the enforcer sends that one URL and nothing else, so a client bound to one domain cannot be made to ask for the record of another. Because a redirect is never followed, a service that answers by redirecting to the registry (a bootstrap service) cannot be listed; list the server that answers. A registration record can hold the names and contact details of people, so the collector reads only the names of the domain and its name servers and keeps nothing else (see the scanner spec). Several sources may share one host; each has its own request and the transport admits only that one, so the client for one cannot be made to ask the question of another. They share the host's rate limits. Every kind of source gets the same refusals, and the tests run each one for every source name the settings know.

**The warrant is asked about the domain, first.** The lookup takes its rate-limit slot, then the engine decides it, as a passive lookup about the domain, before the source's name is looked up. The tier is passive whatever the warrant permits, so a lookup can never run at a higher one. The decision is refused, and recorded, if the warrant does not cover the domain, is not active, or is revoked. It is refused too if the warrant covers the source's own host name, because asking it would then be contacting the target. The domain's own hosts are never looked up or contacted.

**The source's server is judged as a third party.** The warrant cannot vouch for it, so its addresses have to be public, by the rules under [What counts as a public address](#what-counts-as-a-public-address), and a warrant that names a private address does not make it acceptable. An address the warrant does cover, directly or as the IPv4 address inside a NAT64 or 6to4 form, is refused as well: a passive lookup that reached it would put a packet on the target. The answer is checked after the name is looked up and again on the socket, and the connection is made to a checked address by number, as for any request.

**What is sent and what is kept.** One GET over HTTPS with an `Accept` header and the User-Agent from the settings, and nothing else. A redirect is never followed, whether it points at the same host or another, and only a 200 answer is returned. No cookie is kept, no connection is reused, and the answer is cut at `http.max_body_bytes`. Whatever the source says is untrusted input for the parser.

**In the audit log.** One record for each lookup, about the domain, at the passive tier, with the source's name and host in the detail (the query is left out, as for any request; a question with no query, such as the registration record, shows its URL, which holds the domain). If the source's address is then refused there is a second, `dns-recheck` record about the source's host. A subject that is not well formed, a source that is not listed and a lookup whose context had already ended fail before a decision, so nothing is recorded and nothing was sent. The source's host is rate limited per host and per address like any other host.
