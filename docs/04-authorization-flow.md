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

## Rate limits

Every request, and every redirect hop, takes a slot under two limits from the settings before it goes out: one ceiling across all targets, and one for each host. The request has to fit under both, so a target is never flooded however many checks run at once. The `burst` setting is how many requests may go out back to back, to one host and across all targets, before the rates apply.

The wait comes before the decision, not after it. A request that waited after being decided could sit in the queue past the end of its warrant's window, or past a revocation, and still go out. Waiting first means the engine decides right before the send. The price is that a request the engine then refuses has used up a slot, which only ever slows scanning down.

A request whose wait would run past the time it has left is not sent. It fails with a rate-limit error, and because nothing was attempted nothing is recorded as allowed. Hosts are limited by name, with case, a trailing dot and the IPv4-in-IPv6 spelling of an address treated as the same host.

Limiting by name is not enough on its own: a wildcard scope can hold any number of names that all point at one machine, and each name would have a budget of its own. So every connection also takes a slot under a third limit, `per_address_per_second`, keyed on the IP address the name resolved to (an IPv4-in-IPv6 spelling and an IPv6 zone count as the same address). The slot is taken after the address has been checked against the warrant and just before the connection is made. The socket-level address check that follows judges the warrant again, so a warrant that ended or was revoked while the connection queued still stops it. This wait comes out of the dial timeout: if the address is too busy to be reached within it, the connection fails with the same rate-limit error and nothing is sent. If a name resolves to several addresses, one that is held back is skipped in favour of the next. Rate-limited connections are not audited, for the same reason as above.

## Redirects and DNS answers

The flow above runs for every request, including each redirect a server sends. A redirect to a host outside the warrant is refused and recorded like any other request, so a server in scope cannot lead the scanner out of it.

A host name in scope is not enough on its own. After the name is resolved, every address in the answer is checked against the warrant, and the connection is made to a checked address rather than to the name. A hostile or changing DNS answer therefore cannot steer a request to loopback, private or other space the warrant does not cover. A refusal at this step is written to the audit log with the same warrant id.

## Banners and TLS handshakes

Active-safe enumeration also needs two things HTTP cannot give: the banner a service volunteers, and the certificate and negotiated parameters from a TLS handshake. These go through the same transport, in the same order as a request: a slot under the rate limits, then the decision and its audit record, then the address check, and only then the connection. Each probe is one audit record.

Two rules are specific to raw connections.

- **A probe never writes.** A banner read connects and listens; it sends nothing. A handshake sends the opening of the TLS exchange and nothing after it. The transport never hands a scanner the connection, only what the server showed, so no scanner can put bytes of its own on the wire.
- **Only listed ports.** A probe connects only to the ports in the settings (`checks.ports` and `checks.exposed_ports`), so a scan cannot turn into a port sweep. The settings also bound how much of a banner is read and for how long (`tcp.max_banner_bytes`, `tcp.banner_timeout`), so a server cannot keep a probe reading.

A handshake reads the certificate whatever it is, including one that has expired, is self-signed or belongs to another name. It does not stop there: the chain is checked against the trusted roots afterwards and the reason it is not trusted is reported with the certificate. A host name must be written as a plain name or in the usual form of an address; forms such as `127.1` that different systems read differently are refused.
