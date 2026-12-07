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

## Redirects and DNS answers

The flow above runs for every request, including each redirect a server sends. A redirect to a host outside the warrant is refused and recorded like any other request, so a server in scope cannot lead the scanner out of it.

A host name in scope is not enough on its own. After the name is resolved, every address in the answer is checked against the warrant, and the connection is made to a checked address rather than to the name. A hostile or changing DNS answer therefore cannot steer a request to loopback, private or other space the warrant does not cover. A refusal at this step is written to the audit log with the same warrant id.
