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
   Rate-limit, send the non-destructive request,
   write an audit record, return the response
      │
      ▼
   Posture check turns the response into findings
```

Every box that touches a target sits behind the scope resolver. There is no path from a scanner to the network that does not pass through it.
