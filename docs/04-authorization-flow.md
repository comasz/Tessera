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

## Redirects and DNS answers

The flow above runs for every request, including each redirect a server sends. A redirect to a host outside the warrant is refused and recorded like any other request, so a server in scope cannot lead the scanner out of it.

A host name in scope is not enough on its own. After the name is resolved, every address in the answer is checked against the warrant, and the connection is made to a checked address rather than to the name. A hostile or changing DNS answer therefore cannot steer a request to loopback, private or other space the warrant does not cover. A refusal at this step is written to the audit log with the same warrant id.
