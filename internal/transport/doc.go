// Package transport is the enforced network layer. It is the only package
// allowed to open sockets or make HTTP requests, and it consults the
// authorization engine before every one.
//
// A Layer is built from the engine and the settings. A scanner declares a Check
// (the warrant it relies on, its run and its tier) and receives a Client bound
// to it. The Client sends GET and HEAD requests and nothing else, and for each:
//
//   - The request first takes a slot under the rate limits in the settings: one
//     ceiling across all targets and one per host. The wait comes before the
//     decision so that a queued request cannot outlive its warrant. A request
//     whose wait would pass its deadline is not sent.
//   - The engine then decides and writes the audit record, before the name is
//     looked up and before anything is sent. If the decision cannot be
//     recorded, nothing is sent.
//   - Every redirect is a new request, decided and recorded on its own, so a
//     server in scope cannot send the client anywhere the warrant does not
//     reach.
//   - A host name in scope does not vouch for its DNS answer. The name is
//     looked up once, the engine checks every address in the answer, and the
//     connection is made to a checked address by number. The address is checked
//     once more at the socket, just before the connection is made.
//   - Each connection also takes a slot under a per-address ceiling, so many
//     names that lead to one machine cannot flood it. That wait comes just
//     before the socket-level check, which judges the warrant again after it.
//   - There is no proxy, no reused connection, no cookie jar, no credentials,
//     no request body and no header beyond Accept, Accept-Language and the
//     User-Agent from the settings.
//   - Response size, header size, redirects and time are bounded by the
//     settings.
//
// A passive check sends nothing to the target, so it gets no Client.
//
// A Prober makes the two raw operations active-safe enumeration needs: it reads
// the banner a service volunteers, and it performs a TLS handshake to read the
// certificate and what was negotiated. It follows the same order as the HTTP
// client (rate limit, then the engine's decision and audit record, then the
// address check, then the connection) and shares its dialer. In addition:
//
//   - A Prober never hands out a connection. A banner read sends nothing and a
//     handshake sends nothing after the handshake, so a scanner cannot write
//     bytes of its own to a target.
//   - It connects only to the ports in the settings (checks.ports and
//     checks.exposed_ports), so it cannot be used to sweep ports.
//   - Host names must be plain names or addresses; forms that systems read
//     differently, such as "127.1", are refused rather than guessed at.
//   - What a server sends is bounded in size and time by the settings, and a
//     certificate that does not verify is still returned, with the reason.
//
// The same Prober asks a web server for its front page, through Page: one GET of
// the path /, over TLS or not, on a port the settings list. The caller names a
// host, a port and the scheme, and nothing of the request itself. It goes through
// the HTTP client's own enforcer, so it is rate limited, decided, recorded and
// address-checked like any other request, but through a client that admits only
// that one shape of request, never follows a redirect (it reports where one
// points), never reads a body, and reads an https answer only over a certificate
// that verifies.
//
// A passive check can still ask a third party about a domain, through Sources.
// The caller names a warrant, a run and the domain, and picks one of the servers
// the settings list (discovery.sources) by name; it never supplies a URL. The
// request is a fixed GET built here, and the enforcer admits that one URL. The
// engine decides the lookup about the domain at the passive tier before the
// server's name is looked up, and refuses a server the warrant covers. The
// server is not the target, so the warrant does not vouch for its addresses:
// they must be public and not covered by the warrant, which is checked on the
// answer and again on the socket. A redirect is never followed, no cookie is
// kept, and the server's host takes its slots under the rate limits like any
// other. It shares the enforcer, the dialer and the audit log with Client.
//
// The tests in this package read its own source to make sure no second route
// onto the network appears: one http.Transport, one net.Dialer, one place where
// a request is handed on, which comes after the decision, and one place where a
// raw connection is opened, which comes after the rate limit and the decision.
package transport
