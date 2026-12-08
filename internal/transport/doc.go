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
// The tests in this package read its own source to make sure no second route
// onto the network appears: one http.Transport, one net.Dialer, and one place
// where a request is handed on, which comes after the decision.
package transport
