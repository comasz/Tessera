// Package enum performs active-safe enumeration through the enforced transport:
// it takes the names a warrant covers and finds out which exist and answer, then
// which services the names that answered run, and then what their web servers
// say about themselves. It has no way onto the network of its own. It is handed
// a prober that the transport built for one warrant, one run and one tier, and
// each step can ask that prober for two things only: the liveness check for the
// addresses of a name and for what a port says when a connection is made, the
// service step for what a port says and for a TLS handshake, and the web step
// for the front page of a web server, which is one GET of / and nothing the
// caller can shape. The warrant, the engine and the audit log stay on the other
// side of that line.
//
// What it learns is kept as facts about names (see Host, HostServices and
// HostWeb), in words and addresses it writes or parses itself. What a target said
// is kept only as cleaned, bounded text: nothing it sent is kept byte for byte.
package enum
