// Package enum performs active-safe enumeration through the enforced transport:
// it takes the names a warrant covers and finds out which exist and answer, and
// later which services they run. It has no way onto the network of its own. It
// is handed a prober that the transport built for one warrant, one run and one
// tier, and it can ask that prober for two things only: the addresses of a name
// and what a port says when a connection is made. The warrant, the engine and
// the audit log stay on the other side of that line.
//
// What it learns is kept as facts about names (see Host), in words and addresses
// it writes or parses itself. Nothing a target sent is kept byte for byte.
package enum
