// Package discovery collects candidate assets from passive sources
// (certificate transparency, passive DNS, public records) without sending
// packets to the target.
//
// Nothing here touches a network. A collector fetches a public source through
// the enforced transport and hands the answer to a parser in this package; the
// parser turns it into candidates. A candidate is only a name somebody else
// published. It is never added to a warrant's scope, never contacted because
// it was found, and stays unverified until an active-safe check confirms it.
package discovery
