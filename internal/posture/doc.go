// Package posture holds the posture checks. Each check declares its tier and reads
// only what an enumeration run kept: it is handed a copy of the steps it declared
// and has no prober, no network and no clock.
//
// A registry holds the checks and runs them over one finished run. For each check
// it sees that the run made the asks the check reads, has the engine decide the
// check (one audit record, written before the check is called), calls it, and
// accepts what it returns only if every rule holds. Nothing here sends anything,
// and nothing here can widen a scope, raise a tier or approve an intrusive run.
package posture
