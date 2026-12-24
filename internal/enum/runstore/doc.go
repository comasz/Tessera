// Package runstore keeps the records of finished enumeration runs, so that what
// a run found outlives it and later stages (the posture checks, the findings, the
// dashboard) read from the record and never from the network.
//
// A record is the run's own stored form (see enum.EncodeRun), and the store is the
// only place that touches a disk for it. It holds three promises.
//
// A record is evidence of what was found at a time, so nothing is replaced and
// nothing is deleted to make room. Put refuses a run that is already stored, and
// one that would be more than the setting allows (run_store.max_runs) or bigger
// than the setting allows (run_store.max_run_bytes); the error says which setting
// to raise. Nothing here can remove or edit a record.
//
// A record that is read is untrusted. The bytes of a file are read with a limit,
// decoded strictly and checked in full every time (enum.DecodeRun), at the start
// and again at each read, so a file that was edited, damaged or planted after the
// store opened is refused when it is asked for and not believed because it was
// fine earlier. A file the store does not accept is never served, never replaced
// and never deleted: it is listed by Problems for the operator to deal with.
//
// A run's ids never become a path. The file is named for a hash of the warrant id
// and the run id, so an id with a slash, dots or any text at all cannot name
// another place, and two runs cannot collide on a name without being the same run
// (a clash is refused, not overwritten).
//
// The store can hold the same run id under two warrants, as the audit log can: a
// run is named by its warrant and its id together.
package runstore
