// Package migrate moves a machine's existing local accounts over to Bunkhouse.
// It owns the "bunkhouse migrate" commands (workstream L).
//
// bunkhouse migrate scan reads machines that people already use, over ssh or
// on the machine itself, and reports what Bunkhouse will meet there: local
// accounts and groups whose names or IDs the policy uses, IDs in Bunkhouse's
// range, sub-ID ranges that overlap Bunkhouse's, shared accounts with a way
// in, and usernames whose UID differs between machines. One script, the
// probe, reads each machine and changes nothing on it (probe.go); the
// comparison with the policy happens here, on the admin's machine
// (compare.go).
//
// It is CLI-only, and internal/fence keeps it out of bunkhoused.
package migrate
