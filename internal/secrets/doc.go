// Package secrets is what bunkhouse secret works with, away from its command
// line: the entries of secrets/access.yaml, their recipients and the
// secret files. Its commands are in internal/setup, which completes them
// with the policy directory, the person's key and how a change is
// proposed.
//
// It is CLI-only: internal/fence keeps it out of bunkhoused. It never links
// the upstream sops library; secret files are read and written by
// internal/sopsfile, which the agent links too.
package secrets
