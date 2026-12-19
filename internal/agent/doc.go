// Package agent is the part of the host agent that the bunkhouse CLI links:
// the status command (workstream D).
//
// The daemon itself is in the packages below this one. core fetches and
// verifies a bundle and decides what the host should look like, and apply
// makes the host look like that.
package agent
