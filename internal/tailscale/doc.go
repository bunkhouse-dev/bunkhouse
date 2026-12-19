// Package tailscale is the bunkhouse tailscale command: the rules a
// tailnet's policy file needs so that Tailscale SSH logs people in to their
// own Bunkhouse accounts.
//
// The rules are made by internal/tailscale/sshrules from the accepted
// policy, read and checked as the build reads it. ssh-rules prints them
// (sshrules/paste) for a person to paste; sync keeps Bunkhouse's block of
// the tailnet policy file in step through Tailscale's API (tailnet, with
// the backend tailnet/tsapi).
//
// It is CLI-only, and internal/fence keeps it out of bunkhoused.
package tailscale
