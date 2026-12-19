// Package ansible is the bunkhouse ansible command: Ansible's dynamic
// inventory, made from the accepted policy, so that a team's playbooks
// reach the machines Bunkhouse knows, grouped by tag and kind.
//
// The machines, their tags and each tag's kind come from the signed
// snapshot of the accepted policy, read and checked as the build reads it
// (internal/build/release): a machine is in the inventory once an admin has
// accepted it, and a kind is the one admins signed.
//
// It is CLI-only, and internal/fence keeps it out of bunkhoused.
package ansible
