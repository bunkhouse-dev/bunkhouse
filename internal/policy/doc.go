// Package policy is the policy repo: its schema, loader and ID allocator, and
// the init and check commands (workstream A).
//
// It is CLI-only. The host agent never reads a policy repo, only the bundle
// built from one, and internal/fence keeps this package out of bunkhoused.
package policy
