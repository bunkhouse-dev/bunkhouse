// Package apply carries a plan out on the host, through system.System: the
// table, the keys files, the homes, the local group memberships, the sudo
// rules and the teardowns, in the order C3 fixes for a reconcile ("Order
// within a reconcile") and C4 fixes for the login-path files ("The order of
// writes"). It also gathers the host's facts that resolution reads.
//
// It makes no security decision: what to serve is the core package's. What
// it decides is order, and that each change touches the in-place record as
// C3 says, so that a crash at any point leaves a host that the next
// reconcile can finish from.
package apply
