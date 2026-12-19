// Package enroll makes a fresh Debian or Ubuntu machine a delegated
// Bunkhouse host, and takes it back out: `bunkhoused enroll` and
// `bunkhoused unenroll`.
//
// Enrolling follows C2, "Where trust starts", under "Enrollment": it fetches
// the bundle and verifies it from the anchor, pins the head and keeps the
// snapshot's hash, and prints the host's entry for machines/enrolled.yaml.
// Around that it sets the host up for the login path: the host's identity
// key and its age key, the key lookup's system account, the directories of
// C4, the lookup module in nsswitch.conf (C4, "Where it is listed"), the
// sshd drop-in of C3, "Host safety conditions", condition 7, classic sudo
// as the command sudo where update-alternatives chose sudo-rs, and the
// agent's systemd unit. Every change goes through system.System and
// system.Setup, is checked, and is undone by Unenroll.
//
// A bundle in a private GitHub repository (github:OWNER/REPO) is read over
// SSH with the host's own fetch key, which the repository holds as a
// read-only deploy key once an admin has accepted the host. The key cannot
// read before that, so for this source the identity is made first and the
// entry, with its fetch_key, is printed before the first fetch; enrollment
// then waits for the key to be let in, or stops with ErrNotAccepted and is
// run again.
//
// This package is linked into bunkhoused. internal/enroll is the bunkhouse
// command's side, which the fence keeps out of the agent.
package enroll
