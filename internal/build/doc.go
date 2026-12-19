// Package build compiles a policy repo into bundle.json and publishes it, and
// owns the build command (workstream G).
//
// It is CLI-only, and internal/fence keeps it out of bunkhoused.
//
// It derives the admins record, the snapshot and the outer payload with
// internal/policy/derive, and reads the two signed files with
// internal/policy/signed, as bunkhouse sign and bunkhouse check do. The
// command wires together the packages below it:
//
//   - history: where the accepted states of the policy directory are, with a
//     backend for Git (githistory), a plain directory (dirhistory) and memory
//     (memhistory).
//   - release: the release check of C1, run on the accepted policy from the
//     builder's anchor.
//   - location: where bundle.json is published, with a backend for a file in
//     a directory (dirloc), and a branch of a GitHub repository pushed over
//     SSH with a deploy key (githubssh).
//   - bundlekey: the bundle key and its format.
//   - publish: the publishing steps of C2, first publish and recovery.
//
// Each place where a team's choice of outside service enters, the history
// and the publishing location, is a small interface with one package per
// backend, and nothing above them imports a backend but this command.
package build
