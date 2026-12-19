// Package dirsync is the sync job and `bunkhouse sync`: it mirrors the
// people and groups of the identity provider that sync.yaml names into
// people/people.yaml and people/idp-groups.yaml, by C1's "sync.yaml" and
// "What the sync job may change".
//
// The identity provider is the small interface of package idp, with one
// package per backend: google (Admin SDK Directory API) and microsoft
// (Graph v1.0), each over plain net/http. Run carries out "A run": a
// complete listing, phase one with the removals under the cap, and phase
// two with additions once the removals are published. Store is where the
// policy lives for the job: a Git working copy that it commits to and
// pushes. The username function runs in a child process (ProcessNamer,
// ChildMain).
//
// It is CLI-only. It holds the directory credentials, and internal/fence
// keeps it and its backends out of bunkhoused.
//
// It is not named sync, so that its files can use the standard library's sync
// without renaming an import.
package dirsync
