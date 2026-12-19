// Package dotfiles is what bunkhouse dotfiles works with, away from its
// command line: the team baseline in dotfiles/, each person's own files in
// people/dotfiles/<username>/, an admin account's in
// people/admin-dotfiles/<username>/, and how the files in a home compare
// with them. Its commands are in internal/setup.
//
// It is CLI-only: internal/fence keeps it out of bunkhoused.
package dotfiles
