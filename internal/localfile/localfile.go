// Package localfile keeps the files that the bunkhouse command writes on
// the admin's own computer: keys, the anchor and its memory, settings and
// the private file of a secret's value. Each of them is readable and
// writable by its owner alone, and each is checked for that before a key is
// read from it.
//
// On Unix "its owner alone" is a mode: directories 0700, files 0600. On
// Windows it is an access control list that grants the current user, SYSTEM
// and the Administrators group, and nobody else, and that inherits nothing
// from the directory above.
//
// It also holds the file lock and the open that does not follow a symbolic
// link, which Unix and Windows spell differently.
package localfile
