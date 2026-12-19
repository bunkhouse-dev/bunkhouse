// Package fence holds the import fences: the rules about which packages two of
// the three programs may link. The rules and the test that enforces them are in
// fence_test.go, so breaking one fails `go test ./...` and CI, with a message
// that names the import and how it is reached.
//
// There is no code to import here.
package fence
