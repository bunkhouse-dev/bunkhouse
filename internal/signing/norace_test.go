//go:build !race

package signing_test

// raceDetector is true when the tests run with -race, which allocates for
// its own bookkeeping and so changes what a test of memory measures.
const raceDetector = false
