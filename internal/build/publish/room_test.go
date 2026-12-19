package publish

import (
	"testing"

	"bunkhouse.io/internal/signing"
)

// M4 of the review of 2026-12-17: the room left for lineage's values is the
// limit less the values of the payload around an empty lineage, whose "[]"
// is one of them.
func TestReviewSigningM4(t *testing.T) {
	payload := []byte(`{"lineage":[],"serial":3,"tags":[{"name":"gpu"},{"name":"dev"}]}`)
	room, err := lineageValueRoom(payload)
	if want := signing.MaxValues - 8 + 1; err != nil || room != want {
		t.Errorf("room %d, %v; want %d", room, err, want)
	}
	if _, err := lineageValueRoom([]byte(`[]`)); err == nil {
		t.Error("a payload that is not an object")
	}
}
