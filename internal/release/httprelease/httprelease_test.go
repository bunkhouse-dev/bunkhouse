package httprelease_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bunkhouse.io/internal/release/httprelease"
)

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dl/SHA256SUMS" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "the sums")
	}))
	defer srv.Close()
	s := httprelease.Source{Base: srv.URL + "/dl/", Client: srv.Client()}
	if b, err := s.Fetch(context.Background(), "SHA256SUMS", 100); err != nil || string(b) != "the sums" {
		t.Fatalf("%q, %v", b, err)
	}
	if _, err := s.Fetch(context.Background(), "SHA256SUMS", 3); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("over the limit: %v", err)
	}
	if _, err := s.Fetch(context.Background(), "nothing", 100); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("missing: %v", err)
	}
}
