package githubrelease_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"bunkhouse.io/internal/release/githubrelease"
)

// api is GitHub's API for one release, v1.0.0, which is the latest. Asset
// 2 is downloaded through a redirect to another host, as GitHub sends it
// to its storage, which must not get the token.
func api(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var finds atomic.Int32
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("the storage got the token")
		}
		fmt.Fprint(w, "the package")
	}))
	t.Cleanup(storage.Close)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "no", http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/repos/o/r/releases/latest", "/repos/o/r/releases/tags/v1.0.0":
			finds.Add(1)
			fmt.Fprintf(w, `{"tag_name": "v1.0.0", "assets": [
				{"url": "%[1]s/repos/o/r/releases/assets/1", "name": "SHA256SUMS", "uploader": {"url": "x"}},
				{"url": "%[1]s/repos/o/r/releases/assets/2", "name": "bunkhouse-amd64.deb"},
				{"url": "https://elsewhere.example/3", "name": "elsewhere"}]}`, srv.URL)
		case "/repos/o/r/releases/assets/1":
			if r.Header.Get("Accept") != "application/octet-stream" {
				t.Errorf("Accept: %q", r.Header.Get("Accept"))
			}
			fmt.Fprint(w, "the sums")
		case "/repos/o/r/releases/assets/2":
			// Another host, as GitHub's storage is.
			http.Redirect(w, r, strings.Replace(storage.URL, "127.0.0.1", "localhost", 1)+"/file", http.StatusFound)
		default:
			http.Error(w, "no", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &finds
}

func TestFetch(t *testing.T) {
	srv, finds := api(t)
	for _, tag := range []string{"", "v1.0.0"} {
		finds.Store(0)
		s := &githubrelease.Source{API: srv.URL, Repo: "o/r", Tag: tag, Token: "secret", Client: srv.Client()}
		ctx := context.Background()
		if b, err := s.Fetch(ctx, "SHA256SUMS", 100); err != nil || string(b) != "the sums" {
			t.Fatalf("%q: %q, %v", tag, b, err)
		}
		if b, err := s.Fetch(ctx, "bunkhouse-amd64.deb", 100); err != nil || string(b) != "the package" {
			t.Fatalf("%q: %q, %v", tag, b, err)
		}
		if _, err := s.Fetch(ctx, "bunkhouse-amd64.deb", 5); err == nil || !strings.Contains(err.Error(), "larger") {
			t.Errorf("over the limit: %v", err)
		}
		// An asset whose address is not the API's is not fetched with the
		// token.
		if _, err := s.Fetch(ctx, "elsewhere", 100); err == nil || !strings.Contains(err.Error(), "has no file elsewhere") {
			t.Errorf("elsewhere: %v", err)
		}
		if finds.Load() != 1 {
			t.Errorf("the release was looked up %d times", finds.Load())
		}
	}
	s := &githubrelease.Source{API: srv.URL, Repo: "o/r", Tag: "v9.9.9", Token: "secret", Client: srv.Client()}
	if _, err := s.Fetch(context.Background(), "SHA256SUMS", 100); err == nil || !strings.Contains(err.Error(), "can read o/r") || strings.Contains(err.Error(), "secret") {
		t.Errorf("no such release: %v", err)
	}
}
