package httpsource_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/httpsource"
)

func TestFetch(t *testing.T) {
	var got []*http.Request
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Thu, 17 Dec 2026 09:35:00 GMT")
		io.WriteString(w, "bundle")
	}))
	defer srv.Close()
	s, err := httpsource.New(srv.URL+"/bundle.json", httpsource.Options{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Fetch(context.Background(), source.Version{})
	if err != nil || string(r.Bundle) != "bundle" || r.Version.ETag != `"v1"` || r.Version.LastModified == "" {
		t.Fatalf("%+v %v", r, err)
	}
	r2, err := s.Fetch(context.Background(), r.Version)
	if err != nil || !r2.NotModified || r2.Bundle != nil || r2.Version != r.Version {
		t.Errorf("%+v %v", r2, err)
	}
	if got[1].Header.Get("If-Modified-Since") != r.Version.LastModified {
		t.Errorf("headers %v", got[1].Header)
	}
}

func TestFetchRefuses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			http.NotFound(w, r)
		case "/big":
			w.Header().Set("Content-Length", strconv.Itoa(source.MaxBundle+1))
		case "/chunked":
			chunk := strings.Repeat("x", 1<<20)
			for i := 0; i <= source.MaxBundle>>20; i++ {
				io.WriteString(w, chunk)
			}
		case "/plain":
			http.Redirect(w, r, "http://example.invalid/bundle.json", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer srv.Close()
	for _, p := range []string{"/missing", "/big", "/chunked", "/plain", "/loop"} {
		s, err := httpsource.New(srv.URL+p, httpsource.Options{Client: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Fetch(context.Background(), source.Version{}); err == nil {
			t.Errorf("%s: fetched", p)
		}
	}
	s, _ := httpsource.New(srv.URL, httpsource.Options{Client: srv.Client(), Prepare: func(*http.Request) error { return io.EOF }})
	if _, err := s.Fetch(context.Background(), source.Version{}); err == nil {
		t.Error("a failing Prepare")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, _ = httpsource.New(srv.URL, httpsource.Options{Client: srv.Client()})
	if _, err := s.Fetch(ctx, source.Version{}); err == nil {
		t.Error("a cancelled fetch")
	}
	var nilCtx context.Context
	if _, err := s.Fetch(nilCtx, source.Version{}); err == nil {
		t.Error("a nil context")
	}
}

func TestNew(t *testing.T) {
	for _, u := range []string{"http://example.com/b", "https://", "https://user:pw@example.com/b", "://", "file:///b"} {
		if _, err := httpsource.New(u, httpsource.Options{}); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if _, err := httpsource.New("https://example.com/bundle.json", httpsource.Options{}); err != nil {
		t.Error(err)
	}
	if c := httpsource.DefaultClient(); c.Timeout != httpsource.Timeout {
		t.Errorf("timeout %v", c.Timeout)
	}
}
