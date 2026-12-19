// Package httprelease is a release.Source at a plain address: each file is
// at the address, a slash and its name, and needs no login. That is
// packaging/release/base-url once the repository is public, or
// BUNKHOUSE_RELEASE_URL.
package httprelease

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Source fetches from Base with Client, or http.DefaultClient when nil.
type Source struct {
	Base   string
	Client *http.Client
}

// Fetch returns the file name, at most max bytes of it.
func (s Source) Fetch(ctx context.Context, name string, max int64) ([]byte, error) {
	url := strings.TrimSuffix(s.Base, "/") + "/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bunkhouse")
	client := s.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("downloading %s: larger than %d bytes", url, max)
	}
	return data, nil
}

func (s Source) String() string { return s.Base }
