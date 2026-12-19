// Package githubrelease is a release.Source on GitHub's API, with the
// person's own token: the way to Bunkhouse's releases while its repository
// is private. It finds the release, by tag or the latest, then each file
// among its assets by name, and downloads the asset.
package githubrelease

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// Source is one release of Repo, OWNER/NAME: the one tagged Tag, or the
// latest when Tag is "". API is GitHub's API, https://api.github.com when
// empty; Client is http.DefaultClient when nil. No message or error holds
// the token.
type Source struct {
	API, Repo, Tag, Token string
	Client                *http.Client

	once   sync.Once
	assets map[string]string // name: the asset's API address
	err    error
}

// maxRelease is the most read of the release's description.
const maxRelease = 4 << 20

// Fetch returns the file name, at most max bytes of it.
func (s *Source) Fetch(ctx context.Context, name string, max int64) ([]byte, error) {
	s.once.Do(func() { s.assets, s.err = s.find(ctx) })
	if s.err != nil {
		return nil, s.err
	}
	asset, ok := s.assets[name]
	if !ok {
		return nil, fmt.Errorf("%s has no file %s", s, name)
	}
	data, err := s.get(ctx, asset, "application/octet-stream", max)
	if err != nil {
		return nil, fmt.Errorf("downloading %s from %s: %w", name, s, err)
	}
	return data, nil
}

func (s *Source) String() string {
	if s.Tag == "" {
		return "the latest release of " + s.Repo
	}
	return "the release " + s.Tag + " of " + s.Repo
}

// find reads the release's assets.
func (s *Source) find(ctx context.Context) (map[string]string, error) {
	api := strings.TrimSuffix(s.API, "/")
	if api == "" {
		api = "https://api.github.com"
	}
	path := api + "/repos/" + s.Repo + "/releases/latest"
	if s.Tag != "" {
		path = api + "/repos/" + s.Repo + "/releases/tags/" + url.PathEscape(s.Tag)
	}
	body, err := s.get(ctx, path, "application/vnd.github+json", maxRelease)
	if err != nil {
		return nil, fmt.Errorf("finding %s: %w; check that your GitHub login can read %s", s, err, s.Repo)
	}
	var r struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("finding %s: %w", s, err)
	}
	assets := map[string]string{}
	for _, a := range r.Assets {
		// The asset is downloaded with the token, so only from the API.
		if strings.HasPrefix(a.URL, api+"/") {
			assets[a.Name] = a.URL
		}
	}
	return assets, nil
}

// get sends one GET with the token and returns at most max bytes of a 200
// answer. The client follows GitHub's redirect to the file's storage, and
// does not send the token there.
func (s *Source) get(ctx context.Context, address, accept string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "bunkhouse")
	client := s.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return data, nil
}
