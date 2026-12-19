package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"bunkhouse.io/internal/build/location"
)

// errReadOnly is a write to the location Bundle returns.
var errReadOnly = errors.New("github: the published bundle is read here with the person's token, and only the build job publishes")

// Bundle is the bundle file on the publishing repository's branch, read
// through the API with the person's token, not with the build job's deploy
// key.
func (h *Host) Bundle(ctx context.Context) (location.Location, error) {
	if _, err := h.WhoAmI(ctx); err != nil {
		return nil, err
	}
	return &bundleLocation{h: h}, nil
}

// bundleLocation is the location Bundle returns.
type bundleLocation struct{ h *Host }

func (l *bundleLocation) String() string {
	return fmt.Sprintf("%s on %s of %s", BundleFile, l.h.publishBranch(), l.h.full(l.h.c.PublishRepo))
}

// Read reads the file whole, as raw bytes: the API's JSON holds a file of
// at most 1 MB, and a bundle may be larger. Its token is the ETag.
func (l *bundleLocation) Read(ctx context.Context, max int64) ([]byte, location.Token, error) {
	h := l.h
	path := h.repoPath(h.c.PublishRepo) + "/contents/" + esc(BundleFile) + "?ref=" + esc(h.publishBranch())
	a, err := h.api.send(ctx, "GET", path, "application/vnd.github.raw+json", nil, max+1)
	if err != nil {
		return nil, "", err
	}
	switch {
	case a.status == http.StatusNotFound:
		return nil, "", fmt.Errorf("%s: %w", l, location.ErrNotFound)
	case a.status < 200 || a.status > 299:
		return nil, "", apiError("GET", path, a)
	case int64(len(a.body)) > max:
		return nil, "", fmt.Errorf("%s: %w", l, location.ErrTooLarge)
	}
	return a.body, location.Token(strings.Trim(a.header.Get("ETag"), `"`)), nil
}

func (l *bundleLocation) Replace(context.Context, []byte, location.Token) error { return errReadOnly }
func (l *bundleLocation) Create(context.Context, []byte) error                  { return errReadOnly }
