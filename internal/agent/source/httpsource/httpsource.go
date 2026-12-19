// Package httpsource is the bundle source that fetches over HTTPS. It asks
// the server whether the bundle changed since the last fetch, with
// If-None-Match and If-Modified-Since, so that an unchanged bundle costs one
// short answer.
package httpsource

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"bunkhouse.io/internal/agent/source"
)

// The time limits of a fetch.
const (
	// Timeout bounds a whole fetch, the body included.
	Timeout = 2 * time.Minute

	dialTimeout   = 30 * time.Second
	tlsTimeout    = 30 * time.Second
	headerTimeout = time.Minute
	maxRedirects  = 5
)

// Options change how a Source fetches.
type Options struct {
	// Client is the HTTP client. Nil means a client with the time limits
	// above and the system's roots of trust. A test passes the client of
	// its TLS server.
	Client *http.Client

	// Prepare, when set, is called on each request before it is sent, to
	// add what a variant needs, such as a token. Its error ends the fetch.
	Prepare func(*http.Request) error
}

// Source fetches the bundle from one HTTPS URL.
type Source struct {
	url     string
	client  *http.Client
	prepare func(*http.Request) error
}

var _ source.Source = (*Source)(nil)

// New returns a source for rawURL, which must be an https URL with a host.
func New(rawURL string, opts Options) (*Source, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("httpsource: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("httpsource: %q is not an https URL", rawURL)
	}
	if u.User != nil {
		return nil, errors.New("httpsource: the URL holds credentials; put a token in a file instead")
	}
	client := opts.Client
	if client == nil {
		client = DefaultClient()
	} else {
		c := *client
		client = &c
	}
	if client.Timeout == 0 {
		client.Timeout = Timeout
	}
	client.CheckRedirect = checkRedirect
	return &Source{url: u.String(), client: client, prepare: opts.Prepare}, nil
}

// DefaultClient returns a client with the time limits of this package.
func DefaultClient() *http.Client {
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
			TLSHandshakeTimeout:   tlsTimeout,
			ResponseHeaderTimeout: headerTimeout,
			ForceAttemptHTTP2:     true,
		},
	}
}

// checkRedirect follows at most a few redirects, and only to https URLs.
// net/http drops an Authorization header on a redirect to another host.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("httpsource: too many redirects")
	}
	if req.URL.Scheme != "https" {
		return errors.New("httpsource: a redirect to a URL that is not https")
	}
	return nil
}

// Fetch asks for the bundle. A 304 answer is NotModified; a 200 answer is
// the bundle, read up to source.MaxBundle; any other answer is an error that
// names its status.
func (s *Source) Fetch(ctx context.Context, since source.Version) (source.Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return source.Result{}, err
	}
	if since.ETag != "" {
		req.Header.Set("If-None-Match", since.ETag)
	}
	if since.LastModified != "" {
		req.Header.Set("If-Modified-Since", since.LastModified)
	}
	if s.prepare != nil {
		if err := s.prepare(req); err != nil {
			return source.Result{}, err
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return source.Result{}, fmt.Errorf("httpsource: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return source.Result{NotModified: true, Version: since}, nil
	case http.StatusOK:
	default:
		return source.Result{}, fmt.Errorf("httpsource: %s answered %s", s.url, resp.Status)
	}
	if resp.ContentLength > source.MaxBundle {
		return source.Result{}, fmt.Errorf("httpsource: the bundle is larger than %d bytes", source.MaxBundle)
	}
	b, err := source.ReadLimited(resp.Body)
	if err != nil {
		return source.Result{}, fmt.Errorf("httpsource: %w", err)
	}
	return source.Result{
		Bundle:  b,
		Version: source.Version{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")},
	}, nil
}
