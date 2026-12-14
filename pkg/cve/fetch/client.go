package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Timeout bounds a whole fetch: every file of the source, the connections
// and the answers' reads included.
const Timeout = 60 * time.Second

// maxRedirects is the most redirects followed for one file, each on the
// request's own host and HTTPS. None was seen on 2026-12-13.
const maxRedirects = 3

// Errors of the request, testable with errors.Is.
var (
	// ErrNotAllowed is a URL that is not HTTPS to a host of the list, or
	// carries a port, a user, a query or a fragment: refused before any
	// request.
	ErrNotAllowed = errors.New("fetch: not an allowed URL")
	// errRedirect refuses a redirect off the request's host, or to a URL
	// allowed refuses.
	errRedirect = errors.New("fetch: redirected off the host or to a URL not allowed")
)

// Transport is the transport of the fetch, as pkg/version/github's: Go's
// default proxy from the environment, TLS 1.2 or later, and nothing kept
// open. It asks for no compression, so that the caps and validators are
// those of the file as the vendor serves it.
func Transport() http.RoundTripper {
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: Timeout,
		DisableKeepAlives:   true,
		DisableCompression:  true,
	}
}

// allowed checks raw: HTTPS, a host of the list as is (no port), and no
// user, query or fragment.
func allowed(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !allowedURL(u) {
		return nil, ErrNotAllowed
	}
	return u, nil
}

// allowedURL is allowed's check of a parsed URL.
func allowedURL(u *url.URL) bool {
	return u.Scheme == "https" && hosts[u.Host] && u.User == nil && u.Opaque == "" &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == ""
}

// client is the http.Client of one fetch: no cookie jar, and a redirect
// followed only to a URL allowed takes, on the request's own host.
func client(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects || !allowedURL(next.URL) || next.URL.Host != via[0].URL.Host {
				return errRedirect
			}
			return nil
		},
	}
}

// outcome is how one request ended.
type outcome uint8

const (
	gotFile     outcome = iota + 1 // 200: answer.body is the file
	notModified                    // 304 to a conditional request
	failed                         // answer.reason says why
)

// answer is one request's result.
type answer struct {
	outcome outcome
	body    []byte
	// etag and lastModified are the answer's validators where they are
	// well formed, else "".
	etag, lastModified string
	reason             Reason
}

// validators are the conditional headers of a request: where cached, the
// file's ETag and Last-Modified.
type validators struct{ etag, lastModified string }

// get asks raw for its file, up to limit bytes, sending the validators that
// are set. It sends a User-Agent, the validators and nothing else: no
// cookie, no query, no body. A URL allowed refuses is ErrNotAllowed, and no
// request is made.
func get(ctx context.Context, c *http.Client, userAgent, raw string, limit int64, v validators) (answer, error) {
	u, err := allowed(raw)
	if err != nil {
		return answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return answer{}, ErrNotAllowed
	}
	req.Header.Set("User-Agent", userAgent)
	if v.etag != "" {
		req.Header.Set("If-None-Match", v.etag)
	}
	if v.lastModified != "" {
		req.Header.Set("If-Modified-Since", v.lastModified)
	}
	resp, err := c.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return answer{outcome: failed, reason: Redirected}, nil
		}
		return answer{outcome: failed, reason: NoAnswer}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotModified && (v.etag != "" || v.lastModified != ""):
		return answer{outcome: notModified}, nil
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusGone:
		return answer{outcome: failed, reason: NotServed}, nil
	case resp.StatusCode != http.StatusOK:
		return answer{outcome: failed, reason: BadStatus}, nil
	case resp.ContentLength > limit:
		return answer{outcome: failed, reason: TooLarge}, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return answer{outcome: failed, reason: NoAnswer}, nil
	case int64(len(body)) > limit:
		return answer{outcome: failed, reason: TooLarge}, nil
	}
	a := answer{outcome: gotFile, body: body}
	if etag := resp.Header.Get("ETag"); validHeader(etag) {
		a.etag = etag
	}
	if lm := resp.Header.Get("Last-Modified"); validHeader(lm) {
		if _, err := http.ParseTime(lm); err == nil {
			a.lastModified = lm
		}
	}
	return a, nil
}

// maxHeader is the longest validator kept.
const maxHeader = 256

// validHeader reports whether v is a validator to keep and send back: 1 to
// maxHeader printable ASCII bytes.
func validHeader(v string) bool {
	if v == "" || len(v) > maxHeader {
		return false
	}
	return strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r > 0x7e }) < 0
}
