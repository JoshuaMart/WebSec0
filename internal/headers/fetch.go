package headers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/JoshuaMart/websec0/internal/safehttp"
	"github.com/JoshuaMart/websec0/internal/scan"
)

// fetchTimeout is the per-request budget for the header probe.
const fetchTimeout = 10 * time.Second

// fetchBodyCap is the maximum body size we read before aborting. The header
// probe does not need the body — we cap aggressively to limit exposure.
const fetchBodyCap = 64 * 1024

// Options controls header-probe redirects. Zero values disable redirects.
type Options struct {
	FollowRedirects bool
	MaxRedirects    int
}

// Redirect describes an off-host redirect and its remaining hop budget.
type Redirect struct {
	Location  string
	Remaining int
}

// Response is the final response of a header probe: the one that gets graded.
type Response struct {
	StatusCode int
	Header     http.Header
	// OffHostRedirect reports whether this response redirects to another host.
	// It is also set when redirects are disabled and Redirect is nil.
	OffHostRedirect bool
	// Redirect is set when the probe stopped at an off-host redirect that the
	// orchestrator may follow on a www sibling.
	Redirect *Redirect
}

// Fetch requests "/" on target and returns the final response, which is the
// 3xx itself when it redirects to another host.
func Fetch(ctx context.Context, target *safehttp.Target, opts Options) (*Response, error) {
	client := safehttp.NewClient(safehttp.ClientOpts{
		Target:          target,
		FollowRedirects: opts.FollowRedirects,
		MaxRedirects:    opts.MaxRedirects,
		MaxBodyBytes:    fetchBodyCap,
		Timeout:         fetchTimeout,
	})
	defer client.CloseIdleConnections()
	remaining := opts.MaxRedirects
	check := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		remaining = opts.MaxRedirects - len(via)
		return check(req, via)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL("/"), http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	var redirect *Redirect
	if err != nil {
		if resp == nil || !errors.Is(err, safehttp.ErrOffHostRedirect) {
			return nil, err
		}
		redirect = &Redirect{Location: resp.Header.Get("Location"), Remaining: remaining}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return &Response{
		StatusCode:      resp.StatusCode,
		Header:          resp.Header,
		OffHostRedirect: redirectsOffHost(resp, target),
		Redirect:        redirect,
	}, nil
}

// redirectsOffHost applies the same host comparison as safehttp.AllowRedirect,
// so the answer does not depend on whether redirects are followed.
func redirectsOffHost(resp *http.Response, target *safehttp.Target) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return false
	}
	location, err := resp.Location()
	return err == nil && !strings.EqualFold(location.Hostname(), target.Host)
}

// Probe runs the full headers probe against target. The returned report's
// Grade and Score fields are left zero — the scoring engine fills them
// later in the pipeline. The second return mirrors Response.Redirect.
func Probe(ctx context.Context, target *safehttp.Target, opts Options) (*scan.HeadersReport, *Redirect, error) {
	resp, err := Fetch(ctx, target, opts)
	if err != nil {
		return nil, nil, err
	}
	return &scan.HeadersReport{
		StatusCode:      resp.StatusCode,
		OffHostRedirect: resp.OffHostRedirect,
		Core:            EvaluateCore(resp.Header),
		Additional:      EvaluateAdditional(resp.Header),
	}, resp.Redirect, nil
}
