package specs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

// web answers from a map, so that no test needs the network.
type web map[string]string

func (w web) RoundTrip(req *http.Request) (*http.Response, error) {
	text, ok := w[req.URL.String()]
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: req, Body: io.NopCloser(strings.NewReader(text))}
	if !ok {
		resp.StatusCode = http.StatusNotFound
	}
	if to, redirect := strings.CutPrefix(text, "-> "); redirect {
		resp.StatusCode, resp.Header = http.StatusFound, http.Header{"Location": {to}}
	}
	return resp, nil
}

const oldCommit = "1111111111111111111111111111111111111111"

func TestDownload(t *testing.T) {
	d := &Downloader{Transport: web{
		"https://example.com/a":    "content",
		"https://example.com/to-a": "-> https://example.com/a",
		"https://example.com/down": "-> http://example.com/a",
		"https://example.com/loop": "-> https://example.com/loop",
		"http://example.com/a":     "content",
	}}
	for address, want := range map[string]string{
		"https://example.com/a":     "",
		"https://example.com/to-a":  "",
		"https://example.com/none":  "https://example.com/none: the server answered 404",
		"https://example.com/down":  "https://example.com/down: only https is followed",
		"https://example.com/loop":  "https://example.com/loop: too many redirects",
		"http://example.com/a":      "http://example.com/a: only https is followed",
		"file:///etc/hosts":         "file:///etc/hosts: only https is followed",
		"https://example.com/%zz":   "the address: is not an address",
		"plugins/plugin-x/docs/a.y": "only https is followed",
	} {
		got, err := d.Get(context.Background(), address)
		if err == nil {
			if string(got) != "content" || want != "" {
				t.Errorf("%s: %q, want the error %q", address, got, want)
			}
			continue
		}
		if _, ok := errors.AsType[*UnreachableError](err); ok == strings.Contains(address, "%zz") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", address, err, want)
		}
	}
}

func TestDownloadShowsNoCredential(t *testing.T) {
	const secret = "hunter2"
	asked := 0
	d := &Downloader{Transport: roundTripper(func(*http.Request) (*http.Response, error) { asked++; return nil, errors.New("connection refused") })}
	for _, address := range []string{"https://bob:" + secret + "@example.com/x", "https://example.com/x?token=" + secret, "https://example.com/x?version=" + secret} {
		if _, err := d.Get(context.Background(), address); err == nil || strings.Contains(err.Error(), secret) || !strings.HasPrefix(err.Error(), "https://example.com/x") {
			t.Errorf("%s: %v", address, err)
		}
	}
	_, err := d.Get(context.Background(), "https://bob@example.com/x")
	if _, unreachable := errors.AsType[*UnreachableError](err); err == nil || unreachable {
		t.Errorf("an address that is refused is not out of reach: %v", err)
	}
	if asked != 1 {
		t.Errorf("%d requests were made, want only the one without a credential", asked)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDownloadLimits(t *testing.T) {
	const address = "https://example.com/a"
	for size, ok := range map[int64]bool{7: true, 6: false} {
		d := &Downloader{Transport: web{address: "content"}, MaxBytes: size}
		if _, err := d.Get(context.Background(), address); (err == nil) != ok || err != nil && !strings.Contains(err.Error(), "is larger than 6 bytes") {
			t.Errorf("a limit of %d bytes gives %v", size, err)
		}
	}
	d := &Downloader{Timeout: 20 * time.Millisecond, Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(10 * time.Second):
			return nil, errors.New("the limit on time was not kept")
		}
	})}
	if _, err := d.Get(context.Background(), address); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a server that does not answer gives %v", err)
	}
}

func TestGitHubAddresses(t *testing.T) {
	const c = oldCommit
	for address, want := range map[string][2]string{ // revision, upstream
		"https://raw.githubusercontent.com/o/r/" + c + "/a/b.json":       {c, "https://raw.githubusercontent.com/o/r/HEAD/a/b.json"},
		"https://raw.githubusercontent.com/o/r/main/a/b.json":            {"", "https://raw.githubusercontent.com/o/r/HEAD/a/b.json"},
		"https://raw.githubusercontent.com/o/r/refs/heads/main/a/b.json": {"", "https://raw.githubusercontent.com/o/r/HEAD/a/b.json"},
		"https://raw.githubusercontent.com/o/r":                          {"", "https://raw.githubusercontent.com/o/r"},
		"https://raw.githubusercontent.com/o/r/refs/heads/main":          {"", "https://raw.githubusercontent.com/o/r/refs/heads/main"},
		"https://example.com/o/r/" + c + "/a.json":                       {"", "https://example.com/o/r/" + c + "/a.json"},
		"https://raw.githubusercontent.com.example.com/o/r/" + c + "/a":  {"", "https://raw.githubusercontent.com.example.com/o/r/" + c + "/a"},
	} {
		if got := [2]string{revisionOf(address), upstreamOf(address)}; got != want {
			t.Errorf("%s: got %v, want %v", address, got, want)
		}
	}
}
