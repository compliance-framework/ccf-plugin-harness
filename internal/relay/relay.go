// Package relay stands between the agent and the CCF API where each container has a clock of its own, as with Apple's
// container. These differ by up to a second at the start of a container. The API refuses evidence with a time ahead of its own
// clock, so without this the evidence of a plugin that did all right is refused when the API is behind.
//
// It runs in the container of the agent, and so it has the clock that the evidence was stamped with. That tells the two apart: a
// time that this clock has reached is right, and is sent again until the API's clock has reached it too. A time ahead of this
// clock is a mistake of whoever wrote it, and its refusal goes on as it is.
package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Behind begins the line that says that the API's clock did not come after the agent's in time. Then nobody can judge the run.
const Behind = "harness: the clock of the API is behind that of the agent"

// Waited begins the line at the end that says that the API was behind for a while. It changes nothing for the run.
const Waited = "harness: the clock of the API was behind that of the agent"

// patience is for a difference of up to a second, and for a machine that is slow.
const patience = 5 * time.Second

const (
	interval  = 50 * time.Millisecond
	maxSent   = 64 << 20 // a longer request is not kept, and so not sent again
	maxAnswer = 1 << 20
)

// refusal is what the API says of one time, for one evidence and for each of a batch. It stores nothing then.
var refusal = regexp.MustCompile(`time (\d{4}-\d\d-\d\dT[0-9:.]+(?:Z|[+-]\d\d:\d\d)) must not be in the future`)

// Start listens at an address and sends all that comes to the API at to. log gets a line for a refusal that goes on, and with stop
// one for all that the API took later.
func Start(ctx context.Context, listen, to string, log io.Writer) (stop func(), err error) {
	api, err := url.Parse(to)
	if err != nil || api.Scheme != "http" || api.Host == "" || strings.Trim(api.Path, "/") != "" {
		return nil, fmt.Errorf("the relay needs http://HOST:PORT for the API, and not %q", to)
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return nil, err
	}
	h, sum := handler(api, patience, log)
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute}
	go func() { _ = server.Serve(l) }()
	return func() { _ = server.Close(); sum() }, nil
}

// handler is the relay. sum says at the end what it had to do.
func handler(api *url.URL, patience time.Duration, log io.Writer) (h http.Handler, sum func()) {
	t := &again{next: &http.Transport{}, wall: time.Now, began: time.Now(), patience: patience, log: log} // without a proxy: that of the variables is for the plugin
	return &httputil.ReverseProxy{
		Rewrite:       func(r *httputil.ProxyRequest) { r.SetURL(api) },
		Transport:     t,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				t.say("harness: the API does not answer the agent: %v", err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}, t.sum
}

// again sends a request again that was refused for a time which is right.
type again struct {
	next     http.RoundTripper
	wall     func() time.Time
	began    time.Time
	patience time.Duration
	log      io.Writer

	mu      sync.Mutex
	taken   int // the requests that the API refused first and then took
	longest time.Duration
}

// took notes a request that the API has not refused for its time. One that it took at once needed nothing.
func (a *again) took(refusals int, waited time.Duration) {
	if refusals == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.taken, a.longest = a.taken+1, max(a.longest, waited)
}

func (a *again) sum() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.taken > 0 {
		a.say(Waited+": it refused %d requests for their time, and took them when they were sent again, after %d ms at the most", a.taken, a.longest.Milliseconds())
	}
}

func (a *again) say(format string, args ...any) {
	_, _ = io.WriteString(a.log, fmt.Sprintf(format, args...)+"\n") // one write: the agent writes there too
}

func (a *again) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || r.Body == nil || r.ContentLength > maxSent {
		return a.next.RoundTrip(r)
	}
	sent, err := io.ReadAll(io.LimitReader(r.Body, maxSent+1))
	if err != nil {
		return nil, errors.Join(err, r.Body.Close())
	}
	if len(sent) > maxSent {
		r.Body = readCloser{io.MultiReader(bytes.NewReader(sent), r.Body), r.Body}
		return a.next.RoundTrip(r)
	}
	if err := r.Body.Close(); err != nil {
		return nil, err
	}
	for first, refusals := time.Now(), 0; ; refusals++ {
		one := r.Clone(r.Context())
		one.Body, one.ContentLength, one.TransferEncoding = io.NopCloser(bytes.NewReader(sent)), int64(len(sent)), nil
		resp, err := a.next.RoundTrip(one)
		if err == nil && resp.StatusCode < 300 {
			a.took(refusals, time.Since(first))
		}
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			return resp, err
		}
		last, err := refused(resp)
		if err != nil {
			return nil, err
		}
		if last.IsZero() {
			return resp, nil
		}
		if ahead := last.Sub(a.now()); ahead > 0 {
			a.say("harness: the API refused evidence with a time that is %v ahead of the clock of the agent's own container", ahead.Round(time.Millisecond))
			return resp, nil
		}
		if time.Since(first) >= a.patience {
			a.say(Behind+" by more than %v, so it refused evidence that is right", a.patience)
			return resp, nil
		}
		_ = resp.Body.Close()
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(interval):
		}
	}
}

// now is the latest time that this clock can have shown. The engine sets the clock of a container some time after its start, and
// when that sets it back, a time from just before is ahead of it and still right.
func (a *again) now() time.Time {
	now, counted := a.wall().Round(0), a.began.Add(time.Since(a.began)).Round(0)
	if counted.After(now) {
		return counted
	}
	return now
}

// refused gives the latest time that an answer refuses, and none when it says anything else. The answer can be read again.
func refused(resp *http.Response) (last time.Time, err error) {
	text, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return last, errors.Join(err, resp.Body.Close())
	}
	resp.Body = readCloser{io.MultiReader(bytes.NewReader(text), resp.Body), resp.Body}
	for _, found := range refusal.FindAllSubmatch(text, -1) {
		if at, err := time.Parse(time.RFC3339Nano, string(found[1])); err == nil && at.After(last) {
			last = at
		}
	}
	return last, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}
