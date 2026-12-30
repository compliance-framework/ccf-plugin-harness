package relay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

type evidence struct{ Start, End time.Time }

// api refuses what is ahead of its clock as the CCF API does. ahead is how far its clock is before that of this process.
type api struct {
	ahead  time.Duration
	calls  atomic.Int32
	stored atomic.Int32
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.calls.Add(1)
	now := time.Now().Add(a.ahead)
	body, _ := io.ReadAll(r.Body)
	refuse := func(errors map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": errors})
	}
	late := func(e evidence) string {
		for _, t := range []time.Time{e.Start, e.End} {
			if t.UTC().After(now) {
				return fmt.Sprintf("time %s must not be in the future", t.Format(time.RFC3339Nano))
			}
		}
		return ""
	}
	switch r.URL.Path {
	case "/api/evidence":
		var one evidence
		if err := json.Unmarshal(body, &one); err != nil {
			refuse(map[string]any{"body": "it is no evidence"})
			return
		}
		if text := late(one); text != "" {
			refuse(map[string]any{"body": text})
			return
		}
		a.stored.Add(1)
		w.WriteHeader(http.StatusCreated)
	case "/api/evidence/batches":
		var all struct{ Evidence []evidence }
		_ = json.Unmarshal(body, &all)
		wrong := map[string]any{}
		for i, one := range all.Evidence {
			if text := late(one); text != "" {
				wrong[fmt.Sprintf("evidence[%d]", i)] = text
			}
		}
		if len(wrong) > 0 {
			refuse(wrong)
			return
		}
		a.stored.Add(int32(len(all.Evidence))) //nolint:gosec // two of them
		w.WriteHeader(http.StatusAccepted)
	default:
		_, _ = fmt.Fprintf(w, "%s %s %s %s", r.Method, r.URL, r.Header.Get("Authorization"), body)
	}
}

type log struct {
	sync.Mutex
	bytes.Buffer
}

func (l *log) Write(b []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	return l.Buffer.Write(b)
}

func (l *log) said() string {
	l.Lock()
	defer l.Unlock()
	return l.String()
}

func relayTo(t *testing.T, a *api, patience time.Duration) (address string, said *log, sum func()) {
	t.Helper()
	behind := httptest.NewServer(a)
	t.Cleanup(behind.Close)
	to, err := url.Parse(behind.URL)
	if err != nil {
		t.Fatal(err)
	}
	said = &log{}
	h, sum := handler(to, patience, said)
	relay := httptest.NewServer(h)
	t.Cleanup(relay.Close)
	return relay.URL, said, sum
}

func post(t *testing.T, address string, body any) (int, string) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(address, "application/json", bytes.NewReader(data)) //nolint:gosec,noctx // a server of this test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(text)
}

// The differences are those of real containers, in both directions. Evidence with the time of the agent's clock is always
// stored, once, and nothing waits when the API is not behind.
func TestClocksThatDiffer(t *testing.T) {
	t.Parallel()
	for _, ms := range []int{0, 4, 7, 34, 37, 115, 160, 282, 408, 611, 1000} {
		for _, ahead := range []time.Duration{time.Duration(ms) * time.Millisecond, -time.Duration(ms) * time.Millisecond} {
			t.Run(ahead.String(), func(t *testing.T) {
				t.Parallel()
				a := &api{ahead: ahead}
				address, said, sum := relayTo(t, a, patience)
				for n, c := range []struct {
					path   string
					body   func(now time.Time) any
					status int
				}{
					{"/api/evidence", func(now time.Time) any { return evidence{now.Add(-time.Second), now} }, http.StatusCreated},
					{"/api/evidence/batches", func(now time.Time) any {
						return map[string]any{"evidence": []evidence{{now, now}, {now.Add(-time.Hour), now}}}
					}, http.StatusAccepted},
				} {
					calls, begin := a.calls.Load(), time.Now()
					if status, text := post(t, address+c.path, c.body(time.Now())); status != c.status {
						t.Errorf("%s: %d %s", c.path, status, text)
					}
					if took := time.Since(begin); ahead < 0 && took < -ahead-interval {
						t.Errorf("%s: it took %v only, so the API was not behind", c.path, took)
					}
					if made := a.calls.Load() - calls; ahead >= 0 && made != 1 {
						t.Errorf("%s: %d calls", c.path, made)
					}
					if stored := a.stored.Load(); stored != int32(1+2*n) { //nolint:gosec // 1 or 3
						t.Errorf("%s: %d are stored", c.path, stored)
					}
				}
				if text := said.said(); text != "" {
					t.Errorf("it said %s", text)
				}
				sum()
				var taken, longest int
				_, err := fmt.Sscanf(said.said(), Waited+": it refused %d requests for their time, and took them when they were sent again, after %d ms at the most\n", &taken, &longest)
				if ahead >= 0 {
					if text := said.said(); text != "" {
						t.Errorf("nothing was refused, and at the end it said %s", text)
					}
				} else if ms >= 100 && (err != nil || taken != 2 || longest < ms-50) { // a small difference can be over when the call comes
					t.Errorf("at the end it said %q, %v", said.said(), err)
				}
			})
		}
	}
}

// A plugin that stamps its evidence ahead of its own clock is refused at once, however the API's clock is.
func TestATimeInTheFuture(t *testing.T) {
	t.Parallel()
	for _, ahead := range []time.Duration{0, 611 * time.Millisecond, -611 * time.Millisecond} {
		a := &api{ahead: ahead}
		address, said, sum := relayTo(t, a, patience)
		at := time.Now().Add(time.Hour)
		status, text := post(t, address+"/api/evidence", evidence{time.Now().Add(-time.Hour), at})
		if status != http.StatusBadRequest || !strings.Contains(text, "must not be in the future") {
			t.Errorf("%v: %d %s", ahead, status, text)
		}
		if a.calls.Load() != 1 || a.stored.Load() != 0 {
			t.Errorf("%v: %d calls", ahead, a.calls.Load())
		}
		sum()
		if line := said.said(); strings.Contains(line, Waited) || !strings.Contains(line, "ahead of the clock of the agent's own container") || strings.Contains(line, Behind) || strings.Contains(line, at.Format("15:04:05")) {
			t.Errorf("%v: it said %q", ahead, line)
		}
	}
}

// When the API does not come after in time its refusal goes on, and the log has the line that keeps the run from being judged.
func TestAnAPIThatStaysBehind(t *testing.T) {
	t.Parallel()
	address, said, sum := relayTo(t, &api{ahead: -time.Hour}, 200*time.Millisecond)
	if status, text := post(t, address+"/api/evidence", evidence{time.Now(), time.Now()}); status != http.StatusBadRequest || !strings.Contains(text, "must not be in the future") {
		t.Errorf("%d %s", status, text)
	}
	sum()
	if line := said.said(); !strings.HasPrefix(line, Behind+" by more than 200ms") || strings.Contains(line, Waited) {
		t.Errorf("it said %q", line)
	}
}

// The engine can set the clock back between the stamp and the refusal.
func TestAClockThatWasSetBack(t *testing.T) {
	t.Parallel()
	stamped := time.Now().Add(time.Second)
	set := &again{began: time.Now().Add(-time.Second), wall: func() time.Time { return time.Now().Add(-600 * time.Millisecond) }}
	if ahead := stamped.Add(-time.Second).Round(0).Sub(set.now()); ahead > 0 {
		t.Errorf("a time from before is %v ahead", ahead)
	}
	if ahead := stamped.Round(0).Sub(set.now()); ahead < 900*time.Millisecond {
		t.Errorf("a time that never was is only %v ahead", ahead)
	}
	on := &again{began: time.Now(), wall: func() time.Time { return time.Now().Add(600 * time.Millisecond) }}
	if ahead := time.Now().Add(500 * time.Millisecond).Round(0).Sub(on.now()); ahead > 0 {
		t.Errorf("the clock was set on, and a time from after it is %v ahead", ahead)
	}
}

// All else goes through as it is.
func TestWhatIsNoEvidence(t *testing.T) {
	t.Parallel()
	a := &api{ahead: -time.Hour}
	address, said, _ := relayTo(t, a, patience)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, address+"/api/agent?x=a%2Fb", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer made-up")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if text, err := io.ReadAll(resp.Body); err != nil || string(text) != "PUT /api/agent?x=a%2Fb Bearer made-up body" {
		t.Errorf("%s, %v", text, err)
	}
	if status, text := post(t, address+"/api/evidence", "none"); status != http.StatusBadRequest || !strings.Contains(text, "it is no evidence") || a.calls.Load() != 2 {
		t.Errorf("another refusal: %d %s, %d calls", status, text, a.calls.Load())
	}
	if text := said.said(); text != "" {
		t.Errorf("it said %s", text)
	}
}

func TestStart(t *testing.T) {
	t.Parallel()
	behind := httptest.NewServer(&api{})
	defer behind.Close()
	for _, to := range []string{"", "127.0.0.1:1", "https://127.0.0.1:1", "http://127.0.0.1:1/api"} {
		if _, err := Start(t.Context(), "127.0.0.1:0", to, io.Discard); err == nil {
			t.Errorf("%q is taken", to)
		}
	}
	stop, err := Start(t.Context(), "127.0.0.1:0", behind.URL, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	stop()
}
