package proxy

import (
	"net/http"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// watcher names the case of every call, and keeps what it is told.
type watcher struct {
	mu   sync.Mutex
	told []told
}

type told struct {
	run     string
	refused int
	answer  bool
}

func (w *watcher) Asked(r *http.Request) { r.Header.Set(contract.CaseHeader, "named") }

func (w *watcher) Answered(e report.Exchange, refused int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.told = append(w.told, told{e.Case, refused, e.Response != nil})
}

func TestAWatcher(t *testing.T) {
	w := &watcher{}
	d := startDepot(t, func(o *Options) { o.Watch = w })
	conn := d.dial(t, "no TLS")
	for method, want := range map[string]told{getCrate: {"named", 0, true}, "depot.v1.Depot/Load": {"named", http.StatusNotImplemented, false}} {
		in := d.message(t, getCrate, false, `{"name":"depots/north/crates/a"}`)
		err := conn.Invoke(signedIn(t.Context()), "/"+method, in, dynamicpb.NewMessage(d.spec.Method(getCrate).Output()))
		if (status.Code(err) == codes.OK) != want.answer {
			t.Errorf("%s: %v", method, err)
		}
		w.mu.Lock() // it was told before the client had the answer
		if n := len(w.told); n == 0 || w.told[n-1] != want {
			t.Errorf("%s: told %+v, want %+v", method, w.told, want)
		}
		w.mu.Unlock()
	}
	d.ends(t)
	if len(w.told) != 2 {
		t.Errorf("told %+v", w.told)
	}
}
