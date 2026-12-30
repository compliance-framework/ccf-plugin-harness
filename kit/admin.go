package kit

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// serviceName is the emulator's name on the network of the end-to-end stack.
const serviceName = "emulator"

// admin serves /_emu/. It has no authentication: it holds invented data only, and it is for programs on
// this machine or on the stack's own network. A web page that a browser has open is neither: its Host header
// shows a name that leads here, and its Origin header a page of another site.
func (s *Server) admin() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, h func(body []byte, r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
			if err != nil {
				adminError(w, http.StatusRequestEntityTooLarge, errors.New("the body is too large"))
				return
			}
			v, err := h(body, r)
			switch {
			case err != nil:
				adminError(w, http.StatusUnprocessableEntity, err)
			case v == nil:
				w.WriteHeader(http.StatusNoContent)
			default:
				writeJSON(w, http.StatusOK, v)
			}
		})
	}
	handle("GET "+contract.InfoPath, s.adminInfo)
	handle("POST /_emu/reset", s.adminReset)
	handle("POST /_emu/seed", s.adminSeed)
	handle("GET /_emu/state", s.adminState)
	handle("PUT "+contract.FaultsPath, s.adminFaults)
	handle("GET "+contract.FaultsPath, s.adminPlanted)
	handle("POST /_emu/clock", s.adminClock)
	mux.HandleFunc("/_emu/", func(w http.ResponseWriter, r *http.Request) {
		adminError(w, http.StatusNotFound, errors.New("the admin API has no "+r.Method+" at this path"))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !local(r.Host) || !ownPage(r.Header) {
			adminError(w, http.StatusForbidden, errors.New("the admin API answers on this machine only"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// ownPage tells whether a request comes from no web page, or from one of this machine. A browser says where a
// page is from, and other programs do not.
func ownPage(h http.Header) bool {
	if h.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	origin := h.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && local(u.Host)
}

func local(host string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	ip, err := netip.ParseAddr(name)
	return name == "localhost" || name == serviceName || err == nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := contract.JSON(v)
	if err != nil {
		status, data = http.StatusInternalServerError, []byte(`{"error": "the answer has no JSON form"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// adminError gives the first thing that is wrong, and where.
func adminError(w http.ResponseWriter, status int, err error) {
	out := map[string]string{"error": err.Error()}
	if e, ok := errors.AsType[*InvalidObjectError](err); ok {
		out = map[string]string{"error": e.Rule, "at": e.At}
	} else if e, ok := errors.AsType[*contract.InvalidError](err); ok {
		out = map[string]string{"error": e.Problems[0].Message, "at": e.Problems[0].At}
	}
	if out["at"] == "" {
		delete(out, "at")
	}
	writeJSON(w, status, out)
}

// document names a body for the loaders, which tell JSON from YAML by the name.
func document(name string, body []byte) string {
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		return name + ".json"
	}
	return name + ".yaml"
}

func (s *Server) adminInfo([]byte, *http.Request) (any, error) {
	handlers, missing := s.missing()
	return contract.Info{
		Contract: contract.Version, Kit: kitVersion(), Plugin: s.world.folder.Scope.Plugin,
		ScopeSHA256: s.world.folder.ScopeSHA256, LockSHA256: s.world.folder.LockSHA256,
		Handlers: handlers, Missing: missing, Instance: s.issuer.Creds().Instance,
	}, nil
}

// kitVersion is the version of the harness module that the emulator was built with.
func kitVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Path == harness && info.Main.Version != "" {
			return info.Main.Version
		}
		for _, dep := range info.Deps {
			if dep.Path == harness {
				return dep.Version
			}
		}
	}
	return "(devel)"
}

func (s *Server) adminReset(body []byte, _ *http.Request) (any, error) {
	name, split := s.scenario, false
	if len(bytes.TrimSpace(body)) > 0 {
		request, err := contract.ParseResetRequest(document("reset", body), body)
		if err != nil {
			return nil, err
		}
		split = request.SplitPages
		if request.Scenario != "" {
			name = request.Scenario
		}
	}
	err := s.reset(name, split)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &InvalidObjectError{At: "scenario", Rule: "the emulator has no scenario " + name}
	}
	return nil, err
}

func (s *Server) adminSeed(body []byte, _ *http.Request) (any, error) {
	scenario, err := contract.ParseScenario(document("seed", body), body)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := *s.loaded
	applied, err := s.world.apply(&next, scenario, s.now())
	if err != nil {
		return nil, err
	}
	if s.clock != nil { // no scenario sets it then, and what the admin API made of it stays
		next.clock = s.loaded.clock
	}
	s.loaded = &next
	s.faults.add(scenario.Faults)
	if len(scenario.Auth) > 0 {
		if err := s.setActors(next.actors); err != nil {
			return nil, err
		}
	}
	return map[string]any{"applied": applied}, nil
}

func (s *Server) adminState(_ []byte, r *http.Request) (any, error) {
	only := r.URL.Query().Get("resource")
	if _, ok := s.world.store.resources[only]; only != "" && !ok {
		return nil, &InvalidObjectError{At: "resource", Rule: "there is no resource " + only}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]Object{}
	for name := range s.world.store.resources {
		if only != "" && name != only {
			continue
		}
		out[name] = map[string]Object{}
		if c := s.loaded.state[name]; c != nil {
			for key, e := range c.entries { // a stored object never changes, so it can leave the lock
				out[name][key] = e.object
			}
		}
	}
	return out, nil
}

func (s *Server) adminClock(body []byte, _ *http.Request) (any, error) {
	request, err := contract.ParseClockRequest(document("clock", body), body)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := *s.loaded
	if request.Set != nil {
		next.clock = *request.Set
	} else {
		d, err := time.ParseDuration(request.Advance)
		if err != nil {
			return nil, &InvalidObjectError{At: "advance", Rule: "must be a duration"}
		}
		next.clock = next.clock.Add(d)
	}
	s.loaded = &next
	return map[string]time.Time{"clock": next.clock.UTC()}, nil
}
