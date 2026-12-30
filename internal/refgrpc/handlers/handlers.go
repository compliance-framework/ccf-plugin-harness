// Package handlers answers the operations of the reference emulator for gRPC.
package handlers

import (
	"maps"
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

const service = "depot.v1.Depot/"

// all has the handler of every scoped operation.
var all = map[string]kit.Handler{
	service + "GetCrate":    getCrate,
	service + "ListCrates":  listCrates,
	service + "WatchCrates": watchCrates,
}

// All gives the handlers by operation, for a test that changes one.
func All() map[string]kit.Handler { return maps.Clone(all) }

// Register adds the handlers to an emulator.
func Register(s *kit.Server) {
	for op, h := range all {
		s.Handle(op, h)
	}
}

func getCrate(r *kit.Request) (*kit.Response, error) {
	if !r.Actor.Can("crates", "read") {
		return nil, kit.Forbidden()
	}
	name, _ := r.Body["name"].(string)
	crate, ok := r.Store.Get("crate", name)
	if !ok {
		return nil, kit.NotFound()
	}
	return kit.JSON(http.StatusOK, crate), nil
}

// crates gives those of the depot that a request is about.
func crates(r *kit.Request) ([]kit.Object, error) {
	if !r.Actor.Can("crates", "read") {
		return nil, kit.Forbidden()
	}
	parent, _ := r.Body["parent"].(string)
	if _, ok := r.Store.Get("depot", parent); !ok {
		return nil, kit.NotFound()
	}
	return r.Store.List("crate", parent), nil
}

func listCrates(r *kit.Request) (*kit.Response, error) {
	inDepot, err := crates(r)
	if err != nil {
		return nil, err
	}
	var found []kit.Object
	for _, crate := range inDepot {
		if state := r.Body["state"]; state == nil || state == crate["state"] {
			found = append(found, kit.Mask(r, crate))
		}
	}
	return kit.List(r, "crates", found)
}

func watchCrates(r *kit.Request) (*kit.Response, error) {
	inDepot, err := crates(r)
	if err != nil {
		return nil, err
	}
	var events []kit.Object
	for _, crate := range inDepot {
		events = append(events, kit.Object{"crate": crate, "time": crate["createTime"]})
	}
	return kit.Stream(events...), nil
}
