// Package handlers answers the operations of the reference emulator for AWS.
package handlers

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// Register adds every handler.
func Register(s *kit.Server) {
	for op, h := range All() {
		s.Handle(op, h)
	}
}

// All are the handlers, by operation.
func All() map[string]kit.Handler {
	return map[string]kit.Handler{"ListLockers": listLockers, "DescribeLocker": describeLocker, "ListTagsForLocker": listTags}
}

func listLockers(r *kit.Request) (*kit.Response, error) {
	filter, _ := r.Body["filter"].(kit.Object)
	found := slices.DeleteFunc(r.Store.List("locker", r.Region), func(one kit.Object) bool {
		return r.Body["state"] != nil && one["state"] != r.Body["state"] || filter["sealed"] != nil && filter["sealed"] != (one["sealed"] == true)
	})
	for i, one := range found {
		found[i] = kit.Object{"lockerArn": one["lockerArn"], "state": one["state"]}
	}
	return kit.List(r, "lockers", found)
}

// locker finds one in the region that the request was signed for: another region does not have it.
func locker(r *kit.Request, arn any) (kit.Object, error) {
	if one, there := r.Store.Get("locker", fmt.Sprint(r.Region, "/", arn)); there {
		return one, nil
	}
	return nil, kit.Coded(http.StatusNotFound, "LockerNotFoundException", "There is no such locker")
}

func describeLocker(r *kit.Request) (*kit.Response, error) {
	if !r.Actor.Can("inside", "read") {
		return nil, kit.Forbidden()
	}
	one, err := locker(r, r.Body["lockerArn"])
	if err != nil {
		return nil, err
	}
	return kit.JSON(http.StatusOK, kit.Object{"locker": one}), nil
}

func listTags(r *kit.Request) (*kit.Response, error) {
	id, _ := r.Body["id"].(kit.Object)
	if _, err := locker(r, id["arn"]); err != nil {
		return nil, err
	}
	return kit.JSON(http.StatusOK, kit.Object{"tags": r.Store.List("tag", fmt.Sprint(r.Region, "/", id["arn"]))}), nil
}
