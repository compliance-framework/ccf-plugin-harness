// Package handlers answers the operations of the reference emulator for AWS.
package handlers

import (
	"net/http"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/aws"
)

// Register adds every handler.
func Register(s *kit.Server) {
	s.Handle("ListLockers", listLockers)
	s.Handle("DescribeLocker", describeLocker)
	s.Handle("ListTagsForLocker", listTags)
}

func listLockers(r *kit.Request) (*kit.Response, error) {
	filter, _ := r.Body["filter"].(kit.Object)
	found := slices.DeleteFunc(aws.InRegion(r, "lockerArn", r.Store.List("locker", "")), func(one kit.Object) bool {
		return r.Body["state"] != nil && one["state"] != r.Body["state"] || filter["sealed"] != nil && filter["sealed"] != (one["sealed"] == true)
	})
	for i, one := range found {
		found[i] = kit.Object{"lockerArn": one["lockerArn"], "state": one["state"]}
	}
	return kit.List(r, "lockers", found)
}

func locker(r *kit.Request, arn any) (kit.Object, error) {
	for _, one := range aws.InRegion(r, "lockerArn", r.Store.List("locker", "")) {
		if one["lockerArn"] == arn {
			return one, nil
		}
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
	delete(one, "tags")
	return kit.JSON(http.StatusOK, kit.Object{"locker": one}), nil
}

func listTags(r *kit.Request) (*kit.Response, error) {
	id, _ := r.Body["id"].(kit.Object)
	one, err := locker(r, id["arn"])
	if err != nil {
		return nil, err
	}
	return kit.JSON(http.StatusOK, kit.Object{"tags": one["tags"]}), nil
}
