package conformance_test

import (
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// lockers is the suite of the reference emulator for AWS, with a handler in the place of the right one.
func lockers(op string, instead kit.Handler) conformance.Suite[struct{}] {
	call := conformance.HTTP[struct{}]
	return conformance.Suite[struct{}]{Contract: refaws.Contract, Cases: os.DirFS("../internal/refaws/conformance"),
		Register: func(s *kit.Server) {
			for id, h := range handlers.All() {
				if id == op {
					h = instead
				}
				s.Handle(id, h)
			}
		},
		NewClient: func(conformance.Endpoint) (struct{}, error) { return struct{}{}, nil },
		Bindings:  map[string]conformance.Call[struct{}]{"ListLockers": call, "DescribeLocker": call, "ListTagsForLocker": call}}
}

// Every mistake that a handler for AWS can make fails a case, and nothing of another operation does.
func TestThePlantedFaultsOfAWS(t *testing.T) {
	t.Parallel()
	right := handlers.All()
	before := func(op string, change func(*kit.Request)) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) { change(r); return right[op](r) }
	}
	after := func(op string, change func(kit.Object)) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			resp, err := right[op](r)
			if err == nil {
				change(resp.Body.(kit.Object))
			}
			return resp, err
		}
	}
	for name, tc := range map[string]struct {
		op       string
		handler  kit.Handler
		id, want string
	}{
		"one region for all": {"ListLockers", before("ListLockers", func(r *kit.Request) { r.Region = "us-east-1" }), "/effect/signedRegion", "gets the same as one for us-east-1"},
		"all regions in one": {"ListLockers", before("ListLockers", func(r *kit.Request) { r.Region = "" }), "/valid/sigv4", "the answer has 7 objects, and the emulator holds 6"},
		"a region of an ARN": {"DescribeLocker", func(r *kit.Request) (*kit.Response, error) {
			arn, _ := r.Body["lockerArn"].(string)
			r.Region = strings.Split(arn+":::", ":")[3]
			return right["DescribeLocker"](r)
		}, "/effect/signedRegion", "gets the same as one for us-east-1"},
		"no filter":          {"ListLockers", before("ListLockers", func(r *kit.Request) { delete(r.Body, "state") }), "/valid/sigv4/closed", "the answer has 6 objects, and the emulator holds 5"},
		"no size of a page":  {"ListLockers", before("ListLockers", func(r *kit.Request) { delete(r.Body, "maxResults") }), "/paginated", "res.pagination"},
		"another field":      {"DescribeLocker", after("DescribeLocker", func(o kit.Object) { o["more"] = 1 }), "/valid/sigv4", "res.field-undeclared at /more"},
		"a wrong value":      {"DescribeLocker", after("DescribeLocker", func(o kit.Object) { o["locker"].(kit.Object)["state"] = "AJAR" }), "/valid/sigv4", "res.body-invalid at /locker/state: enum"},
		"another value":      {"DescribeLocker", after("DescribeLocker", func(o kit.Object) { o["locker"].(kit.Object)["createdAt"] = "2026-01-01T00:00:00Z" }), "/valid/sigv4", "what is stored is not what is read back: /createdAt"},
		"nothing in a list":  {"ListLockers", after("ListLockers", func(o kit.Object) { delete(o, "lockers") }), "/valid/sigv4", "res.body-invalid at /lockers: required"},
		"an answer for none": {"DescribeLocker", func(*kit.Request) (*kit.Response, error) { return kit.JSON(200, kit.Object{}), nil }, "/error/404", "the answer has the status 200"},
		"tags of all": {"ListTagsForLocker", func(r *kit.Request) (*kit.Response, error) {
			return kit.JSON(200, kit.Object{"tags": r.Store.List("tag", "")}), nil
		}, "/error/404", "the answer has the status 200"},
		"a code of others": {"DescribeLocker", func(*kit.Request) (*kit.Response, error) { return nil, kit.Coded(404, "NoSuchBucket", "x") }, "/valid/sigv4", "emulator-failed: code at"},
		"no handler":       {"ListTagsForLocker", nil, "/valid/sigv4", "not-implemented"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := lockers(tc.op, tc.handler)
			if tc.handler == nil {
				s.Register = func(k *kit.Server) {
					for id, h := range right {
						if id != tc.op {
							k.Handle(id, h)
						}
					}
				}
			}
			result, _, err := conformance.ExecuteAt(t.Context(), s, t.TempDir()+"/out", report.Debug)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, c := range result.Cases {
				if c.ID == tc.op+tc.id {
					found = c.Result == "fail" && strings.Contains(c.Reason, tc.want)
					t.Log(c.Reason)
				} else if c.Result != "pass" && c.Op != tc.op {
					t.Errorf("%s fails too: %s", c.ID, c.Reason)
				}
			}
			if !found {
				t.Errorf("no case has %q", tc.want)
			}
		})
	}
}

// What the files of the cases say wrong of a region is told before a case runs.
func TestARegionWhereThereIsNone(t *testing.T) {
	t.Parallel()
	s := suiteOf(t, fstest.MapFS{"cases.yaml": {Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\nregion: eu-west-1\noperations: {}\n")}})
	if _, _, err := conformance.ExecuteAt(t.Context(), s, t.TempDir()+"/out", report.Info); err == nil || !strings.Contains(err.Error(), "region: is for a service of AWS") {
		t.Errorf("got %v", err)
	}
}

// A status that several errors have is played with each, and one that no error has fails a case. Neither ends the run.
func TestAStatusWithoutOneCode(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{}
	if err := fs.WalkDir(refaws.Contract, ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := fs.ReadFile(refaws.Contract, path)
		if path == "scope.json" {
			data = []byte(strings.Replace(string(data), `"errors": [400, 404, 500]`, `"errors": [400, 404, 409, 500]`, 1))
		}
		files[path] = &fstest.MapFile{Data: data}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cases, err := os.ReadFile("../internal/refaws/conformance/cases.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(cases)
	text = text[:strings.LastIndex(text, "    notFound:")] // that of ListTagsForLocker
	s := lockers("", nil)
	s.Contract, s.Cases = files, fstest.MapFS{"cases.yaml": {Data: []byte(text)}}
	result, _, err := conformance.ExecuteAt(t.Context(), s, t.TempDir()+"/out", report.Debug)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range result.Cases {
		got[c.ID] = c.Result + " " + c.Reason
	}
	for id, want := range map[string]string{
		"ListTagsForLocker/error/404/LockerNotFoundException": "pass",
		"ListTagsForLocker/error/404/TagsNotFoundException":   "pass",
		"DescribeLocker/error/409":                            "fail the plan has the status 409 for DescribeLocker",
		"DescribeLocker/error/500":                            "pass",
		"ListLockers/error/403":                               "",
	} {
		if !strings.HasPrefix(got[id], want) || want == "" && got[id] != "" {
			t.Errorf("%s: got %q", id, got[id])
		}
	}
}

func suiteOf(t *testing.T, cases fs.FS) conformance.Suite[caller] {
	t.Helper()
	s := ofVendor(t, thing("{}", ""), thingCases, things, nil)
	s.Cases = cases
	return s
}

// Each file has the region that it says, whatever cases.yaml has.
func TestTheRegionOfEachFile(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{}
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\n"
	files["cases.yaml"] = &fstest.MapFile{Data: []byte(head + "region: eu-west-1\noperations:\n  ListLockers: { expect: { resource: locker, parent: eu-west-1 } }\n")}
	files["cases/near.yaml"] = &fstest.MapFile{Data: []byte(head + "operations:\n  ListLockers: { expect: { resource: locker, parent: us-east-1 } }\n")}
	s := lockers("", nil)
	s.Cases = files
	result, _, err := conformance.ExecuteAt(t.Context(), s, t.TempDir()+"/out", report.Info)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range result.Cases {
		if c.ID == "ListLockers/valid/sigv4" || c.ID == "ListLockers/valid/sigv4/near" || c.ID == "ListLockers/effect/signedRegion" {
			if seen++; c.Result != "pass" {
				t.Errorf("%s: %s", c.ID, c.Reason)
			}
		}
	}
	if seen != 3 {
		t.Errorf("%d of the 3 cases ran", seen)
	}
}
