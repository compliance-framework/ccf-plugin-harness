package googletest

import (
	"embed"
	"errors"
	"io/fs"
	"strings"
	"testing"

	asset "cloud.google.com/go/asset/apiv1"
	"cloud.google.com/go/asset/apiv1/assetpb"
	"golang.org/x/oauth2"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"
)

//go:embed asset
var assetFiles embed.FS

func searchResources(r *kit.Request) (*kit.Response, error) {
	scope, _ := r.Body["scope"].(string)
	if _, ok := r.Store.Get("project", scope); !ok {
		return nil, kit.NotFound()
	}
	var found []kit.Object
	for _, one := range r.Store.List("resource", scope) {
		found = append(found, kit.Mask(r, one))
	}
	return kit.List(r, "results", found)
}

// Google's two clients of one API, over gRPC and over REST, read the same pages from one handler, and neither the clients
// nor the answers break the specification: the test kit judges every exchange when the test ends.
func TestAssetsOverBothWays(t *testing.T) {
	files, err := fs.Sub(assetFiles, "asset")
	if err != nil {
		t.Fatal(err)
	}
	e := kittest.Start(t, files, func(s *kit.Server) {
		s.Handle("google.cloud.asset.v1.AssetService/SearchAllResources", searchResources)
	})
	signedIn := option.WithTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: e.Creds.Bearer}))
	overGRPC, err := asset.NewClient(t.Context(), option.WithEndpoint(e.GRPC), signedIn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = overGRPC.Close() }()
	overREST, err := asset.NewRESTClient(t.Context(), option.WithEndpoint(strings.TrimSuffix(e.URL, "/")), signedIn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = overREST.Close() }()
	read := func(c *asset.Client, scope string) (pages []string, err error) {
		it := c.SearchAllResources(t.Context(), &assetpb.SearchAllResourcesRequest{Scope: scope, PageSize: 2, ReadMask: &fieldmaskpb.FieldMask{Paths: []string{"name", "create_time", "state", "additional_attributes"}}})
		last := -1
		for {
			one, err := it.Next()
			if errors.Is(err, iterator.Done) {
				return pages, nil
			}
			if err != nil {
				return pages, err
			}
			if left := it.PageInfo().Remaining(); left >= last { // the first item of a page
				pages = append(pages, "")
			}
			last = it.PageInfo().Remaining()
			pages[len(pages)-1] += strings.Join([]string{one.GetName(), one.GetState(), one.GetCreateTime().AsTime().String(), one.GetAdditionalAttributes().String(), one.GetDisplayName()}, " ") + "\n"
		}
	}
	first, err := read(overGRPC, "projects/north")
	if err != nil {
		t.Fatal(err)
	}
	second, err := read(overREST, "projects/north")
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 3 || strings.Join(first, "--\n") != strings.Join(second, "--\n") || !strings.Contains(first[2], "bucket-5 ACTIVE 2026-01-10 08:00:00") {
		t.Errorf("over gRPC\n%s\nover REST\n%s", strings.Join(first, "--\n"), strings.Join(second, "--\n"))
	}
	for name, c := range map[string]*asset.Client{"gRPC": overGRPC, "REST": overREST} {
		if _, err := read(c, "projects/nobody"); status.Code(err) != codes.NotFound {
			t.Errorf("over %s nobody's project gives %v", name, err)
		}
	}
	for _, call := range e.Transcript() {
		if call.Request.Path == "" || call.Op != "google.cloud.asset.v1.AssetService/SearchAllResources" {
			t.Errorf("got %+v", call)
		}
	}
}
