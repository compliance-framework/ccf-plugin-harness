package googletest

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	asset "cloud.google.com/go/asset/apiv1"
	"cloud.google.com/go/asset/apiv1/assetpb"
	"golang.org/x/oauth2"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

const searchAllResources = "google.cloud.asset.v1.AssetService/SearchAllResources"

const assetCases = `apiVersion: harness.ccf.dev/v1alpha1
kind: ConformanceCases
operations:
  google.cloud.asset.v1.AssetService/SearchAllResources:
    params: { scope: projects/north, readMask: "name,createTime,state" }
    expect: { resource: resource, parent: projects/north }
    notFound: { scope: projects/nobody }
    paginate: { pageSize: 2, repeat: 5, resource: resource }
    unchecked:
      query: The emulator has no search
      assetTypes: The emulator has one type
      orderBy: The emulator has one order
`

// search is a binding as a plugin has it: one page of the iterator, and where the next one begins.
func search(ctx context.Context, c *asset.Client, in conformance.Input) (conformance.Output, error) {
	req := &assetpb.SearchAllResourcesRequest{Scope: in.Query("scope"), Query: in.Query("query"), OrderBy: in.Query("orderBy"),
		PageSize: int32(in.Int("pageSize")), PageToken: in.Query("pageToken")} //nolint:gosec // it is below 100
	if in.Has("assetTypes") {
		for _, one := range in.Value("assetTypes").([]any) {
			req.AssetTypes = append(req.AssetTypes, one.(string))
		}
	}
	if mask := in.Query("readMask"); mask != "" {
		req.ReadMask = &fieldmaskpb.FieldMask{Paths: strings.Split(strings.ReplaceAll(mask, "createTime", "create_time"), ",")}
	}
	it := c.SearchAllResources(ctx, req)
	page := []*assetpb.ResourceSearchResult{}
	for first := true; first || it.PageInfo().Remaining() > 0; first = false {
		one, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return conformance.Output{}, err
		}
		page = append(page, one)
	}
	return conformance.Out(page, conformance.NextPage(it)), nil
}

// Google's own client passes a whole suite, over gRPC and over REST, with one binding.
func TestAssetsConform(t *testing.T) {
	files, err := fs.Sub(assetFiles, "asset")
	if err != nil {
		t.Fatal(err)
	}
	for way, client := range map[string]func(conformance.Endpoint, oauth2.TokenSource) (*asset.Client, error){
		"gRPC": func(e conformance.Endpoint, token oauth2.TokenSource) (*asset.Client, error) {
			return asset.NewClient(context.Background(), option.WithEndpoint(e.GRPC), option.WithTokenSource(token))
		},
		"REST": func(e conformance.Endpoint, token oauth2.TokenSource) (*asset.Client, error) {
			signedIn := &http.Client{Transport: &oauth2.Transport{Source: token, Base: e.Transport}}
			return asset.NewRESTClient(context.Background(), option.WithEndpoint(e.URL), option.WithHTTPClient(signedIn))
		},
	} {
		t.Run(way, func(t *testing.T) {
			conformance.Run(t, conformance.Suite[*asset.Client]{
				Contract: files,
				Register: func(s *kit.Server) { s.Handle(searchAllResources, searchResources) },
				Cases:    fstest.MapFS{"cases.yaml": {Data: []byte(assetCases)}},
				Bindings: map[string]conformance.Call[*asset.Client]{searchAllResources: search},
				NewClient: func(e conformance.Endpoint) (*asset.Client, error) {
					return client(e, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: e.Auth.Token}))
				},
			})
		})
	}
}
