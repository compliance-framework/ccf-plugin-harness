package conformance

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
)

func TestLinksOf(t *testing.T) {
	t.Parallel()
	client, err := url.Parse("http://127.0.0.1:1/orgs/a/teams?page=1")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ header, body, want string }{
		"in a header":              {`<http://127.0.0.1:1/x?page=2>; rel="next", <http://127.0.0.1:1/x?page=9>; rel="last"`, `[]`, "in the Link header http://127.0.0.1:1/x?page=2"},
		"none":                     {"", `{"items": [], "self": "http://127.0.0.1:1/x?page=1"}`, ""},
		"in the body":              {"", `{"items": [], "links": {"next": "http://127.0.0.1:1/x?page=2"}}`, "at /links/next http://127.0.0.1:1/x?page=2"},
		"below a name with next":   {"", `{"items": [], "_links": {"next": {"href": "/x?page=2"}}}`, "at /_links/next/href http://127.0.0.1:1/x?page=2"},
		"the query alone":          {"", `{"items": [], "nextPage": "?page=2"}`, "at /nextPage http://127.0.0.1:1/orgs/a/teams?page=2"},
		"a cursor or a number":     {"", `{"items": [], "next": "abc", "nextPage": 2}`, ""},
		"in an item, and no other": {"", `{"items": [{"next": "/x?page=2"}]}`, ""},
	} {
		var got []string
		for _, l := range linksOf(exchange{header: http.Header{"Link": {tc.header}}, body: []byte(tc.body), sent: &http.Request{URL: client}}, &contract.CaseExpect{}) {
			got = append(got, l.place+" "+l.address.String())
		}
		if strings.Join(got, "|") != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// What a vendor writes in front of a path is known to its documentation only, so a link that lacks it is no mistake.
func TestALinkWithoutTheBasePath(t *testing.T) {
	t.Parallel()
	d := ended(t)
	folder := *d.folder
	config := *folder.Config
	config.Routes = []contract.Route{{Spec: "rest", Hosts: []string{"api.github.com"}, Prefix: "/", BasePath: "/v2"}}
	folder.Config = &config
	routes, err := hostmap.New(&folder)
	if err != nil {
		t.Fatal(err)
	}
	client := &url.URL{Scheme: "http", Host: "127.0.0.1:1", Path: "/v2/orgs/a/teams"}
	for path, want := range map[string]struct {
		why  string
		skip bool
	}{
		"/v2/orgs/a/teams": {}, "/orgs/a/teams": {"begins without what the vendor's addresses have before it", true}, "/people": {"has a path that no operation has", false},
	} {
		l := &link{place: "at /next", address: client.ResolveReference(&url.URL{Path: path})}
		l.check(routes, client)
		if (l.why == "") != (want.why == "") || !strings.HasPrefix(l.why, want.why) || l.skip != want.skip {
			t.Errorf("%s: got %q, %v", path, l.why, l.skip)
		}
		if reason, note := l.leads(exchange{body: []byte("[]")}, &contract.CaseExpect{}); want.skip != (reason == "" && note != "") && want.why != "" {
			t.Errorf("%s: reason %q, note %q", path, reason, note)
		}
	}
}
