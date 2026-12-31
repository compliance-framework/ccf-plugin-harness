package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sigv4"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"
)

func TestMain(m *testing.M) { offline.Main(m) }

// client signs as a library of AWS does.
type client struct {
	url, id, secret, region string
	service                 string
	at                      time.Time
	change                  func(http.Header) // after the signature
}

func of(e *kittest.Env, region string) client {
	return client{url: e.URL, id: e.Creds.AWS.AccessKeyID, secret: e.Creds.AWS.SecretAccessKey, region: region, service: "locker", at: time.Now()}
}

type answer struct {
	status int
	media  string
	body   map[string]any
}

func (a answer) code() string { code, _ := a.body["__type"].(string); return code }

func (c client) call(t *testing.T, op, body string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "Lockers_V20260101."+op)
	base, _ := url.Parse(c.url)
	if c.id != "" {
		sigv4.Sign(sigv4.Request{Method: req.Method, Host: base.Host, Path: "/", Header: req.Header, Body: []byte(body)}, c.id, c.secret, c.region, c.service, c.at)
	}
	if c.change != nil {
		c.change(req.Header)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := answer{status: resp.StatusCode, media: resp.Header.Get("Content-Type")}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out.body); err != nil {
		t.Fatalf("%s: %v", data, err)
	}
	return out
}

func arns(a answer) (out []string) {
	list, _ := a.body["lockers"].([]any)
	for _, one := range list {
		arn, _ := one.(map[string]any)["lockerArn"].(string)
		out = append(out, arn[strings.LastIndex(arn, "/")+1:])
	}
	return out
}

func TestRegionsAndPages(t *testing.T) {
	e := kittest.Start(t, refaws.Contract, Register)
	near, far := of(e, "us-east-1"), of(e, "eu-west-1")
	if got := arns(far.call(t, "ListLockers", "{}")); !slices.Equal(got, []string{"far"}) {
		t.Errorf("eu-west-1 has %v", got)
	}
	var all []string
	body := `{"maxResults": 2}`
	for range 3 {
		a := near.call(t, "ListLockers", body)
		all = append(all, arns(a)...)
		next, _ := json.Marshal(map[string]any{"maxResults": 2, "nextToken": a.body["nextToken"]})
		body = string(next)
	}
	if !slices.Equal(all, []string{"l1", "l2", "l3", "l4", "l5", "open"}) || body != `{"maxResults":2,"nextToken":null}` {
		t.Errorf("got %v and then %s", all, body)
	}
	const arn = "arn:aws:locker:us-east-1:123456789012:locker/l1"
	one, _ := near.call(t, "DescribeLocker", `{"lockerArn": "`+arn+`"}`).body["locker"].(map[string]any)
	if one["createdAt"] != json.Number("1768032000.25") || one["openedAt"] != "2026-01-11T08:00:00Z" || one["seenAt"] != "Mon, 12 Jan 2026 08:00:00 GMT" {
		t.Errorf("got %v", one)
	}
	if a := far.call(t, "DescribeLocker", `{"lockerArn": "`+arn+`"}`); a.status != 404 || a.code() != "LockerNotFoundException" || a.body["Message"] == "" {
		t.Errorf("got %+v", a)
	}
	records := e.Transcript()
	if last := records[len(records)-1]; last.Request.Auth.Kind != contract.AuthSigV4 || !last.Request.Auth.WellFormed || last.Response.Status != 404 {
		t.Errorf("got %+v", last)
	}
}

func TestFaults(t *testing.T) {
	e := kittest.Start(t, refaws.Contract, Register)
	c := of(e, "us-east-1")
	for _, tc := range []struct {
		fault  contract.Fault
		status int
		code   string
		meant  int // as the transcript has it
	}{
		{contract.Fault{Kind: contract.FaultRateLimit, Op: "*", ResetIn: "1s", Times: 1}, 400, "ThrottlingException", 429},
		{contract.Fault{Kind: contract.FaultServerError, Op: "*", Status: 500, Times: 1}, 500, "InternalFailure", 500},
		{contract.Fault{Kind: contract.FaultServerError, Op: "*", Status: 502, Times: 1}, 503, "ServiceUnavailable", 503},
		{contract.Fault{Kind: "status", Op: "ListLockers", Status: 403, Times: 1}, 400, "AccessDeniedException", 403},
		{contract.Fault{Kind: "status", Op: "ListLockers", Status: 400, Code: "ExpiredTokenException", Times: 1}, 400, "ExpiredTokenException", 401},
	} {
		e.Faults(tc.fault)
		if a := c.call(t, "ListLockers", "{}"); a.status != tc.status || a.code() != tc.code || a.media != "application/x-amz-json-1.1" {
			t.Errorf("%+v: got %+v", tc.fault, a)
		}
		records := e.Transcript()
		if last := records[len(records)-1]; last.Response.Status != tc.meant || !last.Response.Fault || last.Verdict != contract.OK {
			t.Errorf("%+v: the transcript has %+v", tc.fault, last.Response)
		}
		if a := c.call(t, "ListLockers", "{}"); a.status != 200 {
			t.Errorf("the call after %+v: %+v", tc.fault, a)
		}
	}
	e.Faults(contract.Fault{Kind: "status", Op: "ListTagsForLocker", Status: 403, Where: map[string]any{"id.arn": "arn:aws:locker:us-east-1:123456789012:locker/l2"}})
	for name, want := range map[string]int{"l1": 200, "l2": 400} {
		if a := c.call(t, "ListTagsForLocker", `{"id": {"arn": "arn:aws:locker:us-east-1:123456789012:locker/`+name+`"}}`); a.status != want {
			t.Errorf("%s: got %+v", name, a)
		}
	}
}

// An error can have members beside its message, or none for a message, in a fault and from a handler.
func TestErrorsWithMembers(t *testing.T) {
	var given kit.Object
	e := kittest.Start(t, refaws.Contract, func(s *kit.Server) {
		s.Handle("DescribeLocker", func(*kit.Request) (*kit.Response, error) {
			return nil, kit.Coded(400, "LockerSealedException", "lost", given)
		})
	})
	c := of(e, "us-east-1")
	const arn, asked = "arn:aws:locker:us-east-1:123456789012:locker/l1", `{"lockerArn": "arn:aws:locker:us-east-1:123456789012:locker/l1"}`
	for _, tc := range []struct {
		given kit.Object
		fault bool
		want  string
	}{
		{kit.Object{"lockerArn": arn, "until": "2026-01-10T08:00:00Z", "seal": "red"}, false, `400 {"__type":"LockerSealedException","lockerArn":"` + arn + `","seal":"red","until":1768032000}`},
		{nil, false, `400 {"__type":"LockerSealedException","lockerArn":"arn:aws:example:us-east-1:123456789012:example/a","until":1768032000}`},
		{nil, true, `400 {"__type":"LockerSealedException","lockerArn":"arn:aws:example:us-east-1:123456789012:example/a","until":1768032000}`},
	} {
		if given = tc.given; tc.fault {
			e.Faults(contract.Fault{Kind: "status", Op: "DescribeLocker", Status: 400, Code: "LockerSealedException", Times: 1})
		}
		a := c.call(t, "DescribeLocker", asked)
		body, _ := json.Marshal(a.body)
		if got := fmt.Sprint(a.status, " ", string(body)); got != tc.want {
			t.Errorf("%v: got %s", tc.given, got)
		}
		records := e.Transcript()
		if last := records[len(records)-1]; last.Verdict != contract.OK {
			t.Errorf("%v: the transcript has %+v", tc.given, last)
		}
	}

	server, err := kit.New(refaws.Contract)
	if err != nil {
		t.Fatal(err)
	}
	server.Handle("DescribeLocker", func(*kit.Request) (*kit.Response, error) {
		return nil, kit.Coded(400, "LockerSealedException", "lost", given)
	})
	web := httptest.NewServer(server.Handler())
	defer web.Close()
	key := server.Creds().AWS
	c = client{url: web.URL, id: key.AccessKeyID, secret: key.SecretAccessKey, region: "us-east-1", service: "locker", at: time.Now()}
	for _, given = range []kit.Object{{"colour": "red"}, {"lockerArn": "x"}, {"until": "soon"}} { // which the model does not have so
		if a := c.call(t, "DescribeLocker", asked); a.status != 500 || a.code() != "InternalFailure" {
			t.Errorf("%v: got %+v", given, a)
		}
	}
}

func TestFaultsThatAWSDoesNotHave(t *testing.T) {
	for fault, want := range map[string]string{
		`{ op: ListLockers, kind: status, status: 404 }`:                                   "faults[0].status: the model has no error of ListLockers for something that is not there",
		`{ op: DescribeLocker, kind: status, status: 400, code: NoSuchBucket }`:            "faults[0].code: the model has no error with this code for DescribeLocker",
		`{ op: DescribeLocker, kind: status, status: 403, code: LockerNotFoundException }`: "LockerNotFoundException has the status 404, and not 403",
		`{ op: "*", kind: secondary-rate-limit, retryAfter: 1s }`:                          "does not go with a protobuf specification or a Smithy model",
		`{ op: DescribeLocker, kind: status, status: 403, where: { arn: "x" } }`:           "is no parameter of DescribeLocker, which has lockerArn",
	} {
		scenario := "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\nextends: baseline\nfaults:\n  - " + fault + "\n"
		if err := kit.CheckScenario(refaws.Contract, "x.yaml", []byte(scenario)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", fault, err)
		}
	}
}

// Every signature that AWS refuses is refused, in AWS's words.
func TestSignIn(t *testing.T) {
	server, err := kit.New(refaws.Contract)
	if err != nil {
		t.Fatal(err)
	}
	Register(server)
	web := httptest.NewServer(server.Handler())
	defer web.Close()
	creds := server.Creds().AWS
	good := client{url: web.URL, id: creds.AccessKeyID, secret: creds.SecretAccessKey, region: "us-east-1", service: "locker", at: time.Now()}
	for name, tc := range map[string]struct {
		change func(*client)
		status int
		code   string
	}{
		"good":            {func(*client) {}, 200, ""},
		"another secret":  {func(c *client) { c.secret += "x" }, 400, "InvalidSignatureException"},
		"another key":     {func(c *client) { c.id = "AKIAOTHER" }, 400, "UnrecognizedClientException"},
		"another service": {func(c *client) { c.service = "acm" }, 400, "InvalidSignatureException"},
		"an old one":      {func(c *client) { c.at = c.at.Add(-time.Hour) }, 400, "InvalidSignatureException"},
		"none":            {func(c *client) { c.id = "" }, 400, "MissingAuthenticationTokenException"},
		"a broken one":    {func(c *client) { c.change = func(h http.Header) { h.Set("Authorization", "AWS4-HMAC-SHA256 x") } }, 400, "IncompleteSignatureException"},
		"a token":         {func(c *client) { c.change = func(h http.Header) { h.Set("Authorization", "Bearer x") } }, 400, "IncompleteSignatureException"},
	} {
		c := good
		tc.change(&c)
		if a := c.call(t, "ListLockers", "{}"); a.status != tc.status || a.code() != tc.code {
			t.Errorf("%s: got %+v", name, a)
		}
	}
	if a := good.call(t, "DeleteLocker", "{}"); a.status != http.StatusNotImplemented {
		t.Errorf("an operation out of the scope: got %+v", a)
	}
}

// An actor signs with its token, which is its id and its secret, and may do what the scenario leaves it.
func TestActors(t *testing.T) {
	files := fstest.MapFS{"scenarios/reader.yaml": {Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: reader, description: x }\nextends: baseline\nstate: {}\nauth:\n  - { token: reader, permissions: { inside: none } }\n")}}
	err := fs.WalkDir(refaws.Contract, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			var data []byte
			data, err = refaws.Contract.ReadFile(path)
			files[path] = &fstest.MapFile{Data: data}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	e := kittest.Start(t, files, Register, kittest.Scenario("reader"))
	c := of(e, "us-east-1")
	c.id = e.Creds.Actors["reader"]
	c.secret = c.id
	if a := c.call(t, "ListLockers", "{}"); a.status != 200 {
		t.Errorf("got %+v", a)
	}
	if a := c.call(t, "DescribeLocker", `{"lockerArn": "arn:aws:locker:us-east-1:123456789012:locker/l1"}`); a.code() != "AccessDeniedException" {
		t.Errorf("got %+v", a)
	}
}
