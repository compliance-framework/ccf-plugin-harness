package smithy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sigv4"
)

const arn = "arn:aws:locker:us-east-1:123456789012:locker/l1"

func lockers(t *testing.T) *Codec {
	t.Helper()
	folder, err := contract.Open(refaws.Contract)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(folder, "locker")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func request(op, body string) *codec.Request {
	r := &codec.Request{Method: "POST", Base: "http://127.0.0.1:18080", Path: "/", Header: http.Header{"Content-Type": {"application/x-amz-json-1.1"}, target: {"Lockers_V20260101." + op}}, Body: []byte(body)}
	sigv4.Sign(sigv4.Request{Method: r.Method, Host: "127.0.0.1:18080", Path: "/", Header: r.Header, Body: r.Body}, "id", "secret", "us-east-1", "locker", time.Now())
	return r
}

func response(status int, body string) *codec.Response {
	return &codec.Response{Status: status, Header: http.Header{"Content-Type": {"application/x-amz-json-1.1"}}, Body: []byte(body)}
}

func listed(findings []codec.Finding) string {
	var out []string
	for _, f := range findings {
		out = append(out, f.Kind+" "+f.At+" "+f.Rule)
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func TestIdentify(t *testing.T) {
	c := lockers(t)
	for name, tc := range map[string]struct {
		change func(*codec.Request)
		status codec.MatchStatus
		why    string
	}{
		"scoped":          {func(*codec.Request) {}, codec.Scoped, ""},
		"unscoped":        {func(r *codec.Request) { r.Header.Set(target, "Lockers_V20260101.DeleteLocker") }, codec.Unscoped, ""},
		"no such":         {func(r *codec.Request) { r.Header.Set(target, "Lockers_V20260101.Open") }, codec.Unknown, "names an operation that the model of Lockers_V20260101 does not have"},
		"another service": {func(r *codec.Request) { r.Header.Set(target, "Other.DescribeLocker") }, codec.Unknown, "names another service"},
		"no target":       {func(r *codec.Request) { r.Header.Del(target) }, codec.Unknown, "it has no header X-Amz-Target"},
		"a GET":           {func(r *codec.Request) { r.Method = "GET" }, codec.Unknown, "is a POST to /"},
	} {
		r := request("DescribeLocker", "{}")
		tc.change(r)
		m := c.Identify(r)
		if m.Status != tc.status || (m.Op == "") != (tc.status == codec.Unknown) {
			t.Errorf("%s: got %+v", name, m)
		}
		if tc.why != "" && !strings.Contains(c.WhyUnknown(r), tc.why) {
			t.Errorf("%s: %s", name, c.WhyUnknown(r))
		}
	}
}

func TestCheckRequest(t *testing.T) {
	c := lockers(t)
	for name, tc := range map[string]struct {
		op, body string
		change   func(*codec.Request)
		want     string
	}{
		"all members":       {"ListLockers", `{"maxResults": 5, "nextToken": "a", "state": "OPEN", "since": 1768464000.5, "filter": {"rooms": ["a"], "sealed": true}}`, nil, ""},
		"none":              {"ListLockers", `{}`, nil, ""},
		"no body":           {"ListLockers", ``, nil, ""},
		"undeclared":        {"ListLockers", `{"max": 5, "filter": {"room": "a"}}`, nil, "req.body-field-undeclared /filter/room is not declared\nreq.body-field-undeclared /max is not declared"},
		"a required member": {"DescribeLocker", `{}`, nil, "req.body-invalid /lockerArn required"},
		"no body, required": {"DescribeLocker", ``, nil, "req.body-invalid /lockerArn required"},
		"limits":            {"ListLockers", `{"maxResults": 101, "nextToken": "", "state": "open", "filter": {"rooms": ["a", "", "b", "c"]}}`, nil, "req.body-invalid /filter/rooms maxItems: 3\nreq.body-invalid /filter/rooms/1 minLength: 1 characters\nreq.body-invalid /maxResults maximum: 100\nreq.body-invalid /nextToken minLength: 1 characters\nreq.body-invalid /state enum: one of CLOSED, OPEN"},
		"another type":      {"ListLockers", `{"maxResults": "5"}`, nil, "req.body-invalid /maxResults type: integer"},
		"a pattern":         {"DescribeLocker", `{"lockerArn": "arn:aws:locker:us-east-1:1234 6789012"}`, nil, `req.body-invalid /lockerArn pattern: ^arn:[\x{0021}-\x{007E}]+$`},
		"a time as a text":  {"ListLockers", `{"since": "2026-01-15T12:00:00Z"}`, nil, "req.body-invalid /since is no time as the protocol has it: a number of seconds since 1970"},
		"no object":         {"ListLockers", `[]`, nil, "req.body-invalid body is no object"},
		"no JSON":           {"ListLockers", `{`, nil, "req.body-invalid body is not JSON"},
		"a media type":      {"ListLockers", `{}`, func(r *codec.Request) { r.Header.Set("Content-Type", "application/json") }, "req.content-type header/content-type is not application/x-amz-json-1.1"},
		"no signature":      {"ListLockers", `{}`, func(r *codec.Request) { r.Header.Del("Authorization") }, "req.auth-shape header/authorization is missing"},
		"another service": {"ListLockers", `{}`, func(r *codec.Request) {
			r.Header.Set("Authorization", strings.Replace(r.Header.Get("Authorization"), "/locker/", "/other/", 1))
		}, "req.auth-shape header/authorization is signed for another service than locker"},
	} {
		r := request(tc.op, tc.body)
		if tc.change != nil {
			tc.change(r)
		}
		if got := listed(c.CheckRequest(r, c.Identify(r))); got != tc.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, tc.want)
		}
	}
}

func TestCheckResponse(t *testing.T) {
	c := lockers(t)
	const whole = `{"locker": {"lockerArn": "` + arn + `", "state": "OPEN", "createdAt": 1768464000.25, "openedAt": "2026-01-15T12:00:00Z", "seenAt": "Thu, 15 Jan 2026 12:00:00 GMT", "weight": 1.5, "secret": "aGk=", "size": 1, "inside": {"nothing": {}}, "history": {"moved": 1768464000}, "note": "secret", "extra": {"any": [1]}}}`
	for name, tc := range map[string]struct {
		op     string
		status int
		body   string
		want   string
	}{
		"good":                 {"DescribeLocker", 200, whole, ""},
		"undeclared":           {"DescribeLocker", 200, `{"locker": {"arn": "x"}, "more": 1}`, "res.field-undeclared /locker/arn is not declared\nres.field-undeclared /more is not declared"},
		"two of a union":       {"DescribeLocker", 200, `{"locker": {"inside": {"nothing": {}, "text": "a"}}}`, "res.body-invalid /locker/inside maxProperties"},
		"something in nothing": {"DescribeLocker", 200, `{"locker": {"inside": {"nothing": {"a": 1}}}}`, "res.field-undeclared /locker/inside/nothing/a is not declared"},
		"no such size":         {"DescribeLocker", 200, `{"locker": {"size": 3}}`, "res.body-invalid /locker/size enum: one of 1, 2"},
		"times": {"DescribeLocker", 200, `{"locker": {"createdAt": "2026-01-15T12:00:00Z", "openedAt": 1768464000, "seenAt": "2026-01-15"}}`,
			"res.body-invalid /locker/createdAt format: date-time"},
		"a required member":  {"ListLockers", 200, `{}`, "res.body-invalid /lockers required"},
		"its error":          {"DescribeLocker", 404, `{"__type": "com.example.locker#LockerNotFoundException", "Message": "x"}`, ""},
		"an error of all":    {"DescribeLocker", 400, `{"__type": "AccessDeniedException", "message": "x"}`, ""},
		"no message":         {"DescribeLocker", 400, `{"__type": "AccessDeniedException"}`, "res.error-envelope /message is missing"},
		"another status":     {"DescribeLocker", 400, `{"__type": "LockerNotFoundException", "Message": "x"}`, "res.status-undeclared status is not 404, which the error has"},
		"another member":     {"DescribeLocker", 404, `{"__type": "LockerNotFoundException", "message": "x"}`, "res.error-envelope /message is not declared"},
		"an error of others": {"ListLockers", 404, `{"__type": "LockerNotFoundException", "Message": "x"}`, "res.status-undeclared /__type is no error of the operation in the model, and none that every service has"},
		"no code":            {"DescribeLocker", 400, `{"message": "x"}`, "res.error-envelope /__type is missing: it has the code of the error"},
		"a page":             {"ListLockers", 200, `{"lockers": [{}, {}, {}]}`, "res.pagination body has more items than the page size"},
	} {
		r := request(tc.op, `{"maxResults": 2}`)
		got := listed(c.CheckResponse(r, c.Identify(r), response(tc.status, tc.body)))
		if name == "times" {
			if strings.Count(got, "is no time as the protocol has it") != 3 {
				t.Errorf("%s: got\n%s", name, got)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, tc.want)
		}
	}
	r := request("ListLockers", "{}")
	plain := response(200, `{"lockers": []}`)
	plain.Header.Set("Content-Type", "application/json")
	if got := listed(c.CheckResponse(r, c.Identify(r), plain)); got != "res.content-type header/content-type is not application/x-amz-json-1.1" {
		t.Errorf("got %s", got)
	}
}

// What a handler gives comes back as it was, and a time is sent in the form that its member wants.
func TestSealAndRead(t *testing.T) {
	c := lockers(t)
	given := map[string]any{"locker": map[string]any{"lockerArn": arn, "createdAt": "2026-01-15T12:00:00.25Z", "openedAt": "2026-01-15T12:00:00Z", "seenAt": "2026-01-15T12:00:00Z",
		"weight": json.Number("1.50"), "history": map[string]any{"moved": "1969-12-31T23:59:59Z"}, "extra": map[string]any{"createdAt": "as it is"}}}
	resp, err := c.Seal("DescribeLocker", nil, 200, []any{given}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"createdAt":1768478400.25,`, `"openedAt":"2026-01-15T12:00:00Z"`, `"seenAt":"Thu, 15 Jan 2026 12:00:00 GMT"`, `"moved":-1}`, `"weight":1.50`, `"extra":{"createdAt":"as it is"}`} {
		if !strings.Contains(string(resp.Body), want) {
			t.Errorf("%s is not in %s", want, resp.Body)
		}
	}
	_, seen := c.View("DescribeLocker", request("DescribeLocker", "{}"), resp)
	back, err := codec.Decode(seen.Body)
	if err != nil || !reflect.DeepEqual(back, any(given)) {
		t.Errorf("got %v, %v", back, err)
	}
	if got := string(c.Unseal("ListLockers", request("ListLockers", `{"since": 1768478400, "maxResults": 5}`))); got != `{"maxResults":5,"since":"2026-01-15T12:00:00Z"}` {
		t.Errorf("got %s", got)
	}
	for _, wrong := range []any{map[string]any{"locker": map[string]any{"createdAt": "yesterday"}}, map[string]any{"locker": map[string]any{"createdAt": 5}}} {
		if _, err := c.Seal("DescribeLocker", nil, 200, []any{wrong}, nil); err == nil || !strings.HasPrefix(err.Error(), "/locker/createdAt: is no time") {
			t.Errorf("%v: %v", wrong, err)
		}
	}
}

func TestErrors(t *testing.T) {
	c := lockers(t)
	for _, tc := range []struct {
		op     string
		status int
		code   string
		want   string // the status and the code that are sent, and what HTTP has for it; or a part of the error
	}{
		{"DescribeLocker", 403, "", "400 AccessDeniedException 403"},
		{"DescribeLocker", 400, "AccessDeniedException", "400 AccessDeniedException 403"},
		{"DescribeLocker", 401, "", "400 UnrecognizedClientException 401"},
		{"DescribeLocker", 429, "", "400 ThrottlingException 429"},
		{"DescribeLocker", 404, "", "404 LockerNotFoundException 404"},
		{"DescribeLocker", 422, "", "400 InvalidParameterException 400"},
		{"ListTagsForLocker", 400, "", "400 ValidationException 400"},
		{"ListTagsForLocker", 404, "TagsNotFoundException", "400 TagsNotFoundException 404"},
		{"ListTagsForLocker", 404, "", "several errors for something that is not there, so the code has to say which: LockerNotFoundException, TagsNotFoundException"},
		{"ListLockers", 404, "", "no error of ListLockers for something that is not there"},
		{"DescribeLocker", 500, "", "500 InternalFailure 500"},
		{"DescribeLocker", 500, "ServerException", "500 ServerException 500"},
		{"DescribeLocker", 400, "LockerSealedException", "400 LockerSealedException 400"}, // without a message, and with members that have to be there
		{"DescribeLocker", 504, "", "503 ServiceUnavailable 503"},
		{"DescribeLocker", 413, "", "413 RequestEntityTooLargeException 413"},
		{"DescribeLocker", 409, "", "nothing says which code of AWS has the status 409"},
		{"DescribeLocker", 400, "NoSuchLocker", "the model has no error with this code for DescribeLocker"},
		{"DescribeLocker", 409, "LockerNotFoundException", "LockerNotFoundException has the status 404, and not 409"},
		{"", 404, "", "400 UnknownOperationException 404"},
	} {
		resp, err := c.Seal(tc.op, nil, tc.status, nil, map[string]any{"message": "x", "code": tc.code})
		if err != nil {
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s %d %s: %v", tc.op, tc.status, tc.code, err)
			}
			continue
		}
		if got := fmt.Sprint(resp.Status, " ", codeIn(resp), " ", c.Meaning(resp)); got != tc.want {
			t.Errorf("%s %d %s: got %s, want %s", tc.op, tc.status, tc.code, got, tc.want)
		}
		if tc.op != "" {
			r := request(tc.op, "{}")
			if got := listed(c.CheckResponse(r, c.Identify(r), resp)); got != "" {
				t.Errorf("%s %d %s: %s", tc.op, tc.status, tc.code, got)
			}
		}
	}
	for text, want := range map[string]string{"a.b#Code": "Code", "Code:http://x": "Code", "Code": "Code", "": ""} {
		if got := codeIn(response(400, `{"__type": "`+text+`"}`)); got != want {
			t.Errorf("%s: got %s", text, got)
		}
	}
	named := response(400, "")
	named.Header.Set("X-Amzn-Errortype", "Code:")
	if got := codeIn(named); got != "Code" {
		t.Errorf("in the header: got %s", got)
	}
}

func TestPages(t *testing.T) {
	c := lockers(t)
	if p := c.Paging("ListLockers"); p.Cursor != "nextToken" || p.Size != "maxResults" || p.Next != "/nextToken" || p.Max != 100 {
		t.Errorf("got %+v", p)
	}
	first := request("ListLockers", `{"state": "OPEN", "filter": {"sealed": true}}`)
	resp := response(200, `{"lockers": [{}], "nextToken": "abc"}`)
	if more, told := c.More("ListLockers", first, resp); !more || !told {
		t.Error("there is another page")
	}
	if more, told := c.More("ListLockers", first, response(200, `{"lockers": []}`)); more || !told {
		t.Error("there is no other page")
	}
	next := request("ListLockers", `{"nextToken": "abc", "filter": {"sealed": true}, "state": "OPEN"}`)
	m, before := c.Identify(next), c.Identify(first)
	if !m.NextPage || before.NextPage || m.Pages[0].Of != before.Pages[0].Of || !slices.ContainsFunc(c.Next("ListLockers", first, resp), func(lead string) bool { return slices.Contains(m.Leads, lead) }) {
		t.Errorf("got %+v after %+v", m, before)
	}
	if other := c.Identify(request("ListLockers", `{"state": "OPEN"}`)); other.Pages[0].Of == before.Pages[0].Of {
		t.Error("another filter is another list")
	}
}

func TestSelect(t *testing.T) {
	c := lockers(t)
	if has, ok := c.Selects("ListTagsForLocker", "id.arn"); !ok || strings.Join(has, " ") != "id.arn id.name" {
		t.Errorf("got %v", has)
	}
	if has, ok := c.Selects("ListLockers", "filter"); ok || strings.Join(has, " ") != "filter.rooms filter.sealed maxResults nextToken since state" {
		t.Errorf("got %v", has)
	}
	r := request("ListLockers", `{"filter": {"rooms": ["a", "b"], "sealed": true}, "since": 1768478400}`)
	for name, tc := range map[string]struct {
		want map[string]string
		fits bool
	}{
		"an item":  {map[string]string{"filter.rooms": "b"}, true},
		"all":      {map[string]string{"filter.rooms": "a", "filter.sealed": "true", "since": "2026-01-15T12:00:00Z"}, true},
		"one not":  {map[string]string{"filter.rooms": "a", "filter.sealed": "false"}, false},
		"no value": {map[string]string{"state": "OPEN"}, false},
	} {
		if got := c.Fits("ListLockers", r, codec.Match{}, tc.want); got != tc.fits {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestBuild(t *testing.T) {
	c := lockers(t)
	r, err := c.Build("ListLockers", map[string]any{"since": "2026-01-15T12:00:00Z", "maxResults": 5, "filter": map[string]any{"sealed": true}})
	if err != nil {
		t.Fatal(err)
	}
	if string(r.Body) != `{"filter":{"sealed":true},"maxResults":5,"since":1768478400}` || c.Identify(r).Op != "ListLockers" {
		t.Errorf("got %s", r.Body)
	}
	if r, err = c.Build("DescribeLocker", map[string]any{"lockerArn": nil}); err != nil || string(r.Body) != "{}" {
		t.Errorf("a wrong request is there to see what an emulator says to it: %v", err)
	}
	if _, err := c.Build("ListLockers", map[string]any{"since": "yesterday"}); err == nil || !strings.HasPrefix(err.Error(), "ListLockers: since ") {
		t.Errorf("got %v", err)
	}
	if _, err := c.Build("Other", nil); err == nil {
		t.Error("an operation that is not in the scope has a request")
	}
}

// What the conformance suite asks of a specification.
func TestWhatAClientCanTry(t *testing.T) {
	c := lockers(t)
	if got := strings.Join(c.Misfit("DescribeLocker", nil), ", "); !strings.HasPrefix(got, "lockerArn: required") {
		t.Errorf("got %s", got)
	}
	if got := c.Misfit("DescribeLocker", map[string]any{"lockerArn": arn}); got != nil {
		t.Errorf("got %v", got)
	}
	if got := strings.Join(c.Misfit("ListLockers", map[string]any{"state": "AJAR"}), ", "); !strings.HasPrefix(got, "state: enum") {
		t.Errorf("got %s", got)
	}
	if !c.Needs("DescribeLocker") || c.Needs("ListLockers") {
		t.Error("only the first needs a member")
	}
	params := c.Params("DescribeLocker")
	if len(params) != 1 || !params[0].Required || len(params[0].Invalid) == 0 || params[0].Invalid[0] != nil {
		t.Errorf("got %+v", params)
	}
	r, _ := c.Build("ListLockers", map[string]any{"since": "2026-01-15T12:00:00Z"})
	if v, was := c.Sent("ListLockers", r, "since"); !was || v != "2026-01-15T12:00:00Z" {
		t.Errorf("got %v", v)
	}
	if got := c.Errors("DescribeLocker"); slices.Contains(got, 429) || !slices.Contains(got, 404) {
		t.Errorf("got %v", got)
	}
	if !c.Declares("DescribeLocker", 403) || c.Declares("ListLockers", 404) || c.Declares("ListLockers", 204) {
		t.Error("every operation can refuse, and only one names a locker")
	}
}

func TestObjects(t *testing.T) {
	c := lockers(t)
	const locker = "com.example.locker#Locker"
	if !c.HasSchema(locker) || c.HasSchema("com.example.locker#Other") || c.HasSchema("com.example.locker.Locker") {
		t.Error("a shape is known by its id")
	}
	if got := listed(c.CheckObject(locker, map[string]any{"lockerArn": arn, "tags": 1, "createdAt": "2026-01-15"}, []string{"tags"})); !strings.HasPrefix(got, "res.body-invalid /createdAt") {
		t.Errorf("got %s", got)
	}
	if !c.IsText(locker, []string{"createdAt"}) || c.IsText(locker, []string{"weight"}) {
		t.Error("a time is a text in the plain form, and a weight is none")
	}
	if got := c.PlaceOf("DescribeLocker", 200, locker); got != "/locker" {
		t.Errorf("got %s", got)
	}
	has, lacks := c.Fields("DescribeLocker", response(200, `{"locker": {"state": "OPEN"}}`))
	if !slices.Contains(has, "/locker/state") || !slices.Contains(lacks, "/locker/createdAt") {
		t.Errorf("got %v and %v", has, lacks)
	}
	names := c.Names("DescribeLocker", 404)
	if !names["Message"] || !names["__type"] || names["locker"] || !c.Names("DescribeLocker", 0)["lockerArn"] {
		t.Errorf("got %v", names)
	}
}

func TestExample(t *testing.T) {
	c := lockers(t)
	got, repairs, ok := c.Example("DescribeLocker")
	locker, _ := got["locker"].(map[string]any)
	if !ok || locker["state"] != "CLOSED" || locker["createdAt"] != "2026-01-10T08:00:00Z" || len(repairs) == 0 {
		t.Fatalf("got %v, %v", got, repairs)
	}
	if wrong := c.CheckObject("com.example.locker#Locker", locker, nil); wrong != nil {
		t.Errorf("it does not fit its shape: %v", wrong)
	}
	if got, _, _ := c.Example("ListLockers"); got["nextToken"] != nil || got["lockers"] == nil {
		t.Errorf("there is no other page: %v", got)
	}
	if _, _, ok := c.Example("Other"); ok {
		t.Error("an operation that is not in the scope has an example")
	}
}

func TestATextForAPattern(t *testing.T) {
	for _, pattern := range []string{"", `^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:acme-endpoint/[a-zA-Z0-9-]+$`, `^arn:aws(-[a-z]+)*:cloudfront::[0-9]{12}:key-value-store\/[0-9a-fA-F-]{36}$`, `^(role|user)-.$`, `^x?[^a-z]{2,3}$`} {
		if text, ok := fitting(pattern, 2, 100); !ok {
			t.Errorf("%s: got %q", pattern, text)
		}
	}
	if _, ok := fitting("^a$", 5, 9); ok {
		t.Error("nothing fits that")
	}
}
