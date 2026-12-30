package protobuf

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestManyFindings(t *testing.T) {
	c := newCodec(t)
	var body []byte
	var query []string
	for i := range maxFindings + 10 {
		body = append(body, number(protowire.Number(1000+i), 1)...)
		query = append(query, fmt.Sprintf("x%d=1", i))
	}
	req := call(list, append(message(t, c, list, false, `{"parent": "depots/north"}`), body...))
	if got := c.CheckRequest(req, c.Identify(req)); len(got) != maxFindings {
		t.Errorf("there are %d findings", len(got))
	}
	req = rest(crates+"?"+strings.Join(query, "&"), "")
	if got := c.CheckRequest(req, c.Identify(req)); len(got) != maxFindings {
		t.Errorf("over REST there are %d findings", len(got))
	}
}

func TestDeepMessages(t *testing.T) {
	c, _ := yardCodec(t)
	const move = "yard.v1.Yard/Move"
	trucks := func(n int) []byte {
		var out []byte
		for range n {
			out = inside(9, out)
		}
		return out
	}
	loads := func(n int) []byte {
		out := []byte{}
		for range n {
			out = inside(5, append(inside(1, []byte("a/yard.v1.Truck")), inside(2, out)...))
		}
		return out
	}
	for name, tc := range map[string]struct {
		data []byte
		want []string
	}{
		"as deep as can be":   {trucks(maxDepth - 1), nil},
		"deeper":              {trucks(maxDepth + 1), []string{"res.body-invalid body: has a message that cannot be read"}},
		"loads in loads":      {loads(maxAny), nil},
		"too many of them":    {loads(maxAny + 1), []string{"res.body-invalid body: has messages in each other that are too many"}},
		"deep in a load":      {inside(5, append(inside(1, []byte("a/yard.v1.Truck")), inside(2, trucks(maxDepth+1))...)), []string{"res.body-invalid /load/0: has a message that cannot be read"}},
		"many beside another": {append(loads(1), loads(maxAny+1)...), []string{"res.body-invalid body: has messages in each other that are too many"}},
		"many in a map":       {inside(4, append(inside(1, []byte("a")), inside(2, loads(maxAny+1))...)), []string{"res.body-invalid body: has messages in each other that are too many"}},
	} {
		req, resp := call(move, nil), answer(fine, tc.data)
		same(t, name, c.CheckResponse(req, c.Identify(req), resp), tc.want...)
		if _, seen := c.View(move, req, resp); (seen.Body == nil) != (len(tc.want) > 0 && strings.Contains(tc.want[0], " body: ")) {
			t.Errorf("%s: the view has %d bytes", name, len(seen.Body))
		}
	}
	whole := must(proto.Marshal(&statuspb.Status{Code: 5, Details: []*anypb.Any{{TypeUrl: "a/yard.v1.Truck", Value: loads(maxAny + 1)}}}))
	resp := answer(map[string]string{"Grpc-Status": "5", "Grpc-Status-Details-Bin": base64.RawStdEncoding.EncodeToString(whole)})
	req := call(move, nil)
	c.operations[move].Errors = []int{404}
	same(t, "details", c.CheckResponse(req, c.Identify(req), resp), "res.error-envelope trailer/grpc-status-details-bin/details/0: has messages in each other that are too many")
	if _, seen := c.View(move, req, resp); !strings.HasSuffix(string(seen.Body), `"details":[{"@type":"a/yard.v1.Truck"}],"message":"","status":"NOT_FOUND"}}`) {
		t.Errorf("the view is %s", seen.Body)
	}
	// JSON that is too deep says so once, where it is.
	deep := strings.Repeat(`{"pulledBy":`, 3*maxDepth) + `{"x":1}` + strings.Repeat("}", 3*maxDepth)
	value, _ := parsed([]byte(deep))
	if _, broken := c.encode(c.message("yard.v1.Truck"), value); len(broken) != 1 || broken[0].Rule != "stands in too many others" || strings.Count(broken[0].At, "/") != maxDepth+1 {
		t.Errorf("got %+v", broken)
	}
}
