package proxy

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// A key of Google is a credential for every one of its APIs, whatever the plan says of its auth. It fails the run, and no file
// has it, wherever a client puts it.
func TestAKeyOfGoogle(t *testing.T) {
	const alnum = "aB3dE5gH7jK9mN1pQ2sT4vW6xY8zA0cD-_F"
	for level, name := range map[report.Level]string{report.Debug: "debug", report.Info: "info", report.Warn: "warn"} {
		for place, tc := range map[string]struct {
			target, header, value string
			rest                  bool
		}{
			"the header of a key":          {"", "x-goog-api-key", "AI" + "za" + alnum, false},
			"other metadata":               {"", "x-trace", "ya" + "29.a0" + alnum, false},
			"binary metadata":              {"", "x-trace-bin", base64.RawStdEncoding.EncodeToString([]byte("ya" + "29.a0" + alnum)), false},
			"the header of a key, by REST": {"", "x-goog-api-key", "AI" + "za" + alnum, true},
			"other metadata, by REST":      {"", "x-trace", "ya" + "29.a0" + alnum, true},
			"the query":                    {"?key=" + "AI" + "za" + alnum, "x-trace", "a trace", true},
		} {
			dir := filepath.Join(t.TempDir(), "out")
			d := startDepot(t, func(o *Options) {
				w, err := report.New(dir, report.Options{Scope: o.Folder.Scope, Config: o.Folder.Config, SignIn: o.Folder.SignIn, FailOn: "bar", Level: level})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = w.Close() })
				o.Report = w
			})
			d.dir = dir
			if tc.rest {
				if status, _, _ := d.call(t, "GET /v1/depots/north/crates"+tc.target, tc.header+": "+tc.value); status != http.StatusUnauthorized {
					t.Errorf("%s: the answer has the status %d", place, status)
				}
			} else {
				ctx := metadata.AppendToOutgoingContext(signedIn(t.Context()), strings.TrimSuffix(tc.header, "-bin"), tc.value)
				if tc.header == "x-trace-bin" { // the library encodes it
					raw, _ := base64.RawStdEncoding.DecodeString(tc.value)
					ctx = metadata.AppendToOutgoingContext(signedIn(t.Context()), tc.header, string(raw))
				}
				if err := d.dial(t, "TLS").Invoke(ctx, "/"+getCrate, d.message(t, getCrate, false, `{"name": "depots/north/crates/a"}`), d.message(t, getCrate, true, `{}`)); status.Code(err) != codes.Unauthenticated {
					t.Errorf("%s: the client has %v", place, err)
				}
			}
			if got := d.ends(t); !slices.ContainsFunc(got.Reasons, func(why string) bool { return strings.Contains(why, contract.ReqForeignCredential) }) || d.stub.count() != 0 {
				t.Errorf("%s, %s: %+v, and the emulator got %d requests", name, place, got, d.stub.count())
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) == 0 {
				t.Fatal(err)
			}
			for _, f := range files {
				if text, err := os.ReadFile(filepath.Join(dir, f.Name())); err != nil || strings.Contains(string(text), alnum[:20]) || strings.HasSuffix(tc.header, "-bin") && strings.Contains(string(text), tc.value) {
					t.Errorf("%s, %s: %s has the key, %v", name, place, f.Name(), err)
				}
			}
		}
	}
}

// What is wrong with a request before anybody can read it does not make a key in its address less of one.
func TestAKeyInTheAddressOfHalfARequest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	d := startDepot(t, func(o *Options) {
		w, err := report.New(dir, report.Options{Scope: o.Folder.Scope, Config: o.Folder.Config, SignIn: o.Folder.SignIn, FailOn: "bar", Level: report.Debug})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close() })
		o.Report = w
	})
	d.dir = dir
	c, err := net.Dial("tcp", d.Address())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "GET /v1/depots/north/crates?key=a-key-of-no-known-shape HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	d.ends(t)
	if r := d.lastRecord(t); r.Error != "request-incomplete" || !slices.Equal(r.Request.Values.Query["key"], []string{"[redacted]"}) {
		t.Errorf("got %s with %v", r.Error, r.Request.Values)
	}
}

// One byte beside a token that is no text makes the bytes of a field unreadable in the report, and the token no less real.
func TestARealTokenAmongBytes(t *testing.T) {
	for _, beside := range []string{"\x00 ", "\xff "} {
		plain := beside + strings.Repeat("a line of a file\n", 40) + "gh" + "p_" + strings.Repeat("a1B2", 9) // long enough to be compressed
		for _, how := range []string{"gRPC", "gzip", "REST", "REST, base64url"} {
			d := startDepot(t, func(o *Options) {
				s := o.Folder.Specs["depot"]
				s.SubsetData = bytes.Replace(s.SubsetData, []byte("int32 page_size = 2;"), []byte("int32 page_size = 2; bytes filter = 9;"), 1)
			})
			d.stub.does(reply(http.StatusOK, "{}"))
			var got bool
			switch encoding := base64.StdEncoding; how {
			case "REST, base64url":
				encoding = base64.URLEncoding
				fallthrough
			case "REST":
				status, _, _ := d.call(t, "GET /v1/depots/north/crates?filter="+url.QueryEscape(encoding.EncodeToString([]byte(plain))))
				got = status == http.StatusUnauthorized
			default:
				var options []grpc.CallOption
				if how == "gzip" {
					options = append(options, grpc.UseCompressor("gzip"))
				}
				m := d.message(t, listCrates, false, `{"parent": "depots/north"}`)
				m.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 9, protowire.BytesType), plain)) // the depot of the test has no such field
				got = status.Code(d.dial(t, "TLS").Invoke(signedIn(t.Context()), "/"+listCrates, m, d.message(t, listCrates, true, `{}`), options...)) == codes.Unauthenticated
			}
			if kinds := kinds(d.lastRecord(t)); !got || kinds != contract.ReqForeignCredential || d.stub.count() != 0 {
				t.Errorf("%q over %s: refused: %v, with %q", beside, how, got, kinds)
			}
		}
	}
}
