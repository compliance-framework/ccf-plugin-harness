package grpcwire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

func TestCodes(t *testing.T) {
	for i := range codesTable {
		c := Code(i)
		var theirs codes.Code
		if err := theirs.UnmarshalJSON([]byte(`"` + c.String() + `"`)); err != nil || int(theirs) != i {
			t.Errorf("%d is %s, and gRPC has %v, %v", i, c, theirs, err)
		}
		if back, ok := CodeNamed(c.String()); !ok || back != c {
			t.Errorf("%s is %d", c, back)
		}
	}
	for want, statuses := range map[Code][]int{0: {200, 204}, 2: {302, 599}, 3: {400, 422}, 4: {504}, 5: {404}, 6: {409}, 7: {403}, ResourceExhausted: {429}, Unimplemented: {501}, 13: {500}, Unavailable: {503}, Unauthenticated: {401}, 1: {499}} {
		for _, s := range statuses {
			if got := CodeOf(s); got != want {
				t.Errorf("%d is %s, want %s", s, got, want)
			}
		}
	}
	for text, want := range map[string]int{"0": 200, "5": 404, "9": 400, "16": 401, "17": 0, "-1": 0, "": 0, "05": 0, "OK": 0} {
		if c, ok := ParseCode(text); ok != (want != 0) || ok && c.HTTP() != want {
			t.Errorf("%q is %s with %d, %v", text, c, c.HTTP(), ok)
		}
	}
	if Code(99).HTTP() != 500 || Code(99).String() != "code 99" {
		t.Error("a code that there is not")
	}
}

func TestFrames(t *testing.T) {
	body := Frame(Frame(nil, []byte("one")), nil)
	got, err := Unframe(body)
	if err != nil || len(got) != 2 || string(got[0].Data) != "one" || len(got[1].Data) != 0 || got[0].Compressed {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := Unframe(nil); got != nil || err != nil {
		t.Errorf("nothing gives %v, %v", got, err)
	}
	packed := bytes.Clone(body)
	packed[0] = 1
	if got, err := Unframe(packed); err != nil || !got[0].Compressed {
		t.Errorf("a compressed one: %v, %v", got, err)
	}
	packed[0] = 2
	for _, bad := range [][]byte{body[:3], body[:7], body[:len(body)-1], packed, {0, 255, 255, 255, 255}} {
		if _, err := Unframe(bad); !errors.Is(err, ErrFrame) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestTexts(t *testing.T) {
	for text, want := range map[string]string{"no such crate": "no such crate", "100%": "100%25", "ä\n": "%C3%A4%0A"} {
		if got := EncodeText(text); got != want || DecodeText(got) != text {
			t.Errorf("%q is %q, and back %q", text, got, DecodeText(got))
		}
	}
	for text, want := range map[string]string{"%zz%2": "%zz%2", "%FF": "\uFFFD"} {
		if got := DecodeText(text); got != want {
			t.Errorf("%q is %q", text, got)
		}
	}
	for media, want := range map[string]bool{"application/grpc": true, "application/grpc+proto": true, "Application/GRPC; a=b": true, "application/grpc-web": false, "application/json": false, "": false} {
		if IsCall(media) != want {
			t.Errorf("%s: %v", media, !want)
		}
	}
}

// A client of grpc-go reads what this package writes, and this package what the client writes.
func TestWithAClient(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		frames, bad := Unframe(body)
		w.Header().Set("Content-Type", MediaType)
		w.Header().Set("Trailer", StatusTrailer+", "+MessageTrailer)
		if err != nil || bad != nil || len(frames) != 1 || !IsCall(r.Header.Get("Content-Type")) {
			w.Header().Set(StatusTrailer, "13")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/Refuse") {
			w.Header().Set(StatusTrailer, "5")
			w.Header().Set(MessageTrailer, EncodeText("kein Ärger, 100%"))
			return
		}
		_, _ = w.Write(Frame(nil, frames[0].Data))
		w.Header().Set(StatusTrailer, "0")
	})
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Handler: handler, Protocols: protocols, ReadHeaderTimeout: time.Minute}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	client, err := grpc.NewClient("passthrough:///"+l.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var got wrapperspb.StringValue
	if err := client.Invoke(ctx, "/a.B/Echo", wrapperspb.String("hello"), &got); err != nil || got.Value != "hello" {
		t.Errorf("got %q, %v", got.Value, err)
	}
	if err := client.Invoke(ctx, "/a.B/Refuse", wrapperspb.String("hello"), &got); status.Code(err) != codes.NotFound || status.Convert(err).Message() != "kein Ärger, 100%" {
		t.Errorf("got %v", err)
	}
}

// A client looks for the status behind the body, and among the headers only when nothing follows them.
func TestEnding(t *testing.T) {
	five, zero := http.Header{StatusTrailer: {"5"}}, http.Header{StatusTrailer: {"0"}}
	for name, tc := range map[string]struct {
		header, trailer http.Header
		body            string
		want            Code
		ok              bool
	}{
		"behind the body":         {nil, five, "x", 5, true},
		"in the headers":          {five, nil, "", 5, true},
		"a trailer that is empty": {five, http.Header{StatusTrailer: nil}, "", 5, true},
		"in both":                 {zero, five, "", 5, true},
		"before a body":           {zero, nil, "x", Unknown, false},
		"there twice":             {nil, http.Header{StatusTrailer: {"0", "5"}}, "", Unknown, false},
		"no number":               {nil, http.Header{StatusTrailer: {"x"}}, "", Unknown, false},
		"nowhere":                 {nil, nil, "", Unknown, false},
	} {
		if got, ok := CodeOfEnding(Ending(tc.header, tc.trailer, []byte(tc.body))); ok != tc.ok || ok && got != tc.want {
			t.Errorf("%s: got %v, %v", name, got, ok)
		}
	}
}
