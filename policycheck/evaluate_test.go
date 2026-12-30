package policycheck

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
)

// late finds an alert that is older than two days, and on a Saturday three.
const late = `package compliance_framework.late

title := "No alert is late"

days := 3 if time.weekday(time.now_ns()) == "Saturday"

else := 2

skip_reason := "there are no alerts" if count(input.alerts) == 0

violation contains {"id": "alert_late"} if {
	some alert in input.alerts
	time.parse_rfc3339_ns(alert.created_at) < time.now_ns() - (days * 86400000000000)
}
`

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for name, text := range files {
		if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(text))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func at(t *testing.T, text string) time.Time {
	t.Helper()
	out, err := time.Parse(time.RFC3339, text)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// one evaluates the files on an input, at some times.
func one(t *testing.T, files map[string]string, input, data string, times ...string) (Bundle, []Outcome) {
	t.Helper()
	req := Request{Protocol: Protocol, Bundles: map[string][]byte{"b": archive(t, files)}, Documents: map[string]json.RawMessage{"in": json.RawMessage(input)}}
	e := Evaluation{Bundle: "b", Input: "in"}
	if data != "" {
		req.Documents["data"], e.Data = json.RawMessage(data), "data"
	}
	for _, text := range times {
		e.Times = append(e.Times, at(t, text))
	}
	if times != nil {
		req.Evaluations = []Evaluation{e}
	}
	resp, err := Evaluate(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if times == nil {
		return resp.Bundles["b"], nil
	}
	return resp.Bundles["b"], resp.Evaluations[0]
}

func statuses(list []Outcome) (out []string) {
	for _, o := range list {
		if o.Problem != nil {
			out = append(out, o.Problem.Code)
		}
		for _, p := range o.Packages {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(p.Name, "compliance_framework.")+" "+p.Status+" "+strings.Join(p.Violations, " ")))
		}
	}
	return out
}

func TestTheTimeIsThatOfTheRequest(t *testing.T) {
	const input = `{"alerts": [{"created_at": "2026-01-14T09:00:00Z"}]}`
	_, got := one(t, map[string]string{"late.rego": late}, input, "",
		"2026-01-16T09:00:00Z", "2026-01-16T09:00:01Z", "2026-01-17T09:00:00Z", "2026-01-17T09:00:01Z", "2026-01-18T00:00:00Z")
	want := []string{"late satisfied", "late not-satisfied alert_late", "late satisfied", "late not-satisfied alert_late", "late not-satisfied alert_late"}
	if !slices.Equal(statuses(got), want) {
		t.Errorf("got %q, want %q", statuses(got), want)
	}
	if _, got = one(t, map[string]string{"late.rego": late}, `{"alerts": []}`, "", "2026-01-16T09:00:00Z"); !slices.Equal(statuses(got), []string{"late skipped"}) {
		t.Errorf("without alerts it gives %q", statuses(got))
	}
}

func TestABundleIsReadAsTheAgentDoes(t *testing.T) {
	files := map[string]string{
		"a/late.rego":      late,
		"a/late_test.rego": "package compliance_framework.late_test\n\ntest_it if http.send({\"method\": \"get\", \"url\": \"x\"})\n",
		"lib.rego":         "package ccf_libs.x\n\nlimit := data.limits.most\n",
		"data.json":        `{"limits": {"most": 1, "least": 5}}`,
		"count.rego": "package compliance_framework.many\n\ntitle := \"Not many\"\n\nviolation contains {\"id\": sprintf(\"over_%v\", [data.limits.least])} if count(input.alerts) > data.ccf_libs.x.limit\n\n" +
			"violation contains {\"id\": \"digits\"} if input.id == 12345678901234567890\n",
		"untitled.rego": "package compliance_framework.untitled\n\nviolation contains {\"title\": \"no id\"}\n",
	}
	input := `{"id": 12345678901234567890, "alerts": [{"created_at": "2026-01-16T00:00:00Z"}, {"created_at": "2026-01-16T00:00:00Z"}]}`
	b, got := one(t, files, input, "", "2026-01-16T09:00:00Z")
	if want := []string{"ccf_libs.x", "compliance_framework.late", "compliance_framework.many", "compliance_framework.untitled"}; !slices.Equal(slices.Sorted(maps.Keys(b.Packages)), want) || b.Packages["compliance_framework.late"].Clock != nil || !slices.Contains(b.Literals, "digits") || slices.Contains(b.Literals, "over_5") {
		t.Errorf("the bundle has %+v and %q", b.Packages, b.Literals)
	}
	if want := []string{"late satisfied", "many not-satisfied digits over_5", "untitled not-satisfied"}; !same(statuses(got), want) {
		t.Errorf("got %q, want %q", statuses(got), want)
	}
	for _, p := range got[0].Packages {
		if (p.Problem != "") != (p.Name == "compliance_framework.untitled") {
			t.Errorf("%s has the problem %q", p.Name, p.Problem)
		}
	}
	// The policy data is laid over the data of the bundle, and leaves the rest of it.
	if _, got = one(t, files, input, `{"limits": {"most": 2}}`, "2026-01-16T09:00:00Z"); !same(statuses(got), []string{"late satisfied", "many not-satisfied digits", "untitled not-satisfied"}) {
		t.Errorf("with policy data it gives %q", statuses(got))
	}
}

func same(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func TestAPolicyThatReachesOutIsNotEvaluated(t *testing.T) {
	files := map[string]string{
		"late.rego": late,
		"out.rego":  "package compliance_framework.out\n\ntitle := \"x\"\n\nviolation contains {\"id\": \"x\"} if {\n\thttp.send({\"method\": \"get\", \"url\": \"http://127.0.0.1:1\"}).status_code == 200\n}\n",
		"look.rego": "package compliance_framework.look\n\ntitle := \"x\"\n\na := net.lookup_ip_addr(\"localhost\")\n",
	}
	_, got := one(t, files, `{"alerts": []}`, "", "2026-01-16T09:00:00Z")
	if p := got[0].Problem; p == nil || *p != (Problem{"sandbox", "calls net.lookup_ip_addr, which reaches outside, and the harness evaluates without a way out", "look.rego", 5}) {
		t.Errorf("it gives %+v", p)
	}
}

// What an evaluation here cannot repeat is no outcome. What it can repeat goes on.
func TestCallsThatCannotBeRepeated(t *testing.T) {
	var asked atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			_ = conn.Close()
		}
	}()
	defer func() {
		_ = listener.Close()
		<-stopped
		if n := asked.Load(); n > 0 {
			t.Errorf("%d calls went out", n)
		}
	}()
	remote, input := `{"$ref": "http://`+listener.Addr().String()+`/s.json"}`, `{}`
	for name, tc := range map[string]struct {
		body, input, data string
		sandbox, clock    bool
	}{
		"a remote schema":            {`x if json.match_schema({}, ` + remote + `)[0]`, input, "", true, false},
		"one as a text":              {"x if json.verify_schema(`" + remote + "`)[0]", input, "", true, false},
		"deep in it":                 {`x if json.match_schema({}, {"properties": {"a": [` + remote + `]}})[0]`, input, "", true, false},
		"in a file":                  {`x if json.match_schema({}, {"$ref": "file:///etc/x.json"})[0]`, input, "", true, false},
		"by a name":                  {`s := ` + remote + "\n\nx if json.match_schema({}, s)[0]", input, "", true, false},
		"with an address by a name":  {`x if json.match_schema({}, {"$ref": input.a})[0]`, input, "", true, false},
		"in the input":               {`x if json.match_schema({}, input.s)[0]`, `{"s": ` + remote + `}`, "", true, false},
		"as a text in the input":     {`x if json.match_schema({}, input.s)[0]`, `{"s": ` + strconv.Quote(remote) + `}`, "", true, false},
		"in the policy data":         {`x if json.match_schema({}, data.s)[0]`, input, `{"s": ` + remote + `}`, true, false},
		"in the head of a rule":      {`x[http.send({"method": "get", "url": "http://127.0.0.1:1"}).status_code] if input.a`, input, "", true, false},
		"in the place of a function": {`x if json.is_valid(input.s) with json.is_valid as json.verify_schema`, `{"s": ` + remote + `}`, "", true, false},
		"a schema of its own":        {`x if json.match_schema({}, {"$ref": "#/definitions/a", "definitions": {"a": {"required": ["b"]}}})[0]`, input, "", false, false},
		"one in the input":           {`x if json.match_schema({}, input.s)[0]`, `{"s": {"required": ["b"]}}`, "", false, false},
		"a literal beside a remote":  {`x if json.match_schema(input, {"required": ["b"]})[0]`, `{"s": ` + remote + `}`, "", false, false},
		"certificates today":         {`x if crypto.x509.parse_and_verify_certificates("")[0]`, input, "", false, true},
		"options by a name":          {"o := {\"CurrentTime\": 1}\n\nx if crypto.x509.parse_and_verify_certificates_with_options(\"\", o)[0]", input, "", false, true},
		"options without a time":     {`x if crypto.x509.parse_and_verify_certificates_with_options("", {"DNSName": "a"})[0]`, input, "", false, true},
		"certificates at a time":     {`x if crypto.x509.parse_and_verify_certificates_with_options("", {"CurrentTime": time.now_ns()})[0]`, input, "", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			b, got := one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle := \"x\"\n\n" + tc.body + "\n"}, tc.input, tc.data, "2026-01-16T09:00:00Z")
			if b.Problem != nil {
				t.Fatalf("%+v", b.Problem)
			}
			if p := got[0].Problem; (p != nil) != tc.sandbox || p != nil && (p.Code != "sandbox" || p.Row < 5) {
				t.Errorf("got %+v", p)
			}
			if d := b.Packages["compliance_framework.a"].Clock; (d != nil) != tc.clock {
				t.Errorf("of the clock: %+v", d)
			}
		})
	}
}

// What another package of the bundle calls is no matter, unless the policy comes to it, by whatever way.
func TestWhatAPolicyComesTo(t *testing.T) {
	const lib = `package ccf_libs.x

roll := rand.intn("a", 3)

expired(pem) if crypto.x509.parse_and_verify_certificates(pem)[0]

deep := y if { y := later(1) }

later(x) := z if { z := time.now_ns() + x }

token(t) := io.jwt.decode_verify(t, {"secret": "a"})

token_at(t) := io.jwt.decode_verify(t, {"secret": "a", "time": 5})

fixed(x) := x

zero := 0

day(x) := time.weekday(x)
`
	for name, tc := range map[string]struct {
		body, want string // the kinds
	}{
		"nothing":                       {`x := data.ccf_libs.x.fixed(1)`, ""},
		"itself":                        {`x := rand.intn("a", 1)`, "chance"},
		"a rule elsewhere":              {`x := data.ccf_libs.x.roll`, "chance"},
		"a function elsewhere":          {`x if data.ccf_libs.x.expired(input.pem)`, "clock"},
		"the whole of a package":        {`x := data.ccf_libs.x`, "chance clock zone"},
		"in brackets":                   {`violation[{"id": data.ccf_libs.x.roll}] if input.a`, "chance"},
		"a rule by a name in the input": {`x := data.ccf_libs.x[input.name]`, "chance clock zone"},
		"in an else":                    {"x := 1 if input.a\n\nelse := 2 if input.b\n\nelse := data.ccf_libs.x.roll", "chance"},
		"in the place of a function":    {`x if data.ccf_libs.x.fixed(1) with data.ccf_libs.x.fixed as data.ccf_libs.x.expired`, "clock"},
		"a function that nobody calls":  {`f(x) := data.ccf_libs.x.roll + x`, ""},

		"a skip by the input":              {`skip_reason := "n" if input.archived`, ""},
		"beside the time":                  {"skip_reason := \"n\" if input.archived\n\nviolation contains {\"id\": \"x\"} if time.now_ns() > 5", ""},
		"a skip by the time":               {`skip_reason := "n" if time.now_ns() > 5`, "skip"},
		"by a rule":                        {"skip_reason := \"n\" if open\n\nopen if data.ccf_libs.x.deep > 5", "skip"},
		"by a function":                    {`skip_reason := "n" if data.ccf_libs.x.later(input.a) > 5`, "skip"},
		"in its else":                      {"skip_reason := \"n\" if input.a\n\nelse := \"m\" if time.now_ns() > 5", "skip"},
		"in a comprehension":               {`skip_reason := concat("", [x | some x in ["a"]; time.now_ns() > 5])`, "skip"},
		"by a default":                     {"default skip_reason := \"\"\n\nskip_reason := \"n\" if time.now_ns() > 5", "skip"},
		"by a token":                       {`skip_reason := "n" if data.ccf_libs.x.token(input.t)[0]`, "skip"},
		"by a token at a time":             {`skip_reason := "n" if data.ccf_libs.x.token_at(input.t)[0]`, ""},
		"by a certificate":                 {`skip_reason := "n" if data.ccf_libs.x.expired(input.pem)`, "clock skip"},
		"by chance":                        {`skip_reason := "n" if data.ccf_libs.x.roll == 1`, "chance skip"},
		"by a time in the place of a rule": {`skip_reason := "n" if data.ccf_libs.x.zero > 5 with data.ccf_libs.x.zero as time.now_ns()`, "skip"},

		"with capital letters":     {`Skip_Reason := "n" if time.now_ns() > 5`, "skip"},
		"with a name of the input": {"x[k] := 1 if { some k in input.a; time.now_ns() > 5 }", ""},
		"labels by the time":       {`labels := {"window": "open"} if time.now_ns() > 5`, "labels"},
		"one label by the time":    {"labels[k] := v if { k := \"a\"; v := sprintf(\"%d\", [data.ccf_libs.x.later(1)]) }", "labels"},
		"labels by the input":      {`labels := {"window": input.a}`, ""},

		"a zone":                       {`x := time.weekday([time.now_ns(), "Europe/Berlin"])`, ""},
		"no zone":                      {`x := time.weekday(time.now_ns())`, ""},
		"a zone that is a number less": {`x := time.date(time.now_ns() - 5)`, ""},
		"the zone Local":               {`x := time.weekday([time.now_ns(), "Local"])`, "zone"},
		"a zone by a name":             {"tz := \"Local\"\n\nx := time.weekday([time.now_ns(), tz])", "zone"},
		"a zone in the data":           {`x := time.weekday([time.now_ns(), data.cfg.tz])`, "zone"},
		"a zone in a list by a name":   {`x := data.ccf_libs.x.day([time.now_ns(), "Local"])`, "zone"},
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := one(t, map[string]string{"lib.rego": lib, "a.rego": "package compliance_framework.a\n\n" + tc.body + "\n", "b.rego": "package compliance_framework.b\n\nx := data.ccf_libs.x.roll\n"}, `{}`, "")
			if b.Problem != nil {
				t.Fatalf("%+v", b.Problem)
			}
			p, got := b.Packages["compliance_framework.a"], []string{}
			for _, kind := range []struct {
				name string
				d    *Denied
			}{{"chance", p.Chance}, {"clock", p.Clock}, {"zone", p.Zone}, {"skip", p.Skip}, {"labels", p.Labels}} {
				if kind.d != nil {
					got = append(got, kind.name)
				}
			}
			if strings.Join(got, " ") != tc.want || p.Files != 1 {
				t.Errorf("got %q of %+v, want %q", got, p, tc.want)
			}
			if b.Packages["compliance_framework.b"].Chance == nil {
				t.Error("the other package does not come to its call")
			}
		})
	}
}

// The agent evaluates a package with all that is below it, and once for each file.
func TestAPackageInManyFiles(t *testing.T) {
	files := map[string]string{
		"a.rego":      "package compliance_framework.a\n\ntitle := \"x\"\n",
		"a2.rego":     "package compliance_framework.a\n\nskip_reason := \"n\" if time.now_ns() < 5\n",
		"a_test.rego": "package compliance_framework.a\n\ntest_x if rand.intn(\"a\", 1) == 0\n",
		"below.rego":  "package compliance_framework.a.below\n\nx := rand.intn(\"a\", 1)\n",
		"set.rego":    "package compliance_framework.c\n\nx := 1\n",
		"above.rego":  "package compliance_framework\n\nc.skip_reason := \"n\" if time.now_ns() < 5\n",
	}
	b, got := one(t, files, `{}`, "", "2026-01-16T09:00:00Z")
	if p := b.Packages["compliance_framework.a"]; p.Files != 2 || p.Chance == nil || p.Chance.File != "below.rego" || p.Skip == nil || p.Skip.File != "a2.rego" || p.Skip.Row != 3 {
		t.Errorf("the package has %+v", p)
	}
	if p := b.Packages["compliance_framework.c"]; p.Files != 1 || p.Skip == nil || p.Skip.File != "above.rego" {
		t.Errorf("one whose skip_reason stands in the package above has %+v", p)
	}
	n := 0
	for _, p := range got[0].Packages {
		if p.Name == "compliance_framework.a" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("it is evaluated %d times: %+v", n, got[0])
	}
}

// The agent loads the files with tests as well, so a policy can use what is in them. Of the others nothing is said, also when they
// have something that no evaluation here could.
func TestAPolicyThatUsesARuleOfATest(t *testing.T) {
	const pkg = "package compliance_framework.a\n\ntitle := \"x\"\n\n"
	const calls = "test_out if http.send({\"method\": \"get\", \"url\": \"http://127.0.0.1:1\"}).status_code == 200\n\ntest_chance if rand.intn(\"a\", 9) == 1\n\ntest_schema if json.match_schema({}, {\"$ref\": \"http://127.0.0.1:1/x.json\"})[0]\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string // the outcome
	}{
		"a rule of another package": {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if data.h.on`, "h_test.rego": "package h\n\non := true\n"}, "a not-satisfied x"},
		"a function of it":          {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if data.h.on(1)`, "h_test.rego": "package h\n\non(x) if x == 1\n"}, "a not-satisfied x"},
		"by way of a library":       {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if data.lib.on`, "lib.rego": "package lib\n\non if data.h.on\n", "h_test.rego": "package h\n\non := true\n"}, "a not-satisfied x"},
		"by way of another test":    {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if data.h.on`, "h_test.rego": "package h\n\non := data.i.on\n\ntest_x if data.j.f(1)\n", "i_test.rego": "package i\n\non := true\n", "j_test.rego": "package j\n\nf(x) := x\n"}, "a not-satisfied x"},
		"by a name in the input":    {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if data.h[input.name]`, "h_test.rego": "package h\n\non := true\n"}, "a not-satisfied x"},
		"a rule of its own package": {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if limit < 5`, "a_test.rego": "package compliance_framework.a\n\nlimit := 1\n"}, "a not-satisfied x"},
		"a violation in the tests":  {map[string]string{"a.rego": pkg, "a_test.rego": "package compliance_framework.a\n\nviolation contains {\"id\": \"x\"}\n"}, "a not-satisfied x"},
		"tests that call out":       {map[string]string{"a.rego": pkg, "a_test.rego": "package compliance_framework.a\n\n" + calls}, "a satisfied"},
		"values for the tests":      {map[string]string{"a.rego": pkg, "a_test.rego": "package compliance_framework.a\n\nmock := rand.intn(\"a\", 2)\n\n" + calls}, "a satisfied"},
		"a used one that calls out": {map[string]string{"a.rego": pkg + `violation contains {"id": "x"} if data.h.on`, "h_test.rego": "package h\n\non := true\n\n" + calls}, "sandbox"},
		"a package of tests alone":  {map[string]string{"a.rego": pkg, "h_test.rego": "package compliance_framework.h\n\ntitle := \"x\"\n"}, "a satisfied"},
	} {
		b, got := one(t, tc.files, `{"name": "on"}`, "", "2026-01-16T09:00:00Z")
		if statuses(got) == nil || !slices.Equal(statuses(got), []string{tc.want}) {
			t.Errorf("%s: got %q of %+v, want %q", name, statuses(got), got, tc.want)
		}
		if p, ok := b.Packages["compliance_framework.a"]; !ok || p.Files != 1 || p.Chance != nil || len(b.Packages) > 2 || b.Packages["compliance_framework.h"].Files > 0 {
			t.Errorf("%s: the packages are %+v", name, b.Packages)
		}
	}
}

// The labels of a policy go over those of the plugin, and can be others at another time.
func TestTheLabelsOfAPolicy(t *testing.T) {
	_, got := one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle := \"x\"\n\nlabels := {\"window\": \"open\"} if time.now_ns() < time.parse_rfc3339_ns(\"2026-01-17T00:00:00Z\")\n"}, `{}`, "", "2026-01-16T09:00:00Z", "2026-01-18T09:00:00Z")
	if a, b := got[0].Packages[0].Labels, got[1].Packages[0].Labels; a["window"] != "open" || len(b) != 0 {
		t.Errorf("got %q and %q", a, b)
	}
}

// The outcome says what the zone Local was, when that text is where the policy can have taken it from.
func TestTheZoneLocal(t *testing.T) {
	before := time.Local
	time.Local = time.FixedZone("x", 14*3600)
	t.Cleanup(func() { time.Local = before })
	const by = "x := time.weekday([time.now_ns(), data.cfg.tz]) if input\n\n"
	for name, tc := range map[string]struct {
		body, input, data string
		local             bool
	}{
		"in the call":           {`violation contains {"id": time.weekday([time.now_ns(), "Local"])}`, `{}`, "", true},
		"by a name":             {"tz := \"Local\"\n\nviolation contains {\"id\": time.weekday([time.now_ns(), tz])}", `{}`, "", true},
		"in the data":           {`violation contains {"id": time.weekday([time.now_ns(), data.cfg.tz])}`, `{}`, `{"cfg": {"tz": "Local"}}`, true},
		"in the input":          {`violation contains {"id": time.weekday([time.now_ns(), input.at.tz[0]])}`, `{"at": {"tz": ["Local"]}}`, "", true},
		"another in the data":   {by, `{}`, `{"cfg": {"tz": "UTC"}}`, false},
		"the name of a place":   {by, `{"place": "Local office"}`, `{"cfg": {"tz": "UTC"}}`, false},
		"a word, and no zone":   {`x if input.kind == "Local"`, `{"kind": "Local"}`, "", false},
		"a word beside a clock": {"x if { input.kind == \"Local\"; time.weekday(time.now_ns()) == \"Sunday\" }", `{"kind": "Local"}`, "", false},
	} {
		_, got := one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle := \"x\"\n\n" + tc.body + "\n"}, tc.input, tc.data, "2026-01-16T20:00:00Z")
		if got[0].Problem != nil {
			t.Errorf("%s: %+v", name, got[0].Problem)
			continue
		}
		p, want := got[0].Packages[0], ""
		if tc.local {
			want = "UTC+14:00"
			if !slices.Equal(p.Violations, []string{"Saturday"}) { // in UTC it is Friday
				t.Errorf("%s: the day is %q", name, p.Violations)
			}
		}
		if p.Local != want {
			t.Errorf("%s: the zone is %q, want %q", name, p.Local, want)
		}
	}
}

// The id of a violation is a text in the source, however a rule is written.
func TestLiteralsOfEveryKindOfRule(t *testing.T) {
	b, _ := one(t, map[string]string{"a.rego": `package compliance_framework.a

violation contains {"id": "contains"} if input.a

violation[{"id": "bracket"}] if input.b

violation[{"id": sprintf("with_%s", [input.a])}] if input.b

names := {"id": "assigned"}

pick := {"id": "first"} if input.a

else := {"id": "second"} if input.b

make(x) := {"id": "function"} if x
`}, `{}`, "")
	if b.Problem != nil {
		t.Fatalf("%+v", b.Problem)
	}
	for _, text := range []string{"contains", "bracket", "with_%s", "assigned", "first", "second", "function"} {
		if !slices.Contains(b.Literals, text) {
			t.Errorf("%s is not in %q", text, b.Literals)
		}
	}
}

// A new version of OPA can bring a builtin that reaches outside, and nobody would hear of it. So each has been looked at.
func TestEveryBuiltinIsJudged(t *testing.T) {
	data, err := os.ReadFile("testdata/builtins.txt")
	if err != nil {
		t.Fatal(err)
	}
	judged := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if words := strings.Fields(line); len(words) > 0 && words[0] != "#" {
			judged[words[0]] = strings.Join(words[1:], " ")
		}
	}
	for _, b := range ast.Builtins {
		what, ok := judged[b.Name]
		if !ok {
			t.Errorf("OPA has the builtin %s, and nobody has judged it. Find out whether it reaches outside, looks at the clock or the machine, or gives something else each time. Then write it into testdata/builtins.txt, and into kindOf when it does", b.Name)
			continue
		}
		delete(judged, b.Name)
		kind, _, _ := strings.Cut(what, " ")
		if want := kindOf(b.Name); want != "" && kind != want || want == "" && slices.Contains([]string{outside, schema, chance, clock, now, zone}, kind) {
			t.Errorf("%s is %q in the file and %q in kindOf", b.Name, kind, want)
		}
		if b.Nondeterministic && what == "" {
			t.Errorf("OPA says that %s is nondeterministic, and the file does not say why that is right", b.Name)
		}
	}
	for name := range judged {
		t.Errorf("OPA has no builtin %s any more", name)
	}
}

func TestATimeThatAPolicyCannotHave(t *testing.T) {
	for text, good := range map[string]bool{"0001-01-01T00:00:00Z": false, "1677-09-21T00:12:43Z": false, "1677-09-21T00:12:44Z": true, "1970-01-01T00:00:00Z": true, "2262-04-11T23:47:16Z": true, "2262-04-11T23:47:17Z": false} {
		_, err := Evaluate(t.Context(), Request{Protocol: Protocol, Bundles: map[string][]byte{"b": archive(t, map[string]string{"late.rego": late})}, Documents: map[string]json.RawMessage{"in": json.RawMessage(`{}`)},
			Evaluations: []Evaluation{{Bundle: "b", Input: "in", Times: []time.Time{at(t, text)}}}})
		if (err == nil) != good {
			t.Errorf("%s gives %v", text, err)
		}
	}
}

func TestWhatIsWrongWithAPolicyIsInTheAnswer(t *testing.T) {
	b, got := one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle :=\n"}, `{}`, "", "2026-01-16T09:00:00Z")
	if b.Problem == nil || b.Problem.Code != "rego_parse_error" || b.Problem.File != "a.rego" || b.Problem.Row == 0 || !slices.Equal(statuses(got), []string{"rego_parse_error"}) {
		t.Errorf("a file that does not parse gives %+v and %q", b.Problem, statuses(got))
	}
	_, got = one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle := nothing\n"}, `{}`, "", "2026-01-16T09:00:00Z")
	if !slices.Equal(statuses(got), []string{"rego_unsafe_var_error"}) {
		t.Errorf("a file that does not compile gives %q", statuses(got))
	}
	if _, got = one(t, map[string]string{"a.rego": "package other.a\n\ntitle := \"x\"\n"}, `{}`, "", "2026-01-16T09:00:00Z"); statuses(got) != nil {
		t.Errorf("a package outside gives %q", statuses(got))
	}
}

// Of a source that could not be followed nobody knows what a policy comes to, so its outcome is none, whatever the evaluator says.
func TestASourceThatCannotBeFollowed(t *testing.T) {
	p := open(archive(t, map[string]string{"late.rego": late}))
	if o := p.evaluate(t.Context(), map[string]any{}, nil, time.Now()); o.Problem != nil {
		t.Fatalf("%+v", o.Problem)
	}
	p.broken = &Problem{Code: "rego_compile_error"}
	if o := p.evaluate(t.Context(), map[string]any{}, nil, time.Now()); o.Problem != p.broken || len(o.Packages) > 0 {
		t.Errorf("it gives %+v", o)
	}
}

func TestManyLargeInputs(t *testing.T) {
	req := Request{Protocol: Protocol, Bundles: map[string][]byte{"b": archive(t, map[string]string{"late.rego": late})}, Documents: map[string]json.RawMessage{}}
	for i := range 8 {
		name := fmt.Sprint(i)
		req.Documents[name] = json.RawMessage(`{"alerts": [{"created_at": "2026-01-1` + fmt.Sprint(i) + `T09:00:00Z"}], "blob": "` + strings.Repeat("x", 3<<20) + `"}`)
		req.Evaluations = append(req.Evaluations, Evaluation{Bundle: "b", Input: name, Times: []time.Time{at(t, "2026-01-15T10:00:00Z")}})
	}
	resp, err := Evaluate(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	for i, list := range resp.Evaluations { // each answer is where its question was
		want := "late satisfied"
		if i <= 3 {
			want = "late not-satisfied alert_late"
		}
		if !slices.Equal(statuses(list), []string{want}) {
			t.Errorf("input %d gives %q, want %q", i, statuses(list), want)
		}
	}
}

func TestARequestThatMakesNoSense(t *testing.T) {
	good := archive(t, map[string]string{"late.rego": late})
	documents := map[string]json.RawMessage{"in": json.RawMessage(`{}`), "list": json.RawMessage(`[1]`)}
	now := []time.Time{time.Now()}
	for name, req := range map[string]Request{
		"protocol": {Protocol: Protocol + 1},
		"json":     {Protocol: Protocol, Documents: map[string]json.RawMessage{"in": json.RawMessage(`{} {}`)}},
		"bundle":   {Protocol: Protocol, Documents: documents, Evaluations: []Evaluation{{Bundle: "b", Input: "in", Times: now}}},
		"input":    {Protocol: Protocol, Bundles: map[string][]byte{"b": good}, Evaluations: []Evaluation{{Bundle: "b", Input: "in", Times: now}}},
		"data":     {Protocol: Protocol, Bundles: map[string][]byte{"b": good}, Documents: documents, Evaluations: []Evaluation{{Bundle: "b", Input: "in", Data: "list", Times: now}}},
		"times":    {Protocol: Protocol, Bundles: map[string][]byte{"b": good}, Documents: documents, Evaluations: []Evaluation{{Bundle: "b", Input: "in"}}},
	} {
		if _, err := Evaluate(t.Context(), req); err == nil {
			t.Errorf("%s: it is taken", name)
		}
	}
}

// The ids of the violations are read off the source, and a file that puts one together says that there can be more.
func TestTheViolationsOfASource(t *testing.T) {
	for name, tc := range map[string]struct {
		rules string
		want  string
		open  bool
	}{
		"in the head":   {"violation[{\"id\": \"b\", \"remarks\": input.x}] if input.x\n\nviolation[{\"id\": \"a\"}] if input.y\n", "a b", false},
		"in a set":      {"violation contains {\"id\": \"a\"} if input.x\n", "a", false},
		"twice":         {"violation contains {\"id\": \"a\"} if input.x\n\nviolation contains {\"id\": \"a\"} if input.y\n", "a", false},
		"in the body":   {"violation contains v if {\n\tv := {\"id\": \"a\"}\n}\n", "a", true},
		"put together":  {"violation contains {\"id\": sprintf(\"late_%s\", [input.x])} if input.x\n", "", true},
		"without an id": {"violation contains {\"remarks\": \"x\"} if input.x\n", "", true},
		"none":          {"other contains {\"id\": \"a\"} if input.x\n", "", false},
	} {
		b, _ := one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle := \"x\"\n\n" + tc.rules, "a_test.rego": "package compliance_framework.a\n\ntest_x if true\n"}, `{}`, "", "2026-01-16T09:00:00Z")
		if s := b.Sources["a.rego"]; len(b.Sources) != 1 || s.Package != "compliance_framework.a" || strings.Join(s.Violations, " ") != tc.want || s.Open != tc.open {
			t.Errorf("%s: %+v, want %q and %v", name, b.Sources, tc.want, tc.open)
		}
	}
}

// A template without ids is for every violation in CCF, and one that is put together can be for any.
func TestTheRisksOfASource(t *testing.T) {
	for templates, tc := range map[string]struct {
		want  string
		every bool
	}{
		``: {"", false},
		`risk_templates := [{"name": "x", "violation_ids": ["b", "a"]}, {"name": "y", "violation_ids": ["b"]}]`: {"a b", false},
		`risk_templates := [{"name": "x", "violation_ids": ["a"]}, {"name": "y"}]`:                              {"a", true},
		`risk_templates := [{"name": "x", "violation_ids": []}]`:                                                {"", true},
		`risk_templates := [{"name": "x", "violation_ids": ["a", input.id]}]`:                                   {"a", true},
		`risk_templates := [{"name": "x", "violation_ids": input.ids}]`:                                         {"", true},
		`risk_templates := [input.template]`:                                                                    {"", true},
		`risk_templates := input.templates`:                                                                     {"", true},
		`risk_templates contains {"name": "x", "violation_ids": ["a"]}`:                                         {"", true},
		`other := [{"name": "x", "violation_ids": ["a"]}]`:                                                      {"", false},
	} {
		b, _ := one(t, map[string]string{"a.rego": "package compliance_framework.a\n\ntitle := \"x\"\n\n" + templates + "\n"}, `{}`, "", "2026-01-16T09:00:00Z")
		if s := b.Sources["a.rego"]; strings.Join(s.Risks, " ") != tc.want || s.AnyRisk != tc.every {
			t.Errorf("%s: %+v, want %q and %v", templates, s, tc.want, tc.every)
		}
	}
}
