package report

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
)

// What a client of jwt-bearer has stands in no file, wherever it comes: its address too, and a JWT whose header is written
// in another way than the libraries do it.
func TestNothingOfASigningClientInAnyFile(t *testing.T) {
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	rest := "." + part(`{"iss":"client","iat":1}`) + "." + part("signature")
	for kind, text := range map[string]string{
		"the client's address":        "emu-abcd2345@example.iam.gserviceaccount.com",
		"a JWT with a space":          part(`{ "alg": "RS256" }`) + rest,
		"a JWT with a line":           part("{\n\"alg\": \"RS256\"}") + rest,
		"a JWT with a line and a tab": part("{\r\n\t\"alg\": \"RS256\"}") + rest,
	} {
		for level := range levelNames {
			w, dir := newWriter(t, at(level))
			for _, verdict := range []contract.Verdict{contract.OK, contract.UnknownOperation} {
				for _, place := range places {
					add(t, w, exchange("orgs/get", verdict, func(e *Exchange) { place(e, text) }))
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			checkNoSecret(t, kind, dir, text)
		}
		if got := Mask("a " + text + " b"); got != "a "+secret.Redacted+" b" {
			t.Errorf("%s: got %q", kind, got)
		}
	}
	for _, text := range []string{"eye.vendor.example", "eyeglasses.vendor-example-company.invalid", "ewe.one.two", "emu-plugin@example.com",
		"/repos/review-checklist-2026.security-baseline-v2.md", "ewr-datacenter-01.internal-services-prod.example.com", "key-management-service.production-eu-west-1.example.com", "eyJobs-of-today.reports-of-this-week.example"} {
		if got := Mask(text); got != text {
			t.Errorf("%s: got %q", text, got)
		}
	}
}

// A call that no operation has is listed with its whole address, for every kind of auth.
func TestAnOrdinaryNameStaysInTheGapReport(t *testing.T) {
	const name = "/repos/review-checklist-2026.security-baseline-v2.md"
	w, dir := newWriter(t, at(Info))
	add(t, w, exchange("", contract.UnknownOperation, func(e *Exchange) { e.Request.Path = name }))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if text, err := os.ReadFile(filepath.Join(dir, contract.GapReportFile)); err != nil || !strings.Contains(string(text), name) {
		t.Errorf("the gap report has %s, %v", text, err)
	}
}
