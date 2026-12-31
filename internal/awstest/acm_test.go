package awstest

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/smithy-go"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"
)

//go:embed acm
var acmFiles embed.FS

func files(t *testing.T) fs.FS {
	t.Helper()
	sub, err := fs.Sub(acmFiles, "acm")
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func register(s *kit.Server) {
	one := func(r *kit.Request) (kit.Object, error) {
		if c, there := r.Store.Get("certificate_detail", fmt.Sprint(r.Region, "/", r.Body["CertificateArn"])); there {
			return c, nil
		}
		return nil, kit.NotFound()
	}
	s.Handle("ListCertificates", func(r *kit.Request) (*kit.Response, error) {
		types := []any{"RSA_1024", "RSA_2048"} // as ACM documents it
		if includes, ok := r.Body["Includes"].(kit.Object); ok && includes["keyTypes"] != nil {
			types, _ = includes["keyTypes"].([]any)
		}
		var out []kit.Object
		for _, c := range r.Store.List("certificate_detail", r.Region) {
			if !slices.Contains(types, c["KeyAlgorithm"]) {
				continue
			}
			for _, name := range []string{"DomainValidationOptions", "InUseBy", "Options"} { // which a summary does not have
				delete(c, name)
			}
			out = append(out, c)
		}
		return kit.List(r, "CertificateSummaryList", out)
	})
	s.Handle("DescribeCertificate", func(r *kit.Request) (*kit.Response, error) {
		c, err := one(r)
		if err != nil {
			return nil, err
		}
		return kit.JSON(200, kit.Object{"Certificate": c}), nil
	})
	s.Handle("ListTagsForCertificate", func(r *kit.Request) (*kit.Response, error) {
		if _, err := one(r); err != nil {
			return nil, err
		}
		return kit.JSON(200, kit.Object{"Tags": r.Store.List("tag", fmt.Sprint(r.Region, "/", r.Body["CertificateArn"]))}), nil
	})
}

func client(url, region string, keys *contract.CredsAWS) *acm.Client {
	return acm.New(acm.Options{
		Region: region, BaseEndpoint: aws.String(url),
		Credentials: credentials.NewStaticCredentialsProvider(keys.AccessKeyID, keys.SecretAccessKey, ""),
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxBackoff = 10 * time.Millisecond
		}),
	})
}

const near = "arn:aws:acm:us-east-1:123456789012:certificate/near-1"

// AWS's library reads what the emulator sends, one region at a time, and neither of them breaks the model: the test kit judges
// every exchange when the test ends.
func TestCertificatesOfTwoRegions(t *testing.T) {
	e := kittest.Start(t, files(t), register)
	for region, want := range map[string][]string{
		"us-east-1": {"near-1.example.com", "near-2.example.com", "near-3.example.com", "curve.example.com"},
		"eu-west-1": {"far.example.com"},
		"eu-west-2": nil,
	} {
		var got []string
		pages := acm.NewListCertificatesPaginator(client(e.URL, region, e.Creds.AWS), &acm.ListCertificatesInput{MaxItems: aws.Int32(2), Includes: &types.Filters{KeyTypes: types.KeyAlgorithm("").Values()}})
		for pages.HasMorePages() {
			page, err := pages.NextPage(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range page.CertificateSummaryList {
				got = append(got, aws.ToString(c.DomainName))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s has %v", region, got)
		}
	}
	c := client(e.URL, "us-east-1", e.Creds.AWS)
	out, err := c.DescribeCertificate(t.Context(), &acm.DescribeCertificateInput{CertificateArn: aws.String(near)})
	if err != nil {
		t.Fatal(err)
	}
	if one := out.Certificate; one.Status != types.CertificateStatusIssued || !one.IssuedAt.Equal(time.Date(2025, 12, 1, 8, 0, 0, 5e8, time.UTC)) || one.DomainValidationOptions[0].ResourceRecord.Type != types.RecordTypeCname {
		t.Errorf("got %+v", one)
	}
	tags, err := c.ListTagsForCertificate(t.Context(), &acm.ListTagsForCertificateInput{CertificateArn: aws.String(near)})
	if err != nil || len(tags.Tags) != 2 || aws.ToString(tags.Tags[0].Key) != "Owner" {
		t.Errorf("got %+v, %v", tags, err)
	}
	var gone *types.ResourceNotFoundException
	if _, err := client(e.URL, "eu-west-1", e.Creds.AWS).DescribeCertificate(t.Context(), &acm.DescribeCertificateInput{CertificateArn: aws.String(near)}); !errors.As(err, &gone) || gone.ErrorMessage() == "" {
		t.Errorf("a certificate of another region: %v", err)
	}
}

// The library tries again after what AWS sends for too many calls and for a failure of its own, and not after a refusal.
func TestRetries(t *testing.T) {
	e := kittest.Start(t, files(t), register)
	c := client(e.URL, "us-east-1", e.Creds.AWS)
	for name, tc := range map[string]struct {
		fault contract.Fault
		calls int
		code  string
	}{
		"too many calls": {contract.Fault{Kind: contract.FaultRateLimit, Op: "*", ResetIn: "1s", Times: 2}, 3, ""},
		"a failure":      {contract.Fault{Kind: contract.FaultServerError, Op: "*", Status: 500, Times: 1}, 2, ""},
		"unavailable":    {contract.Fault{Kind: contract.FaultServerError, Op: "*", Status: 503, Times: 1}, 2, ""},
		"a refusal":      {contract.Fault{Kind: "status", Op: "DescribeCertificate", Status: 403, Times: 1}, 1, "AccessDeniedException"},
	} {
		e.Faults(tc.fault)
		before := len(e.Transcript())
		_, err := c.DescribeCertificate(t.Context(), &acm.DescribeCertificateInput{CertificateArn: aws.String(near)})
		var refused smithy.APIError
		if (err == nil) != (tc.code == "") || err != nil && (!errors.As(err, &refused) || refused.ErrorCode() != tc.code) {
			t.Errorf("%s: %v", name, err)
		}
		if calls := len(e.Transcript()) - before; calls != tc.calls {
			t.Errorf("%s: %d calls", name, calls)
		}
	}
}

func TestSignatures(t *testing.T) {
	s, err := kit.New(files(t))
	if err != nil {
		t.Fatal(err)
	}
	register(s)
	web := httptest.NewServer(s.Handler())
	defer web.Close()
	keys := s.Creds().AWS
	for name, tc := range map[string]struct {
		keys contract.CredsAWS
		code string
	}{
		"right":          {*keys, ""},
		"another secret": {contract.CredsAWS{AccessKeyID: keys.AccessKeyID, SecretAccessKey: strings.ToLower(keys.SecretAccessKey) + "x"}, "InvalidSignatureException"},
		"another key":    {contract.CredsAWS{AccessKeyID: "AKIAOTHER", SecretAccessKey: keys.SecretAccessKey}, "UnrecognizedClientException"},
	} {
		_, err := client(web.URL, "us-east-1", &tc.keys).ListCertificates(t.Context(), &acm.ListCertificatesInput{})
		var refused smithy.APIError
		if (err == nil) != (tc.code == "") || err != nil && (!errors.As(err, &refused) || refused.ErrorCode() != tc.code) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
