package awstest

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func suite(t *testing.T) conformance.Suite[*acm.Client] {
	t.Helper()
	return conformance.Suite[*acm.Client]{Contract: files(t), Register: register, Cases: os.DirFS("cases"),
		NewClient: func(e conformance.Endpoint) (*acm.Client, error) {
			c := client(e.URL, e.Auth.Region, &contract.CredsAWS{AccessKeyID: e.Auth.AccessKeyID, SecretAccessKey: e.Auth.SecretAccessKey})
			o := c.Options()
			o.HTTPClient = &http.Client{Transport: e.Transport}
			return acm.New(o), nil
		},
		Bindings: map[string]conformance.Call[*acm.Client]{
			"ListCertificates": func(ctx context.Context, c *acm.Client, in conformance.Input) (conformance.Output, error) {
				ask := &acm.ListCertificatesInput{}
				if in.Has("MaxItems") {
					ask.MaxItems = aws.Int32(int32(in.Int("MaxItems"))) //nolint:gosec // it is a small number
				}
				if in.Has("NextToken") {
					ask.NextToken = aws.String(in.Query("NextToken"))
				}
				if includes, ok := in.Value("Includes").(map[string]any); ok {
					ask.Includes = &types.Filters{}
					for _, one := range includes["keyTypes"].([]any) {
						ask.Includes.KeyTypes = append(ask.Includes.KeyTypes, types.KeyAlgorithm(one.(string)))
					}
				}
				out, err := c.ListCertificates(ctx, ask)
				return conformance.Out(out, conformance.NextPage(out)), err
			},
			"DescribeCertificate": func(ctx context.Context, c *acm.Client, in conformance.Input) (conformance.Output, error) {
				out, err := c.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: aws.String(in.Query("CertificateArn"))})
				return conformance.Out(out, ""), err
			},
			"ListTagsForCertificate": func(ctx context.Context, c *acm.Client, in conformance.Input) (conformance.Output, error) {
				out, err := c.ListTagsForCertificate(ctx, &acm.ListTagsForCertificateInput{CertificateArn: aws.String(in.Query("CertificateArn"))})
				return conformance.Out(out, ""), err
			},
		}}
}

// The suite is green with AWS's own library, and what the library reads is compared with what the emulator sent.
func TestConformance(t *testing.T) { conformance.Run(t, suite(t)) }
