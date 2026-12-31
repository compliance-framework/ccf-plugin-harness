# An API of AWS

What is different for a service of AWS: the specification, the plugin, signatures, regions and errors.

The specification is the [Smithy model](spec.md#which-formats-there-are-and-what-a-subset-has) of the service, and an operation is one of the model, such as `ListCertificates`. The auth of the plan is `sigv4`. So far the harness has the services that speak `awsJson1_0` or `awsJson1_1`, such as ACM and ECR, and one service in each emulator. `spec pin` refuses any other with the name of its protocol.

## The plugin

A plugin that makes its clients with `config.LoadDefaultConfig` needs no change and no setting. [`harness run`](run.md#what-the-command-finds-in-its-environment) sets `AWS_ENDPOINT_URL` and a key that the emulator made, and keeps the profiles of whoever runs it and the metadata server out of reach. In a test with `kittest` the address is `env.URL`, and the key is in `env.Creds.AWS`.

A client that has the host of the vendor fixed in its code needs `--mode forward`, and every host that it calls, one for each region, under `hosts` of the route in `harness.yaml`.

## Signatures and regions

The emulator checks the signature of every request, as AWS does: the key, the time, which may be five minutes off, and what was signed. A request that is signed for another service breaks the form, `req.auth-shape`. A key that the emulator did not make is a foreign credential. A temporary key, with a session token, is not there yet.

One address stands for all regions. Which one a client means is in its signature, and a handler finds it in `r.Region`. The region is the parent of what a service keeps there, as `harness init emulator` proposes it:

```yaml
resources:   # in harness.yaml
  - { name: region, key: [name] }
  - { name: certificate_detail, schema: com.amazonaws.acm#CertificateDetail, key: [CertificateArn], parent: region }
```

```yaml
state:       # in scenarios/baseline.yaml
  region: [{ object: { name: us-east-1 } }, { object: { name: eu-west-1 } }]
  certificate_detail:
    - { parent: eu-west-1, object: { CertificateArn: "arn:aws:acm:eu-west-1:123456789012:certificate/a", DomainName: a.example.com } }
```

```go
s.Handle("ListCertificates", func(r *kit.Request) (*kit.Response, error) {
	return kit.List(r, "CertificateSummaryList", summaries(r.Store.List("certificate_detail", r.Region)))
})
```

One object is `r.Store.Get("certificate_detail", r.Region+"/"+arn)`, so a client that asks another region for it gets a 404. With objects in two regions a plugin that reads one only, or the same one twice, is seen in what it sends. What a global service keeps, such as a role of IAM, needs no parent.

## Objects

Handlers and scenarios have the members by their names in the model, times as `2026-01-15T12:00:00Z`, and blobs in base64. The kit sends a time in the form that the member wants, which is a number of seconds for most, and refuses to send what the model does not have. `schema` in `harness.yaml` is the id of a shape. What a service gives by another operation, such as the tags of a certificate, is a resource of its own with the certificate as its parent: `{ name: tag, schema: com.amazonaws.acm#Tag, key: [Key], parent: certificate_detail }`. The [conformance suite](#conformance) compares it then.

Which members lead through the pages of a list is in the model, so `kit.List` needs nothing for it.

## Errors

A client of AWS decides by the code of an error, and most have the status 400. Handlers and [faults](scenarios.md#faults) have the status that HTTP has for the error, and the kit finds the code and sends what AWS does:

| Status in a handler or a fault | What the client gets |
|---|---|
| 400 | `ValidationException`, or `InvalidParameterException` where the operation has that and not the other |
| 401 | `UnrecognizedClientException`, with 400 |
| 403 | `AccessDeniedException`, with 400 |
| 404 | The error of the operation for something that is not there, such as `ResourceNotFoundException` |
| 429, and the fault `rate-limit` | `ThrottlingException`, with 400. The libraries of AWS try again |
| 500 | `InternalFailure` |
| 502, 503, 504 | `ServiceUnavailable`, with 503 |

`kit.Coded(404, "RepositoryNotFoundException", message)` and `code` in a fault name another one. It has to be an error of the operation in the model, or one that every service has. Where an operation has several errors for something that is not there, the code has to be named.

Some errors have members beside the message, or none for a message, which is then left out. A handler gives them last: `kit.Coded(400, "InvalidResource", message, kit.Object{"ResourceType": "SERVER"})`. A member that has to be there and that nobody gave, as in a fault, is made up from the model.

The reports have HTTP's status too, so a refusal is a 403 there as with any other vendor, and `errors` of the plan has those numbers.

## Conformance

[The suite](conformance.md) makes the same cases as for a REST API. Its parameters are the members of the input, and what it compares are the messages as handlers have them. What `harness init conformance` proposes for the baseline is made of the shapes of the model, with values that are made up. A client gets its key and its region from the endpoint:

```go
func newClient(e conformance.Endpoint) (*acm.Client, error) {
	return acm.New(acm.Options{
		BaseEndpoint: &e.URL, Region: e.Auth.Region, HTTPClient: &http.Client{Transport: e.Transport},
		Credentials: credentials.NewStaticCredentialsProvider(e.Auth.AccessKeyID, e.Auth.SecretAccessKey, ""),
		Retryer:     retry.NewStandard(func(o *retry.StandardOptions) { o.MaxBackoff = time.Millisecond }),
	}), nil
}
```

Without a short `MaxBackoff` the library waits for seconds before it tries again, and the cases with a fault take as long.

The requests are signed for `us-east-1`. `region` at the top of a file changes that for its cases, so a second region has a file such as `cases/far.yaml`:

```yaml
apiVersion: harness.ccf.dev/v1alpha1
kind: ConformanceCases
region: eu-west-1
operations:
  ListCertificates:
    expect: { resource: certificate_detail, parent: eu-west-1 }
```

The case `<op>/effect/signedRegion` sends the request of `cases.yaml` for two regions, and the answers have to differ. It finds a handler that does not look at `r.Region`. For a service that is the same in every region, such as IAM, each operation says so: `unchecked: { signedRegion: IAM is the same in every region }`.

Each status under `errors` of the plan is played. Where several errors of the operation mean it, each has a case, such as `<op>/error/404/ImageNotFoundException`. One that no error of the operation means fails, and is taken out of the plan.

When a policy's data cannot be read, [`harness policy test`](policy-test.md#when-the-data-cannot-be-read) tries 401 and 403 for every operation, and 404 for one with a single error for something that is not there, whatever `errors` of the plan has.

A pattern of the model that Go cannot check, such as one with `(?!`, is not checked. `spec.lock` lists it under `uncheckedPatterns`.
