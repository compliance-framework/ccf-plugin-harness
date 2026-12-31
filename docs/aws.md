# An API of AWS

What is different for a service of AWS: the specification, the plugin, signatures, regions and errors.

The specification is the [Smithy model](spec.md#which-formats-there-are-and-what-a-subset-has) of the service, and an operation is one of the model, such as `ListCertificates`. The auth of the plan is `sigv4`. So far the harness has the services that speak `awsJson1_0` or `awsJson1_1`, such as ACM and ECR, and one service in each emulator. `spec pin` refuses any other with the name of its protocol. There is no conformance suite for these emulators yet.

## The plugin

A plugin that makes its clients with `config.LoadDefaultConfig` needs no change and no setting. [`harness run`](run.md#what-the-command-finds-in-its-environment) sets `AWS_ENDPOINT_URL` and a key that the emulator made, and keeps the profiles of whoever runs it and the metadata server out of reach. In a test with `kittest` the address is `env.URL`, and the key is in `env.Creds.AWS`.

A client that has the host of the vendor fixed in its code needs `--mode forward`, and every host that it calls, one for each region, under `hosts` of the route in `harness.yaml`.

## Signatures and regions

The emulator checks the signature of every request, as AWS does: the key, the time, which may be five minutes off, and what was signed. A request that is signed for another service breaks the form, `req.auth-shape`. A key that the emulator did not make is a foreign credential. A temporary key, with a session token, is not there yet.

One address stands for all regions. Which one a client means is in its signature, and a handler finds it in `r.Region`:

```go
s.Handle("ListCertificates", func(r *kit.Request) (*kit.Response, error) {
	here := aws.InRegion(r, "CertificateArn", r.Store.List("certificate_detail", "")) // of kit/aws: those with the region in their ARN
	return kit.List(r, "CertificateSummaryList", here)
})
```

So a scenario puts objects into several regions by their ARNs. A plugin that reads one region only, or the same one twice, is then seen in what it sends.

## Objects

Handlers and scenarios have the members by their names in the model, times as `2026-01-15T12:00:00Z`, and blobs in base64. The kit sends a time in the form that the member wants, which is a number of seconds for most, and refuses to send what the model does not have. `schema` in `harness.yaml` is the id of a shape:

```yaml
resources:
  - { name: certificate_detail, schema: com.amazonaws.acm#CertificateDetail, key: [CertificateArn], own: [tags] }
```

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

The reports have HTTP's status too, so a refusal is a 403 there as with any other vendor, and `errors` of the plan has those numbers.

A pattern of the model that Go cannot check, such as one with `(?!`, is not checked. `spec.lock` lists it under `uncheckedPatterns`.
