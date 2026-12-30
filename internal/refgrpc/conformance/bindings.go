// Package conformance drives the reference emulator for gRPC with grpc-go, as a plugin does with its own client library.
package conformance

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
)

// Client is a client over gRPC, and one over REST for the operation that has such a form.
type Client struct {
	*client.Client
	conn *grpc.ClientConn
	url  string
	rest *http.Client
	auth token
}

// Close ends the connection.
func (c Client) Close() error { return c.conn.Close() }

func newClient(e conformance.Endpoint) (Client, error) {
	auth, err := tokenOf(e.Auth)
	if err != nil {
		return Client{}, err
	}
	conn, err := grpc.NewClient(e.GRPC, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{})), grpc.WithPerRPCCredentials(auth))
	if err != nil {
		return Client{}, err
	}
	depot, err := client.New(conn)
	return Client{depot, conn, e.URL, &http.Client{Transport: e.Transport}, auth}, err
}

// token gives the credential of a call: a fixed token, or a JWT that the client signs for it, as Google's libraries do.
type token func() (string, error)

func (t token) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	text, err := t()
	return map[string]string{"authorization": "Bearer " + text}, err
}

func (token) RequireTransportSecurity() bool { return true }

func tokenOf(auth conformance.Auth) (token, error) {
	if auth.CredentialsFile == "" {
		return func() (string, error) { return auth.Token, nil }, nil
	}
	data, err := os.ReadFile(auth.CredentialsFile)
	if err != nil {
		return nil, err
	}
	var file struct {
		Email string `json:"client_email"`
		KeyID string `json:"private_key_id"`
		Key   string `json:"private_key"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(file.Key))
	if block == nil {
		return nil, errors.New("the credentials file has no key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the credentials file has no RSA key")
	}
	return func() (string, error) {
		now := time.Now()
		return jwt.SignClaims(key, file.KeyID, map[string]any{"iss": file.Email, "sub": file.Email, "scope": "depot", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	}, nil
}

// request has the fields of a message that a case gives.
func request(in conformance.Input, names ...string) client.Object {
	out := client.Object{}
	for _, name := range names {
		if in.Has(name) {
			out[name] = in.Value(name)
		}
	}
	return out
}

var bindings = map[string]conformance.Call[Client]{
	client.Service + "GetCrate": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		crate, err := c.Call(ctx, "GetCrate", request(in, "name"))
		return conformance.Out(crate, ""), err
	},
	client.Service + "ListCrates": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		page, err := c.Call(ctx, "ListCrates", request(in, "parent", "pageSize", "pageToken", "state", "readMask"))
		next, _ := page["nextPageToken"].(string)
		return conformance.Out(page, next), err
	},
	client.Service + "WatchCrates": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		events, err := c.Stream(ctx, "WatchCrates", request(in, "parent"))
		return conformance.Out(events, ""), err
	},
}

// listOverREST calls the form of ListCrates that its google.api.http option has.
func listOverREST(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
	asked := request(in, "parent", "pageSize", "pageToken", "state", "readMask")
	query := url.Values{}
	for name, v := range asked {
		if name != "parent" {
			query.Set(name, fmt.Sprint(v))
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%sv1/%v/crates?%s", c.url, asked["parent"], query.Encode()), nil)
	if err != nil {
		return conformance.Output{}, err
	}
	text, err := c.auth()
	if err != nil {
		return conformance.Output{}, err
	}
	req.Header.Set("Authorization", "Bearer "+text)
	resp, err := c.rest.Do(req)
	if err != nil {
		return conformance.Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return conformance.Output{}, errors.New(resp.Status)
	}
	var page struct {
		Crates        []client.Object `json:"crates"`
		NextPageToken string          `json:"nextPageToken"`
	}
	err = json.NewDecoder(resp.Body).Decode(&page)
	return conformance.Out(page.Crates, page.NextPageToken), err
}

// Suite is the reference emulator with grpc-go.
func Suite() conformance.Suite[Client] {
	return conformance.Suite[Client]{Contract: refgrpc.Contract, Register: handlers.Register, NewClient: newClient, Bindings: maps.Clone(bindings)}
}

// OverREST is the same with a client that lists over REST.
func OverREST() conformance.Suite[Client] {
	s := Suite()
	s.Bindings[client.Service+"ListCrates"] = listOverREST
	return s
}
