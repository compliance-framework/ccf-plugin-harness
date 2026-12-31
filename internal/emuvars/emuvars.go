// Package emuvars makes the EMU_* variables, with which a client finds the proxy and signs in to the emulator.
package emuvars

import (
	"errors"
	"maps"
	"path"
	"strconv"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Client is what the variables depend on besides the contract: from where the client looks.
type Client struct {
	URL     string // of the proxy, without a slash at its end
	Address string // the same as host:port
	Folder  string // of creds.json, as the client sees it
	// CredentialsFile gives the credentials file of a client that signs a JWT, with the token address at URL. It is asked
	// only when the client has such a file.
	CredentialsFile func() (string, error)
}

// TokenURL is the token address for the credentials file of a client that signs a JWT: at url, the address of the proxy. With
// forward the proxy stands before the vendor's own, and a client whose hosts are fixed has that one in its file.
func TokenURL(call *contract.JWTCall, url string, forward bool) string {
	if forward && call.Op != "" {
		return call.TokenURL
	}
	return url + call.Path
}

// Of gives the variables. creds can be nil: then there are only those with addresses. A credential that the plan's auth does
// not have would tempt a client into the use of it, so it is left out.
func Of(folder *contract.Folder, creds *contract.Creds, c Client) (map[string]string, error) {
	set := map[string]string{
		"EMU_URL":         c.URL + "/", // go-github wants the slash
		"EMU_GRAPHQL_URL": c.URL + folder.GraphQLPath(),
	}
	if folder.UsesProtobuf() {
		set["EMU_GRPC_ENDPOINT"] = c.Address // without a scheme, which a client of gRPC does not take, and without a slash, which Google's REST clients double
	}
	if creds == nil {
		return set, nil
	}
	if folder.SignIn.TakesApp() {
		set["EMU_APP_KEY_FILE"] = path.Join(c.Folder, creds.App.KeyFile)
		set["EMU_APP_ID"], set["EMU_INSTALLATION_ID"] = strconv.FormatInt(creds.App.ID, 10), strconv.FormatInt(creds.App.InstallationID, 10)
	}
	if folder.SignIn.TakesFixedTokens() {
		set["EMU_TOKEN"] = creds.Token
	}
	if client, token := creds.OAuth2, folder.SignIn.Token; client != nil && token != nil {
		set["EMU_CLIENT_ID"], set["EMU_CLIENT_SECRET"], set["EMU_TOKEN_URL"] = client.ClientID, client.ClientSecret, c.URL+token.Path
	}
	if folder.SignIn.Has(contract.AuthJWTBearer) {
		if err := c.signedJWT(folder.SignIn.JWT, creds.JWT, set); err != nil {
			return nil, err
		}
	}
	if basic := creds.Basic; basic != nil {
		set["EMU_USER"], set["EMU_PASSWORD"] = basic.User, basic.Password
	}
	if creds.AWS != nil {
		forAWS(set, c.URL, creds.AWS)
	}
	different := map[string]bool{}
	for _, keys := range []map[string]string{creds.Keys, creds.Params} {
		for name, key := range keys {
			set[contract.EmuKeyName(name)], different[key] = key, true
		}
	}
	for key := range different {
		if len(different) == 1 { // which can have several places
			set["EMU_API_KEY"] = key
		}
	}
	return set, nil
}

// forAWS adds what the libraries of AWS read. The profiles of whoever runs the client, and the metadata server of a machine in
// AWS, would sign in to a real account, so the files are empty ones and nobody asks the server.
func forAWS(set map[string]string, url string, key *contract.CredsAWS) {
	maps.Copy(set, map[string]string{
		"AWS_ENDPOINT_URL": url, "AWS_ACCESS_KEY_ID": key.AccessKeyID, "AWS_SECRET_ACCESS_KEY": key.SecretAccessKey, "AWS_REGION": region, "AWS_DEFAULT_REGION": region,
		"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true",
	})
}

// region is the one of a client of AWS that names none.
const region = "us-east-1"

// signedJWT adds what a client needs to sign in with a signed JWT.
func (c Client) signedJWT(call *contract.JWTCall, client *contract.CredsJWT, set map[string]string) error {
	if call == nil || client == nil { // the folder has nothing yet
		return nil
	}
	if client.CredentialsFile != "" {
		file, err := c.CredentialsFile()
		if err != nil {
			return err
		}
		set["GOOGLE_APPLICATION_CREDENTIALS"], set["EMU_CREDENTIALS_FILE"] = file, file
		return nil
	}
	if set["EMU_CLIENT_ID"] != "" {
		return errors.New("the plan has both " + contract.AuthOAuth2 + " and " + contract.AuthJWTBearer + " with a key alone, and there is one EMU_CLIENT_ID: a command can have the client of one of them")
	}
	set["EMU_CLIENT_ID"], set["EMU_CLIENT_KEY_ID"], set["EMU_CLIENT_KEY_FILE"] = client.ClientID, client.KeyID, path.Join(c.Folder, client.KeyFile)
	if call.Op != "" {
		set["EMU_TOKEN_URL"] = c.URL + call.Path
	}
	return nil
}
