package specs

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// otherFlows are parts of the names that a plugin gives the settings of a flow that the harness does not have.
var otherFlows = []struct{ flow, words string }{
	{"refresh tokens", "refreshtoken"},
	{"the authorization code flow", "authorizationcode authcode redirecturi redirecturl callbackurl"},
	{signsAssertion, "privatekey clientassertion certificate keyfile signingkey"},
	{"the password grant", "=username =password"},
}

const signsAssertion = "a client that signs an assertion with a private key"

// unsupportedFlow refuses a plan that says client credentials and means another flow of OAuth 2.0: the plan's format
// has one kind for all of them, and its settings tell.
func unsupportedFlow(a contract.ManifestAuth) error {
	if a.Kind != contract.AuthOAuth2 {
		return nil
	}
	for _, key := range a.ConfigKeys {
		plain := strings.Map(func(c rune) rune {
			if !unicode.IsLetter(c) && !unicode.IsDigit(c) {
				return -1
			}
			return unicode.ToLower(c)
		}, key)
		for _, other := range otherFlows {
			if slices.ContainsFunc(strings.Fields(other.words), func(word string) bool { return strings.Contains(plain, word) || word == "="+plain }) {
				if other.flow == signsAssertion {
					return fmt.Errorf("vendor.auth: %s is a setting of %s, and that is the kind %s: with %s a client sends an id and a secret, and nothing else", key, other.flow, contract.AuthJWTBearer, a.Kind)
				}
				return fmt.Errorf("vendor.auth: %s is a setting of %s, which the harness does not have: with %s a client sends an id and a secret, and nothing else", key, other.flow, a.Kind)
			}
		}
	}
	return nil
}

// tokenFlows reads what the specification says of OAuth 2.0 for some operations: the addresses for client credentials,
// and the names of the other flows.
func (d *openAPI) tokenFlows(ops []contract.ScopeOperation) (addresses, others []string, err error) {
	subset, err := d.subset(ops, "")
	if err != nil {
		return nil, nil, err
	}
	text, err := contract.JSON(subset)
	if err != nil {
		return nil, nil, err
	}
	for _, scheme := range object(object(subset["components"])["securitySchemes"]) {
		for name := range object(object(scheme)["flows"]) {
			if name != "clientCredentials" && !strings.HasPrefix(name, "x-") {
				others = append(others, name)
			}
		}
	}
	slices.Sort(others)
	return contract.TokenURLs(text), slices.Compact(others), nil
}

// otherTokenURLs lists the token addresses of the whole document, each once, with a flow that has it.
func (d *openAPI) otherTokenURLs() (out []contract.TokenFlow) {
	schemes := object(object(d.doc["components"])["securitySchemes"])
	for _, id := range slices.Sorted(maps.Keys(schemes)) {
		flows := object(object(schemes[id])["flows"])
		for _, flow := range slices.Sorted(maps.Keys(flows)) {
			address, _ := object(flows[flow])["tokenUrl"].(string)
			known := slices.ContainsFunc(out, func(t contract.TokenFlow) bool { return t.URL == address })
			if !known && contract.IsTokenURL(address) {
				out = append(out, contract.TokenFlow{Flow: flow, URL: address})
			}
		}
	}
	return out
}
