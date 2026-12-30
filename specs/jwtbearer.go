package specs

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// beyondJWT are the ways to sign in that a plan can mean with jwt-bearer and that the harness does not have, with parts of
// the words for them: in the names of settings, and in what the plan says of limits. A word behind = is a whole setting.
var beyondJWT = []struct{ what, words, settings string }{
	{"the impersonation of a service account", "impersonat", ""},
	{"delegation to another user, who stands in sub", "delegat domainwide", "=subject =sub =useremail =adminemail"},
	{"workload identity federation", "workloadidentity identitypool", ""},
	{"an external account", "externalaccount", ""},
	{"the metadata server", "metadataserver computemetadata", ""},
	{"the credentials of a user", "usercredential authorizeduser refreshtoken", ""},
	{"a token that is bound to a certificate", "certificatebound boundtoacertificate boundtoacert mtls dpop clientcert", ""},
	{"another algorithm than RS256", "es256 es384 es512 hs256 hs384 hs512 ps256 ps384 ps512 rs384 rs512 eddsa ed25519", ""},
}

// tokenSettings are names for a token that an operator gives a plugin.
var tokenSettings = []string{"token", "accesstoken", "bearertoken", "apitoken", "oauthtoken"}

var (
	noLetter = regexp.MustCompile(`[^a-z0-9]+`)
	clauses  = regexp.MustCompile(`[.,;:()]+|\bbut\b`)
	denies   = regexp.MustCompile(`\b(no|not|never|none|without|neither|nor|cannot)\b|n't\b`)
)

func lettersOf(text string) string { return noLetter.ReplaceAllString(strings.ToLower(text), "") }

// unsupportedJWT refuses a plan that says jwt-bearer and means more than a key that signs a JWT for its own client, such
// as another user in sub, or a metadata server.
func unsupportedJWT(a contract.ManifestAuth) error {
	if a.Kind != contract.AuthJWTBearer {
		return nil
	}
	const has = "with %s a client signs a JWT for itself with its private key, by RS256, and nothing else"
	for _, key := range a.ConfigKeys {
		plain := lettersOf(key)
		for _, other := range beyondJWT {
			if holds(plain, other.words) || slices.Contains(strings.Fields(other.settings), "="+plain) {
				return fmt.Errorf("vendor.auth: %s is a setting of %s, which the harness does not have: "+has, key, other.what, a.Kind)
			}
		}
		if slices.Contains(tokenSettings, plain) {
			return fmt.Errorf("vendor.auth: %s is a token that an operator gives the plugin, and that is the kind %s: "+has, key, contract.AuthBearer, a.Kind)
		}
	}
	for _, clause := range clauses.Split(strings.ToLower(a.Limits), -1) {
		if denies.MatchString(clause) { // the plan says that it does without
			continue
		}
		for _, other := range beyondJWT {
			if holds(lettersOf(clause), other.words) {
				return fmt.Errorf("vendor.auth: limits says that %s needs %s, which the harness does not have: "+has, a.Kind, other.what, a.Kind)
			}
		}
	}
	return nil
}

func holds(plain, words string) bool {
	return slices.ContainsFunc(strings.Fields(words), func(word string) bool { return strings.Contains(plain, word) })
}
