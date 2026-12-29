package contract

import (
	"errors"
	"net/url"
	"slices"
	"strings"
)

// harmless are the query parameters that an address may have. Every other one is refused: a list of the
// names under which vendors take a credential would never be complete.
var harmless = []string{"ref", "at", "path", "page", "per_page", "raw", "plain", "inline", "format", "lang", "version", "api-version"}

// CheckAddress refuses an address that can hold a credential, because addresses stand in files that are
// committed, and in errors. Its reasons hold nothing of the address.
func CheckAddress(address string) error {
	u, err := url.Parse(address)
	if err != nil {
		return errors.New("is not an address") // the error of the parser repeats it
	}
	if u.User != nil {
		return errors.New("must not have a user before the host")
	}
	if u.Fragment != "" {
		return errors.New("must not have a part behind #")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("has a query that cannot be read")
	}
	if len(query) > 0 && HostOf(u) == "raw.githubusercontent.com" { // there it is the token of a private repo
		return errors.New("must not have a query")
	}
	for name := range query {
		if !slices.Contains(harmless, strings.ToLower(name)) {
			return errors.New("has a query parameter that could hold a credential; it may have only " + strings.Join(harmless, ", "))
		}
	}
	return nil
}

// HostOf is the host of an address as it is compared: in lower case, without its port, a dot at its end or
// www. before it. A host has many spellings, and a rule for one has to hold for all.
func HostOf(u *url.URL) string {
	return strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), "www.")
}

// ShowAddress is an address as an error may print it: without a user and without its query.
func ShowAddress(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return "the address"
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	if u.RawQuery != "" {
		u.RawQuery = "..."
	}
	return u.String()
}
