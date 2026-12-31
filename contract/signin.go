package contract

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
)

// SignIn says how the clients of a vendor present their credential.
type SignIn struct {
	Kinds []string          // of the scope
	Keys  map[string]string // for api-key: what stands before the key, by the canonical name of its header, or by InQuery
	Basic BasicAuth
	Token *TokenCall // for oauth2-client-credentials: how a client gets its token
	JWT   *JWTCall   // for jwt-bearer: how a client uses its key
	Notes []string   // what the specification wants and nothing looks for, because the scope has no kind for it
	// None: the vendor's server wants no credential. Without it a scope that has no kind yet takes a token.
	None bool
	// Named has every place that a specification or harness.yaml has for a key, by the names of Keys, whether the scope has a
	// kind for it or not. No report has what stands there.
	Named []string
	byOp  map[string][]Way

	// KeyAlone: harness.yaml has nothing before the key in Authorization. Where the specification alone has that key, nobody
	// says whether a word stands there.
	KeyAlone bool
	shared   []string // the keys of an operation of which nothing says where its key goes: not those of a protobuf specification beside it
}

// Way is one way to sign in. A request needs all that it has, together.
type Way struct {
	Keys  []string // the headers that carry a key, and by InQuery the parameters
	Token bool     // in Authorization
	Basic bool
	// Signed: the client signs the request with its secret, as those of AWS do.
	Signed bool
}

// Has tells whether the scope lists a kind.
func (s SignIn) Has(kind string) bool { return slices.Contains(s.Kinds, kind) }

// HasToken tells whether a token in Authorization is one of the ways. While the scope has no kind yet it is the only one.
func (s SignIn) HasToken() bool {
	return s.isPending() || s.Has(AuthPAT) || s.Has(AuthBearer) || s.Has(AuthGitHubApp) || s.Has(AuthOAuth2) || s.Has(AuthJWTBearer)
}

// TakesFixedTokens tells whether a token that a client simply has is good for the vendor, beside one that it got for
// its other credentials.
func (s SignIn) TakesFixedTokens() bool {
	return s.isPending() || s.Has(AuthPAT) || s.Has(AuthBearer) || s.Has(AuthGitHubApp)
}

func (s SignIn) isPending() bool { return len(s.Kinds) == 0 && !s.None }

// TakesApp tells whether an App can sign in, or a scope that has no kind yet may get one.
func (s SignIn) TakesApp() bool { return s.isPending() || s.Has(AuthGitHubApp) }

// TakesActors tells whether a credential that may do less can sign in: its token stands in the place of a fixed token, of a key,
// of a password or of a client's secret. An App and a client with a private key sign with a key that may do everything.
func (s SignIn) TakesActors() bool {
	return !s.None && (s.TakesFixedTokens() || s.Has(AuthAPIKey) || s.Has(AuthBasic) || s.Has(AuthOAuth2) || s.Has(AuthSigV4))
}

// TakesParam tells whether a request to an operation can have a key in a parameter of the query. A server that wants no
// credential has parameters for it all the same.
func (s SignIn) TakesParam(op, param string) bool {
	return s.None && slices.Contains(s.Named, InQuery(param)) || slices.ContainsFunc(s.Ways(op), func(way Way) bool { return slices.Contains(way.Keys, InQuery(param)) })
}

// KeyNames lists every header that carries a key.
func (s SignIn) KeyNames() []string { return slices.Sorted(maps.Keys(s.Keys)) }

// KeyPlaces lists where a key can only be the emulator's, by the names of Keys. Without any sign-in the client got no
// key, so in every place that is named for one it is from elsewhere.
func (s SignIn) KeyPlaces() []string {
	if s.None {
		return s.Named
	}
	return s.KeyNames()
}

// Ways lists the ways to sign in to an operation, those with keys last.
func (s SignIn) Ways(op string) []Way {
	if own := s.byOp[op]; own != nil {
		return own
	}
	return s.with(nil)
}

// with adds a way for each kind of the scope that no way has: a specification does not name them all.
func (s SignIn) with(ways []Way) []Way {
	has := func(is func(Way) bool) bool { return slices.ContainsFunc(ways, is) }
	if s.HasToken() && !has(func(w Way) bool { return w.Token }) {
		ways = append(ways, Way{Token: true})
	}
	if s.Has(AuthBasic) && !has(func(w Way) bool { return w.Basic }) {
		ways = append(ways, Way{Basic: true})
	}
	if s.Has(AuthSigV4) && !has(func(w Way) bool { return w.Signed }) {
		ways = append(ways, Way{Signed: true})
	}
	keys := s.shared
	if keys == nil {
		keys = s.KeyNames()
	}
	if s.Has(AuthAPIKey) && len(keys) > 0 && !has(func(w Way) bool { return len(w.Keys) > 0 }) {
		ways = append(ways, Way{Keys: keys})
	}
	slices.SortStableFunc(ways, func(a, b Way) int { return cmp.Compare(min(len(a.Keys), 1), min(len(b.Keys), 1)) })
	return ways
}

// signIn reads it from the scope, the specifications and harness.yaml.
func (f *Folder) signIn() (SignIn, error) {
	s := SignIn{Kinds: f.Scope.Auth, Basic: f.Config.BasicAuth, Keys: map[string]string{}, byOp: map[string][]Way{}}
	s.None = len(f.Scope.Auth) == 0 && len(f.Scope.AuthPending) == 0
	err := f.meantLater(s.None)
	if err != nil {
		return s, err
	}
	if s.Token, err = f.tokenCall(); err != nil {
		return s, err
	}
	s.JWT = f.jwtCall()
	if s.Has(AuthBasic) && s.Basic.IsSigned() {
		s.Notes = append(s.Notes, "requests are signed, as basicAuth in "+ConfigFile+" says, and the signatures are not checked: a client that signs wrong is not found")
	}
	given := map[string]string{}
	for name, before := range f.Config.APIKeyHeaders {
		given[http.CanonicalHeaderKey(name)] = before
		s.KeyAlone = s.KeyAlone || before == "" && http.CanonicalHeaderKey(name) == "Authorization"
	}
	for _, name := range f.Config.APIKeyParams {
		given[InQuery(name)] = ""
	}
	maps.Copy(s.Keys, given)
	if len(f.Scope.Operations) == 0 {
		return s, nil
	}
	read := map[string][]Way{}
	for _, id := range slices.Sorted(maps.Keys(f.Specs)) {
		if f.Specs[id].Format == FormatProtobuf {
			maps.Copy(read, f.protobufWays(id))
		}
		if f.Specs[id].Format != FormatOpenAPI {
			continue
		}
		byOp, err := Ways(f.Specs[id].SubsetData)
		if err != nil {
			return s, fmt.Errorf("%s: %w", f.Specs[id].Subset.Path, err)
		}
		maps.Copy(read, byOp)
	}
	if s.None {
		s.withoutCredential(read)
		s.Notes = append(s.Notes, f.hasApp()...)
		return s, nil
	}
	s.named(read)
	s.moveKeys(read, given)
	ofMessages, others := f.besideMessages()
	maps.Copy(read, ofMessages) // each API has its own places, and those of harness.yaml are not for these
	elsewhere := ""
	for _, op := range slices.Sorted(maps.Keys(read)) {
		ways, lost := s.known(op, read[op])
		if s.byOp[op] = ways; lost != "" && ways == nil {
			return s, &KeyPlaceError{op + ": " + NoKeyHeader(lost)}
		} else if lost != "" && !slices.ContainsFunc(ways, func(w Way) bool { return len(w.Keys) > 0 }) {
			s.Notes = append(s.Notes, op+": the specification has the API key "+lost+", and the harness does not look there")
			elsewhere = cmp.Or(elsewhere, lost)
		}
		for _, way := range ways {
			for _, name := range way.Keys {
				s.Keys[name] = given[name]
				if ofMessages[op] == nil {
					s.shared = append(s.shared, name)
				}
			}
		}
	}
	s.shared = append(append([]string{}, s.shared...), slices.Collect(maps.Keys(given))...)
	slices.Sort(s.shared)
	s.shared = slices.Compact(s.shared)
	silent := slices.ContainsFunc(others, func(op ScopeOperation) bool { return s.byOp[op.ID] == nil })
	for op, ways := range s.byOp { // now that all keys are known
		s.byOp[op] = s.with(ways)
	}
	if s.Has(AuthAPIKey) && len(s.shared) == 0 && (silent || len(ofMessages) == 0) {
		return s, &KeyPlaceError{NoKeyHeader(elsewhere)}
	}
	return s, nil
}

// projectAgain is how a scope of an earlier version gets authPending.
const projectAgain = "write " + ScopeFile + " anew with harness scope project --manifest FILE --commit SHA --out " + ScopeFile

// meantLater refuses a folder without sign-in whose harness.yaml says how clients sign in. Before there was authPending an
// empty auth was also that of a plan whose kinds were still to come.
func (f *Folder) meantLater(none bool) error {
	if !none {
		return nil
	}
	c := f.Config
	for _, one := range []struct {
		name  string
		there bool
	}{
		{"apiKeyHeaders", len(c.APIKeyHeaders) > 0}, {"apiKeyParams", len(c.APIKeyParams) > 0}, {"basicAuth", c.BasicAuth != BasicAuth{}},
		{"oauth2", !reflect.ValueOf(c.OAuth2).IsZero()}, {"jwtBearer", c.JWTBearer != nil},
	} {
		if one.there {
			return &MismatchError{[]string{fmt.Sprintf("%s has %s, and the empty auth of %s says that the vendor's server wants no credential. When the plan has a kind of auth, %s. When it has none, take %s out", ConfigFile, one.name, ScopeFile, projectAgain, one.name)}}
		}
	}
	return nil
}

// hasApp notes a specification with what gives a GitHub App its token. A plan can read such a vendor without any credential,
// so this alone does not say that the App was left for later.
func (f *Folder) hasApp() (notes []string) {
	for _, id := range slices.Sorted(maps.Keys(f.Specs)) {
		for _, op := range f.Specs[id].Index.Operations {
			if strings.HasPrefix(op.Path, "/app/installations/") && strings.HasSuffix(op.Path, "/access_tokens") {
				notes = append(notes, "the plan has auth: [], and "+op.ID+" gives a GitHub App its token. When the plan has the auth "+AuthGitHubApp+", "+projectAgain)
			}
		}
	}
	return notes
}

// named adds what the specifications have for a key to what harness.yaml has.
func (s *SignIn) named(read map[string][]Way) {
	names, _ := KeysOf(read)
	s.Named = append(names, s.KeyNames()...)
	slices.Sort(s.Named)
	s.Named = slices.Compact(s.Named)
}

// withoutCredential notes what the specifications have of sign-in, for a plan that has none.
func (s *SignIn) withoutCredential(read map[string][]Way) {
	s.named(read)
	s.Keys = map[string]string{}
	if len(read) > 0 {
		s.Notes = append(s.Notes, "the plan has auth: [], and the specification names a way to sign in: a client that sends no credential is not found")
	}
}

// moveKeys puts the places of harness.yaml that the specification does not have into the place of those that only the
// specification has: it can be wrong about them. What a request needs beside a key stays as it is, and a place that both
// have only gets from harness.yaml what comes before the key.
func (s *SignIn) moveKeys(read map[string][]Way, given map[string]string) {
	others := maps.Clone(given)
	for _, ways := range read {
		for _, way := range ways {
			for _, name := range way.Keys {
				delete(others, name)
			}
		}
	}
	if len(others) == 0 {
		return
	}
	for _, op := range slices.Sorted(maps.Keys(read)) {
		for i, way := range read[op] {
			var kept, moved []string
			for _, name := range way.Keys {
				if _, both := given[name]; both {
					kept = append(kept, name)
				} else {
					moved = append(moved, KeyPlace(name))
				}
			}
			if moved == nil {
				continue
			}
			if len(moved) > len(others) {
				s.Notes = append(s.Notes, fmt.Sprintf("%s: the specification wants keys %s, and %s has them %s: a client that leaves the rest out is not found", op, strings.Join(moved, " and "), ConfigFile, strings.Join(places(others), " and ")))
			}
			way.Keys = slices.Sorted(slices.Values(append(kept, slices.Collect(maps.Keys(others))...)))
			read[op][i] = way.alone()
		}
	}
}

// known gives the ways that the scope has every kind for. When it has none for a part of each of them, or the harness
// does not look for that part, it is left out, and noted: a client that forgets it is not found. lost is where an
// operation has a key that cannot be found.
func (s *SignIn) known(op string, ways []Way) (known []Way, lost string) {
	var whole, parts []Way
	var notes []string
	for _, way := range ways {
		have := Way{Token: way.Token && s.HasToken(), Basic: way.Basic && s.Has(AuthBasic)}
		var hidden, missing []string
		for _, name := range way.Keys {
			switch {
			case !s.Has(AuthAPIKey):
				missing = append(missing, KeyPlace(name))
			case !isLookedAt(name):
				hidden = append(hidden, KeyPlace(name))
				lost = cmp.Or(lost, KeyPlace(name))
			default:
				have.Keys = append(have.Keys, name)
			}
		}
		if hidden == nil && missing == nil && have.Token == way.Token && have.Basic == way.Basic {
			whole = append(whole, have)
			continue
		}
		if len(have.Keys) == 0 && !have.Token && !have.Basic {
			continue
		}
		parts = append(parts, have)
		beside := " beside the credential in Authorization"
		if !have.Token && !have.Basic {
			beside = " beside the key"
		}
		tell := func(what, why string) {
			notes = append(notes, op+": the specification wants "+what+beside+", and "+why+": a client that leaves it out is not found")
		}
		if missing != nil {
			tell("a key "+strings.Join(missing, " and "), "the plan's auth has no "+AuthAPIKey)
		}
		if hidden != nil {
			tell("a key "+strings.Join(hidden, " and "), "the harness does not look there")
		}
		if have.Token != way.Token {
			tell("a token in Authorization", "the plan's auth has no kind for it")
		}
		if have.Basic != way.Basic {
			tell("a user in Authorization", "the plan's auth has no kind for it")
		}
	}
	if whole != nil {
		return whole, lost
	}
	s.Notes = append(s.Notes, notes...)
	return parts, lost
}

// A key in the query or in a cookie has its name behind a character that no header has in its own.
const (
	inQuery  = "?"
	inCookie = "="
)

// InQuery is the name that a key in a parameter of the query has among those in headers.
func InQuery(param string) string { return inQuery + param }

// KeyParam gives the parameter back. ok is false for a header.
func KeyParam(name string) (param string, ok bool) { return strings.CutPrefix(name, inQuery) }

// isLookedAt tells whether the harness finds a key in its place.
func isLookedAt(name string) bool { return !strings.HasPrefix(name, inCookie) }

func places(keys map[string]string) (out []string) {
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		out = append(out, KeyPlace(name))
	}
	return out
}

// KeyPlace says in words where a key stands.
func KeyPlace(name string) string {
	if param, ok := strings.CutPrefix(name, inQuery); ok {
		return "in the query as " + param
	}
	if cookie, ok := strings.CutPrefix(name, inCookie); ok {
		return "in the cookie " + cookie
	}
	return "in " + name
}

// KeysOf lists the keys of some ways that the harness finds, and the place of one that it does not.
func KeysOf(byOp map[string][]Way) (names []string, elsewhere string) {
	for _, op := range slices.Sorted(maps.Keys(byOp)) {
		for _, way := range byOp[op] {
			for _, name := range way.Keys {
				if isLookedAt(name) {
					names = append(names, name)
				} else {
					elsewhere = cmp.Or(elsewhere, KeyPlace(name))
				}
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names), elsewhere
}

// KeyPlaceError is an API key that the harness would not find.
type KeyPlaceError struct{ why string }

func (e *KeyPlaceError) Error() string { return e.why }

// Unwrap makes it one of the things that have to agree.
func (e *KeyPlaceError) Unwrap() error { return &MismatchError{[]string{e.why}} }

// KeyHeaderToWrite is what harness init emulator writes when no specification says where the API key goes. The files can be
// read with it, so that the rest can be built, and nothing runs.
const KeyHeaderToWrite = "Write-The-Header-Of-The-Key"

// NoKeyHeader tells why no place is known for the key of api-key. elsewhere is where the specification has it.
func NoKeyHeader(elsewhere string) string {
	if elsewhere != "" {
		return fmt.Sprintf("the specification wants the API key %s, which the harness does not support: it has keys in a header and in the query. When the vendor takes one there too, name it under apiKeyHeaders or apiKeyParams in %s; before there is such a file, correct a copy of the specification in the repo of the plan, and name that file in the plan", elsewhere, ConfigFile)
	}
	return fmt.Sprintf("the scope has the auth api-key, and the specification does not say where the key goes: name its header under apiKeyHeaders in %s, such as { X-Api-Key: \"\" }, or its parameter in the query under apiKeyParams, such as [api_key]", ConfigFile)
}

// alone takes the token and the user out of a way whose key is in Authorization: there is one such header.
func (w Way) alone() Way {
	if slices.Contains(w.Keys, "Authorization") {
		w.Token, w.Basic = false, false
	}
	return w
}

// Ways reads from an OpenAPI document how each operation can be signed in to. An operation that says nothing the
// harness knows is not in byOp. KeyPlace tells where a key stands.
func Ways(document []byte) (byOp map[string][]Way, err error) {
	type requirement map[string]json.RawMessage
	var doc struct {
		Security   []requirement
		Paths      map[string]map[string]json.RawMessage
		Components struct {
			SecuritySchemes map[string]struct {
				Type, In, Name, Scheme string
			}
		}
	}
	if err := json.Unmarshal(document, &doc); err != nil {
		return nil, errors.New("is not an OpenAPI document as JSON")
	}
	wayOf := func(r requirement) Way {
		var way Way
		for id := range r {
			switch scheme := doc.Components.SecuritySchemes[id]; strings.ToLower(scheme.Type) {
			case "apikey":
				name := map[string]string{"query": inQuery, "cookie": inCookie}[scheme.In] + scheme.Name
				if scheme.In == "header" {
					name = http.CanonicalHeaderKey(scheme.Name)
				}
				if !slices.Contains(way.Keys, name) {
					way.Keys = append(way.Keys, name)
				}
			case "http":
				way.Basic = way.Basic || strings.EqualFold(scheme.Scheme, "basic")
				way.Token = way.Token || !strings.EqualFold(scheme.Scheme, "basic")
			case "oauth2", "openidconnect":
				way.Token = true
			}
		}
		slices.Sort(way.Keys)
		return way.alone()
	}
	byOp = map[string][]Way{}
	for path, item := range doc.Paths {
		for method, data := range item {
			var op struct {
				OperationID string
				Security    *[]requirement
			}
			if json.Unmarshal(data, &op) != nil { // the parameters of a path are no operation
				continue
			}
			list := doc.Security
			if op.Security != nil {
				list = *op.Security
			}
			id := cmp.Or(op.OperationID, strings.ToUpper(method)+" "+path)
			for _, r := range list {
				if way := wayOf(r); len(way.Keys) > 0 || way.Token || way.Basic {
					byOp[id] = append(byOp[id], way)
				}
			}
		}
	}
	return byOp, nil
}
