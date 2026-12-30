package jwt

import (
	"crypto/rsa"
	"strconv"
	"time"
)

// Sign makes the JWT with which an App asks for a token.
func Sign(key *rsa.PrivateKey, app int64, now time.Time) (string, error) {
	return SignClaims(key, "", map[string]any{"iss": strconv.FormatInt(app, 10), "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix()})
}
