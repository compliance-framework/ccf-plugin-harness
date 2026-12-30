package jwt

import (
	"testing"
	"time"
)

func TestSign(t *testing.T) {
	a, b := keys(t)
	now := time.Now()
	text, err := Sign(a, 1001, now)
	if err != nil {
		t.Fatal(err)
	}
	token, err := Parse(text)
	if err != nil || token.Issuer != "1001" || !token.SignedBy(&a.PublicKey) || token.SignedBy(&b.PublicKey) || !token.IssuedAt.Before(now) || token.Expires.Sub(token.IssuedAt) > 10*time.Minute {
		t.Errorf("got %+v, %v", token, err)
	}
}
