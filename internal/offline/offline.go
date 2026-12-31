// Package offline keeps the tests of a package on this machine. A vendor's name stands in many of them, and no mistake
// in a test, or in what it tests, may bring a request to that vendor.
package offline

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Nowhere is where a request ends that would go to another machine: nothing listens on port 1.
const Nowhere = "http://127.0.0.1:1"

// Main is TestMain of a package whose tests make requests:
//
//	func TestMain(m *testing.M) { offline.Main(m) }
func Main(m *testing.M) {
	if err := Set(); err != nil {
		fmt.Fprintln(os.Stderr, "offline:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// Set does it for this process, and for the commands that it starts as far as they go by the proxy variables. It comes
// before the first request. No name of another machine has an address from then on, whoever asks; an address in figures
// is refused by the default transport and by whoever dials with Dial.
func Set() error {
	var err error
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		err = errors.Join(err, os.Setenv(name, Nowhere), os.Setenv(strings.ToLower(name), Nowhere))
	}
	err = errors.Join(err, os.Setenv("NO_PROXY", "localhost,127.0.0.1,::1"), os.Setenv("no_proxy", "localhost,127.0.0.1,::1"))
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errNoNames }}
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return errors.Join(err, errors.New("the default transport is not Go's own"))
	}
	t.DialContext = Dial // its proxy is that of the variables already
	return err
}

// Unused gives an address of this machine for a program that listens there later. Whoever asks for port 0 gets one of the
// system's own range, which is above 32767 on Linux and above 49151 on a Mac. Once an address from there is given back, a test
// of another package can have it: then the program does not start, and whoever waits for it calls that other test. So this one
// is from below, and from no port that this repo names.
func Unused(t testing.TB) string {
	t.Helper()
	for range 100 {
		address := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(12000))
		if l, err := net.Listen("tcp", address); err == nil {
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			return address
		}
	}
	t.Fatal("no port is free")
	return ""
}

var errNoNames = errors.New("a test asks for the address of another machine")

// Dial connects to this machine only.
func Dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !isHere(host) {
		return nil, fmt.Errorf("a test dials %s, which is not this machine", address)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
}

func isHere(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}
