// Package roots finds the certificates that a client trusts without the harness, so that a file which the harness gives it
// does not take them away.
package roots

import "os"

// Read gives them as PEM; nil when there are none in a file. getenv reads a variable.
func Read(getenv func(string) string) []byte {
	places := []string{
		getenv("SSL_CERT_FILE"),
		"/etc/ssl/certs/ca-certificates.crt", // Debian, Alpine
		"/etc/pki/tls/certs/ca-bundle.crt",   // Fedora
		"/etc/ssl/ca-bundle.pem",             // openSUSE
		"/etc/ssl/cert.pem",                  // macOS
	}
	for _, place := range places {
		if data, err := os.ReadFile(place); place != "" && err == nil {
			return data
		}
	}
	return nil
}
