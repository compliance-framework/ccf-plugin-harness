// Package google has what keeps a client library of Google on this machine. Such a library has ways out that no proxy
// variable closes, and variables of its own that close them.
package google

import (
	"net/http"
	"strings"
)

// MetadataHost is where a client that has no credentials asks for some. It goes there past the proxy variables.
const MetadataHost = "metadata.google.internal"

// Variables are those for a client whose way out ends in a trap, an address such as 127.0.0.1:18081.
func Variables(trap string) map[string]string {
	return map[string]string{
		"GCE_METADATA_HOST": trap,
		// A certificate of the machine leads to another host, and DirectPath has a way of its own to the vendor.
		"GOOGLE_API_USE_CLIENT_CERTIFICATE": "false",
		"GOOGLE_API_USE_MTLS_ENDPOINT":      "never",
		"GOOGLE_CLOUD_DISABLE_DIRECT_PATH":  "true",
	}
}

// LeadsElsewhere tells whether a variable, such as PUBSUB_EMULATOR_HOST, sends a library to the emulator of somebody else.
// It goes before the address that the client was given.
func LeadsElsewhere(name string) bool { return strings.HasSuffix(name, "_EMULATOR_HOST") }

// AsksForMetadata tells whether a request that came to the trap was meant for the metadata server.
func AsksForMetadata(r *http.Request) bool {
	return r.Method != http.MethodConnect && r.URL.Host == "" && (r.Header.Get("Metadata-Flavor") != "" || strings.HasPrefix(r.URL.Path, "/computeMetadata/"))
}
