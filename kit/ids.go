package kit

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"
)

// ID gives the number of an object. It follows from the resource and the key, so the same seed has the
// same ids in every run. It is from 1 to 2147483647, which every
// client can hold.
func ID(resource, key string) int64 {
	sum := sha256.Sum256([]byte(resource + "\x00" + key))
	return within(binary.BigEndian.Uint32(sum[:4]))
}

func within(n uint32) int64 { return int64(n&math.MaxInt32)%math.MaxInt32 + 1 }

// NodeID gives the opaque id of an object, as GraphQL uses it. ReadNodeID takes it apart again.
func NodeID(resource, key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(resource + ":" + key))
}

// ReadNodeID gives the resource and the key of a NodeID.
func ReadNodeID(id string) (resource, key string, ok bool) {
	data, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(data), ":")
}
