// Package page has the arithmetic of lists that come in pages.
package page

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"maps"
	"net/url"
	"strconv"
	"strings"
)

// Window gives the bounds of a page in a list, and the number of the last page. Pages count from 1. A client
// can ask for any number and any size.
func Window(total, number, size int) (from, to, last int) {
	size = min(max(size, 1), max(total, 1))
	last = max((total+size-1)/size, 1)
	if number > last {
		return total, total, last
	}
	from = (max(number, 1) - 1) * size
	return from, min(from+size, total), last
}

// Links writes a Link header for a page of a list, with the relations first, prev, next and last that
// apply. address is the client's own, and param the name of the page's number in its query. number and last count
// from 1, and first is what the vendor calls the first page.
func Links(address string, query url.Values, param string, number, last, first int) string {
	var links []string
	add := func(rel string, n int) {
		links = append(links, link(address, query, param, strconv.Itoa(n-1+first), rel))
	}
	if number > 1 {
		add("prev", min(number-1, last))
	}
	if number < last {
		add("next", number+1)
		add("last", last)
	}
	if number > 1 {
		add("first", 1)
	}
	return strings.Join(links, ", ")
}

// Next writes a Link header that leads to the page of a cursor only. It is empty without one.
func Next(address string, query url.Values, param, cursor string) string {
	if cursor == "" {
		return ""
	}
	return link(address, query, param, cursor, "next")
}

func link(address string, query url.Values, param, value, rel string) string {
	q := maps.Clone(query)
	if q == nil {
		q = url.Values{}
	}
	q.Set(param, value)
	return "<" + address + "?" + q.Encode() + `>; rel="` + rel + `"`
}

// Cursors makes opaque cursors: an offset with a signature, so that one that a client made up is
// refused. They are good for one start of an emulator.
type Cursors struct{ key []byte }

// NewCursors makes a key.
func NewCursors() *Cursors {
	c := &Cursors{key: make([]byte, 32)}
	_, _ = rand.Read(c.key) // it never fails
	return c
}

func (c *Cursors) sum(offset []byte) []byte {
	h := hmac.New(sha256.New, c.key)
	h.Write(offset)
	return h.Sum(nil)[:12]
}

// Write gives the cursor of an offset.
func (c *Cursors) Write(offset int) string {
	b := binary.BigEndian.AppendUint64(nil, uint64(offset))
	return base64.RawURLEncoding.EncodeToString(append(b, c.sum(b)...))
}

// Read gives the offset of a cursor; ok is false for one that Write did not make.
func (c *Cursors) Read(cursor string) (offset int, ok bool) {
	data, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(data) != 20 || !hmac.Equal(data[8:], c.sum(data[:8])) {
		return 0, false
	}
	return int(binary.BigEndian.Uint64(data[:8])), true
}
