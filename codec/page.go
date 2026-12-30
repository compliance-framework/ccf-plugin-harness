package codec

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ListOf writes Page.Of for a list with a path, parameters and a body.
func ListOf(path string, query url.Values, body []byte) string {
	return url.PathEscape(path) + "?" + query.Encode() + "?" + url.QueryEscape(string(body))
}

// Continues tells whether a page that leaves out a part of its list can be one of the list that Of names: it says nothing
// that the other does not say.
func (p Page) Continues(of string) bool {
	mine, theirs := strings.Split(p.Of, "?"), strings.Split(of, "?")
	if !p.Loose || len(mine) != 3 || len(theirs) != 3 || mine[0] != theirs[0] || mine[2] != "" && mine[2] != theirs[2] {
		return false
	}
	said := strings.Split(theirs[1], "&")
	return mine[1] == "" || !slices.ContainsFunc(strings.Split(mine[1], "&"), func(one string) bool { return !slices.Contains(said, one) })
}

// times are the points in time in a filter, as text, or as seconds or milliseconds behind a name that tells of a time.
var times = regexp.MustCompile(`(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d|\d{8}T\d{6})(?:\.\d+)?` +
	`|((?i:since|until|from|start|end|time|date|after|before|newer|older|created|updated|modified)[^&=?"]*["=:<> ]+)(\d{10})(\d{3})?\b`)

// Times takes the points in time out of Page.Of. Two requests with the same rest can ask for one list: a client that wants what
// is newer than an hour can count that hour anew for each page.
func Times(of string) (rest string, at []time.Time) {
	plain, err := url.QueryUnescape(of)
	if err != nil {
		plain = of
	}
	rest = times.ReplaceAllStringFunc(plain, func(one string) string {
		m := times.FindStringSubmatch(one)
		if m[1] == "" {
			seconds, _ := strconv.ParseInt(m[3], 10, 64)
			at = append(at, time.Unix(seconds, 0))
			return m[2] + "\x00"
		}
		for _, layout := range []string{time.DateTime, "2006-01-02T15:04:05", "20060102T150405"} {
			if t, err := time.Parse(layout, m[1]); err == nil {
				at = append(at, t)
				return "\x00"
			}
		}
		return one
	})
	return rest, at
}
