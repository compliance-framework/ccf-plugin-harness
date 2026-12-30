package gql

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

const cursorPrefix = "cursor:v1:"

const errCursor = ArgumentError("the cursor is not one that this list gave")

// cursor is opaque to a client. It has the place of an item, counted from 1, and a mark of what the item is: so a cursor
// of another list is refused, and one stays good when the list gets longer or shorter before it.
func cursor(place int, item any) (string, error) {
	mark, err := markOf(item)
	return base64.StdEncoding.EncodeToString([]byte(cursorPrefix + strconv.Itoa(place) + ":" + mark)), err
}

func markOf(item any) (string, error) {
	data, err := json.Marshal(item)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8]), err
}

// placeOf finds the item that an argument's cursor is of.
func placeOf[T any](items []T, args map[string]any, name string) (place int, given bool, err error) {
	text, given := args[name].(string)
	if !given {
		return 0, false, nil
	}
	plain, _ := base64.StdEncoding.DecodeString(text)
	rest, ours := strings.CutPrefix(string(plain), cursorPrefix)
	number, mark, _ := strings.Cut(rest, ":")
	if place, err = strconv.Atoi(number); err != nil || !ours {
		return 0, false, errCursor
	}
	is := func(i int) bool {
		if i < 1 || i > len(items) {
			return false
		}
		have, err := markOf(items[i-1])
		return err == nil && have == mark
	}
	if is(place) { // two items can be alike
		return place, true, nil
	}
	for i := range items {
		if is(i + 1) {
			return i + 1, true, nil
		}
	}
	return 0, false, errCursor
}

// Connection cuts a list as first, after, last and before say, and gives it in the form that Relay has for it: nodes,
// edges with their cursors, pageInfo and totalCount. A resolver filters the list first, by the arguments that are its
// own. A cursor from another list is an error of the client. Without first and last the list is given whole: when a
// vendor wants one of them, or has a limit for them, the resolver has to say so, because a schema does not.
func Connection[T any](items []T, args map[string]any) (map[string]any, error) {
	from, to := 0, len(items)
	if place, given, err := placeOf(items, args, "after"); err != nil {
		return nil, err
	} else if given {
		from = place
	}
	if place, given, err := placeOf(items, args, "before"); err != nil {
		return nil, err
	} else if given {
		to = max(from, place-1)
	}
	if n, given, err := number(args, "first"); err != nil {
		return nil, err
	} else if given {
		to = min(to, from+n)
	}
	if n, given, err := number(args, "last"); err != nil {
		return nil, err
	} else if given {
		from = max(from, to-n)
	}
	nodes, edges, cursors := make([]any, 0, to-from), make([]any, 0, to-from), make([]string, 0, to-from)
	for i := from; i < to; i++ {
		c, err := cursor(i+1, items[i])
		if err != nil {
			return nil, err
		}
		nodes, edges, cursors = append(nodes, items[i]), append(edges, map[string]any{"cursor": c, "node": items[i]}), append(cursors, c)
	}
	info := map[string]any{"hasNextPage": to < len(items), "hasPreviousPage": from > 0, "startCursor": nil, "endCursor": nil}
	if len(cursors) > 0 {
		info["startCursor"], info["endCursor"] = cursors[0], cursors[len(cursors)-1]
	}
	return map[string]any{"nodes": nodes, "edges": edges, "pageInfo": info, "totalCount": len(items)}, nil
}

// number reads an argument such as first. The check of the request has made it an int.
func number(args map[string]any, name string) (n int, given bool, err error) {
	n, given = args[name].(int)
	if n < 0 {
		return 0, false, ArgumentError(name + " must not be below 0")
	}
	return n, given, nil
}
