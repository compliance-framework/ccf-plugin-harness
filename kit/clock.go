package kit

import "time"

// Clock has the two times of an emulator. Timestamps in objects follow a clock that stands still, so
// that every run gives the same objects. What a client compares with its own clock cannot: the expiry of
// a token and the reset of a rate limit are real.
type Clock struct {
	Data time.Time // for objects; it moves only through the admin API
	Wire time.Time // the real time
}

// Stamp writes the data clock as it stands in an object.
func (c Clock) Stamp() string { return c.Data.UTC().Format(time.RFC3339) }
