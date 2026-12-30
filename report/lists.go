package report

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// lists follows every list of a run from page to page. What an answer gave to go on with leads to its list, whatever else the
// request says. Only when no answer gave it do the parameters tell which list a request is of.
type lists struct {
	named  map[string]*family
	nested map[siblings]*group
	unread map[string]map[string]int                    // by operation and by the name of the lists, how many of them no call read to the end
	kinds  map[string]map[string]*oneKind               // by operation, the lists of which an answer had the first page
	counts map[string]map[[2]string]*contract.ListsRead // the same by their name and the names in their filters
}

func newLists() *lists {
	return &lists{named: map[string]*family{}, nested: map[siblings]*group{}, unread: map[string]map[string]int{}, kinds: map[string]map[string]*oneKind{}, counts: map[string]map[[2]string]*contract.ListsRead{}}
}

// family is the lists of one name.
type family struct {
	name   string
	exact  map[string]*list   // by codec.Page.Of
	alike  map[string][]*list // by what that is without its points in time
	paths  map[string][]*list // by the path of REST
	given  map[string][]*lead // by what an answer gave
	placed map[place]*lead    // by the page whose answer gave it, for a request that is sent twice
	turned map[place]*lead    // by the page that went on with it, for the same reason
	tried  map[codec.Page]*try
	failed map[string]*try // the same for REST and gRPC, by what the request says of its page
}

// place is a page of a connection at one place of the answers to one query.
type place struct {
	codec.Page
	at, query string
}

// try is what a request went on with. While it is open, no right answer came: a client that sends it again wants the same
// page, and not that of another list with the same cursor.
type try struct {
	lead *lead
	list *list
	open bool
}

// list is one list of an operation, or of a connection.
type list struct {
	of    string
	times []time.Time
	asked map[string]bool            // the pages after the first that a call asked for
	more  map[string]map[string]bool // by operation, the pages of which an answer said that there is one after it
	due   map[string]int             // by operation, how many leads have to be followed and are not
	gave  map[string]*lead           // by operation and lead, for REST and gRPC
	told  map[string]bool            // the values beside the items that a client can send along with a number of a page
}

// lead is what an answer gave to go on with a list.
type lead struct {
	list *list
	op   string
	used bool
	due  bool
	in   string // for GraphQL, as codec.Page has it
	of   *group
}

// siblings are the lists with one Of of which the answers to one query have pages, such as the members of each team: on each
// page of the teams, or each in an answer of its own.
type siblings struct {
	query string
	list  *list
}

// group is the leads to siblings. A client that goes on with one by its cursor does so with each; one that goes on with none
// may read them again in another way.
type group struct {
	leads []*lead
	used  bool
}

type oneKind struct {
	count *contract.ListsRead
	paged bool
}

// isUnread tells whether no call read the list to its end: an answer said that there is a next page, and so did that of each
// page that a call asked for after the first. Whichever came first does not matter.
func (l *list) isUnread(op string) bool {
	if l.due[op] > 0 {
		return true
	}
	more := l.more[op]
	if len(more) == 0 {
		return false
	}
	for at := range l.asked {
		if !more[at] {
			return false
		}
	}
	return true
}

func (l *list) isOpen() bool {
	for op := range l.more {
		if l.isUnread(op) {
			return true
		}
	}
	return false
}

// change does something to a list, and counts anew whether it is unread.
func (s *lists) change(name string, l *list, do func()) {
	count := func(n int) {
		for op := range l.more {
			if l.isUnread(op) {
				if s.unread[op] == nil {
					s.unread[op] = map[string]int{}
				}
				s.unread[op][name] += n
			}
		}
	}
	count(-1)
	do()
	count(1)
}

func (s *lists) family(name string) *family {
	f := s.named[name]
	if f == nil {
		f = &family{name: name, exact: map[string]*list{}, alike: map[string][]*list{}, paths: map[string][]*list{}, given: map[string][]*lead{}, placed: map[place]*lead{}, turned: map[place]*lead{}, tried: map[codec.Page]*try{}, failed: map[string]*try{}}
		s.named[name] = f
	}
	return f
}

// find gives the list of a request by what it says.
func (f *family) find(page codec.Page) *list {
	exact := f.exact[page.Of]
	path, _, _ := strings.Cut(page.Of, "?")
	if page.Loose && (exact == nil || !exact.isOpen()) {
		// It can be the rest of several lists, and goes on with one of them: as many have to be read to the end as there are.
		for _, asked := range []bool{false, true} {
			for _, l := range f.paths[path] {
				if page.Continues(l.of) && (l.isOpen() || asked && l.asked[page.At]) {
					return l
				}
			}
		}
	}
	if exact != nil {
		return exact
	}
	rest, times := codec.Times(page.Of)
	if page.At != "" && len(times) > 0 {
		if l := nearest(f.alike[rest], times); l != nil {
			l.times, f.exact[page.Of] = times, l
			return l
		}
	}
	if l := f.widened(page); l != nil {
		f.exact[page.Of] = l
		return l
	}
	l := &list{of: page.Of, times: times, asked: map[string]bool{}, more: map[string]map[string]bool{}, due: map[string]int{}, gave: map[string]*lead{}, told: map[string]bool{}}
	f.exact[page.Of], f.alike[rest], f.paths[path] = l, append(f.alike[rest], l), append(f.paths[path], l)
	return l
}

// widened gives the list of a page after the first that says more than its first page did, such as the id of a snapshot. Its
// answers had each value that is new: any other one is a filter, which makes another list.
func (f *family) widened(page codec.Page) (best *list) {
	mine := strings.Split(page.Of, "?")
	if page.At == "" || len(mine) != 3 {
		return nil
	}
	said, most := strings.Split(mine[1], "&"), -1
	for _, l := range f.paths[mine[0]] {
		theirs := strings.Split(l.of, "?")
		if len(l.told) == 0 || len(theirs) != 3 || theirs[2] != mine[2] {
			continue
		}
		first := strings.Split(theirs[1], "&")
		if theirs[1] == "" {
			first = nil
		}
		if len(first) <= most || slices.ContainsFunc(first, func(one string) bool { return !slices.Contains(said, one) }) {
			continue
		}
		if !slices.ContainsFunc(said, func(one string) bool {
			_, value, _ := strings.Cut(one, "=")
			value, err := url.QueryUnescape(value)
			return !slices.Contains(first, one) && (err != nil || !l.told[value])
		}) {
			best, most = l, len(first)
		}
	}
	return best
}

// turning is how long a client can take from one page to the next, when it counts a time in its filter anew for each. Windows
// of time that are lists of their own are longer.
const turning = 2 * time.Minute

func nearest(all []*list, times []time.Time) (best *list) {
	least := turning
	for _, l := range all {
		if len(l.times) != len(times) {
			continue
		}
		far := time.Duration(0)
		for i, t := range times {
			far = max(far, t.Sub(l.times[i]).Abs())
		}
		if far < least {
			best, least = l, far
		}
	}
	return best
}

// led gives the lead that a request follows; nil when no answer gave one. Several lists can give the same, such as a cursor
// that is a number: then the parameters tell which it is, or what is around the list, and when they do not, each request goes on
// with one of them.
func (f *family) led(op string, page codec.Page, leads []string, tried *lead) *lead {
	for _, name := range leads {
		all := f.given[name]
		if len(all) < 2 {
			if len(all) == 1 {
				return all[0]
			}
			continue
		}
		if exact := f.exact[page.Of]; exact != nil && !page.Loose && exact.gave[op+" "+name] != nil {
			return exact.gave[op+" "+name]
		}
		rest, times := codec.Times(page.Of)
		var best *lead
		most := -1
		for _, one := range all {
			fits := 0
			for _, says := range [...]bool{ // the surest first
				one.list.of == page.Of || f.exact[page.Of] == one.list || page.Loose && page.Continues(one.list.of),
				len(times) > 0 && f.isNear(one.list, rest, times),
				one.in == page.In,
				one == tried,
				!one.used,
				one.list.of == page.Of,
				one.due || one.of == nil && one.list.isOpen(),
			} {
				if fits *= 2; says {
					fits++
				}
			}
			if fits > most {
				best, most = one, fits
			}
		}
		return best
	}
	return nil
}

func (f *family) isNear(l *list, rest string, times []time.Time) bool {
	other, _ := codec.Times(l.of)
	return other == rest && nearest([]*list{l}, times) != nil
}

// add takes a lead of an answer in.
func (f *family) add(name, op string, l *list) {
	if l.gave[op+" "+name] != nil {
		return
	}
	one := &lead{list: l, op: op}
	l.gave[op+" "+name], f.given[name] = one, append(f.given[name], one)
}

// has notes a page of which an answer to an operation said that there is one after it.
func (s *lists) has(name, op, at string, l *list) {
	s.change(name, l, func() {
		if l.more[op] == nil {
			l.more[op] = map[string]bool{}
		}
		l.more[op][at] = true
	})
}

func (s *lists) asks(name, at string, l *list) {
	s.change(name, l, func() { l.asked[at] = true })
}

// turn takes in the request and the answer of an exchange of REST or gRPC. later tells that it asked for a page after the first.
// The answer counts when it is a good one.
func (s *lists) turn(op string, page codec.Page, leads []string, good, more bool, next []string) (later bool) {
	f := s.family(page.List)
	key := strings.Join(append([]string{op, page.Of, page.At}, leads...), " ")
	was := f.failed[key]
	if was == nil {
		was = &try{lead: f.led(op, page, leads, nil)}
		if was.lead != nil {
			was.list = was.lead.list
		} else {
			was.list = f.find(page)
		}
	}
	l := was.list
	if was.lead != nil {
		was.lead.used = true
		if page.At == "" {
			page.At = leads[0] // an address that says nothing of a page where the harness looks
		}
	}
	if good {
		delete(f.failed, key)
	} else if page.At != "" {
		f.failed[key] = was
	}
	if page.At != "" {
		s.asks(f.name, page.At, l)
	}
	if good && more {
		s.has(f.name, op, page.At, l)
		for _, name := range next {
			if value, is := strings.CutPrefix(name, codec.Told); is {
				l.told[value] = true
			} else {
				f.add(name, op, l)
			}
		}
	}
	return page.At != ""
}

// shown takes in those of an exchange of GraphQL. A request can ask for several pages, and an answer can have one of them
// several times: with the same cursor for each of several objects.
func (s *lists) shown(pages []codec.Page, answered []codec.ShownPage) {
	went := map[place]*lead{}
	lists := map[place]*list{}
	has := map[codec.Page]bool{}
	for _, one := range answered {
		f, page := s.family(one.List), place{one.Page, one.Place, one.Query}
		if one.At == "" || lists[page] != nil {
			continue
		}
		has[one.Page] = true
		lead := f.turned[page]
		if lead == nil {
			tried := f.tried[one.Page]
			if tried == nil {
				tried = &try{}
				f.tried[one.Page] = tried
			}
			if tried.open {
				lead = tried.lead
			}
			lead = f.led("", one.Page, []string{one.At}, lead)
			if tried.open = false; tried.lead == nil {
				tried.lead = lead
			}
			if lead == nil {
				lists[page] = f.find(one.Page)
				s.asks(f.name, one.At, lists[page])
				continue
			}
			f.turned[page] = lead
		}
		s.follow(f.name, lead)
		s.asks(f.name, one.At, lead.list)
		went[page], lists[page] = lead, lead.list
	}
	for _, page := range pages {
		if has[page] {
			continue
		}
		f := s.family(page.List)
		tried := f.tried[page]
		if tried == nil || tried.lead == nil {
			tried = &try{lead: f.led("", page, []string{page.At}, nil), open: true}
			f.tried[page] = tried
		}
		if tried.lead == nil {
			s.asks(f.name, page.At, f.find(page))
			continue
		}
		s.follow(f.name, tried.lead)
		s.asks(f.name, page.At, tried.lead.list)
	}
	for _, one := range answered {
		f, page := s.family(one.List), place{one.Page, one.Place, one.Query}
		l := lists[page]
		if l == nil {
			l = f.find(one.Page)
		}
		if !one.More {
			continue
		}
		s.has(f.name, one.Op, one.At, l)
		if one.Next == "" {
			continue
		}
		given := f.placed[page]
		if given == nil {
			all := s.nested[siblings{one.Query, l}]
			if all == nil {
				all = &group{}
				s.nested[siblings{one.Query, l}] = all
			}
			given = &lead{list: l, op: one.Op, in: one.In, of: all}
			all.leads = append(all.leads, given)
			f.placed[page] = given
			if went[page] != nil || all.used {
				s.owe(f.name, given)
			}
		}
		if !slices.Contains(f.given[one.Next], given) {
			f.given[one.Next] = append(f.given[one.Next], given)
		}
	}
}

// owe makes a lead one that has to be followed.
func (s *lists) owe(name string, one *lead) {
	if one.used || one.due {
		return
	}
	s.change(name, one.list, func() { one.due = true; one.list.due[one.op]++ })
}

func (s *lists) follow(name string, one *lead) {
	if one.used {
		return
	}
	one.used = true
	if one.due {
		s.change(name, one.list, func() { one.due = false; one.list.due[one.op]-- })
	}
	if one.of.used {
		return
	}
	one.of.used = true
	for _, other := range one.of.leads {
		s.owe(name, other)
	}
}

// saw notes a list of which a right answer had the first page and said whether there is a next one.
func (s *lists) saw(op string, page codec.Page, more bool) {
	if s.kinds[op] == nil {
		s.kinds[op], s.counts[op] = map[string]*oneKind{}, map[[2]string]*contract.ListsRead{}
	}
	filter, _ := codec.Times(page.Filter)
	key := page.List + "?" + filter
	k := s.kinds[op][key]
	if k == nil {
		name := [2]string{page.List, page.Names}
		if s.counts[op][name] == nil {
			s.counts[op][name] = &contract.ListsRead{List: page.List, With: Mask(page.Names)}
		}
		k = &oneKind{count: s.counts[op][name]}
		k.count.Read++
		s.kinds[op][key] = k
	}
	if more && !k.paged {
		k.paged = true
		k.count.Paged++
	}
}

// read gives the lists of an operation, counted by their name and the names in their filters.
func (s *lists) read(op string) []contract.ListsRead {
	var out []contract.ListsRead
	for _, name := range slices.SortedFunc(maps.Keys(s.counts[op]), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
		out = append(out, *s.counts[op][name])
	}
	return out
}

// unasked names the lists of an operation that no call read to the end.
func (s *lists) unasked(op string) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(s.unread[op])) {
		if s.unread[op][name] > 0 {
			out = append(out, name)
		}
	}
	return out
}

// turn looks for lists that have a next page which no call asks for, and tells whether that changed. A call that asks counts
// however it ends, and also for another operation: GraphQL can go on with an inner list from any place. later tells whether the
// request goes on with a list, also when it has no parameter that says so.
func (w *Writer) turn(r *contract.Record, e Exchange) (later, changed bool) {
	later = e.Match.NextPage
	if w.options.Cases { // most cases of a suite are about one page, and one of each list about all of them
		return later, false
	}
	good := r.Verdict == contract.OK && r.Response != nil && r.Response.Status < http.StatusBadRequest
	if e.Shown != nil || contract.IsGraphQL(e.Match.Op) {
		var answered []codec.ShownPage
		if good && e.Shown != nil {
			answered = e.Shown.Pages
		}
		w.lists.shown(e.Match.Pages, answered)
		for _, one := range answered {
			if one.At == "" {
				w.lists.saw(one.Op, one.Page, one.More)
			}
		}
	} else {
		for _, page := range e.Match.Pages {
			later = w.lists.turn(r.Op, page, e.Match.Leads, good, e.More, e.Next) || later
			if good && !later && !e.Silent && w.paginated[r.Op] {
				w.lists.saw(r.Op, page, e.More)
			}
		}
	}
	if later {
		for _, op := range operationsOf(r.Op, w.coverage.Operations) {
			w.paged[op] = true
		}
	}
	if good && e.Shown != nil {
		for _, op := range e.Shown.Ops {
			w.says(op, !slices.Contains(e.Shown.Silent, op))
		}
	} else if good {
		w.says(r.Op, !e.Silent)
	}
	for i := range w.coverage.Operations {
		o := &w.coverage.Operations[i]
		if now := w.lists.unasked(o.Op); !slices.Equal(now, o.NextUnasked) {
			o.NextUnasked, changed = now, true
		}
		if now := w.silent[o.Op] && !w.told[o.Op] && !w.paged[o.Op]; now != o.NextUntold {
			o.NextUntold, changed = now, true
		}
	}
	for _, op := range operationsOf(r.Op, w.coverage.Operations) {
		i := slices.IndexFunc(w.coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == op })
		if i < 0 {
			continue
		}
		if now := w.lists.read(op); !slices.Equal(now, w.coverage.Operations[i].Lists) {
			w.coverage.Operations[i].Lists, changed = now, true
		}
	}
	return later, changed
}
