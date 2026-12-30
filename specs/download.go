// Package specs pins the vendors' specifications: it downloads them, takes from each the part that a
// scope needs and the index of all its operations, and compares two versions of one. A specification is
// data. Nothing here runs it, and a reference that leaves the document is refused.
package specs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// Downloader gets specifications. Only the harness spec and harness scope commands have one.
type Downloader struct {
	Transport http.RoundTripper // nil is http.DefaultTransport
	Timeout   time.Duration     // for one file, redirects included; 0 is 2 minutes
	MaxBytes  int64             // of one file; 0 is 100 MiB
	Pause     time.Duration     // before the second try of Spec; 0 is a second
	Root      string            // where the path of a source that is a file begins; empty: nobody said
}

// UnreachableError is a source that could not be read.
type UnreachableError struct {
	URL    string
	Status int // of the answer, when there was one
	Err    error
}

// Error leaves out what an address can hold beside the place: a user and a query.
func (e *UnreachableError) Error() string {
	return fmt.Sprintf("%s: %v", contract.ShowAddress(e.URL), e.Err)
}

func (e *UnreachableError) Unwrap() error { return e.Err }

// file reads a source that is no address. It stays below the root, and goes through no link.
func (d *Downloader) file(name string) ([]byte, error) {
	if d.Root == "" {
		return nil, fmt.Errorf("%s is a file of the repo that the plan is in, and not an address: give the root of a checkout of that repo with --source-root of harness spec pin, fetch or verify", name)
	}
	data, err := files.Read(os.DirFS(d.Root), name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: there is no such file below %s. A path in a plan begins at the root of its repo, and the plan itself is at plugins/<plugin>/scope.yaml", name, d.Root)
	}
	return data, err
}

// Get downloads one file. The address and every redirect must be https. A path is read from the root.
func (d *Downloader) Get(ctx context.Context, address string) ([]byte, error) {
	if err := contract.CheckSource(address); err != nil { // it is wrong, and not out of reach
		return nil, fmt.Errorf("%s: %w", contract.ShowAddress(address), err)
	}
	if contract.IsFile(address) {
		return d.file(address)
	}
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(d.Timeout, 2*time.Minute))
	defer cancel()
	data, err := d.get(ctx, address)
	if err != nil {
		if e, ok := errors.AsType[*url.Error](err); ok { // it repeats the address
			err = e.Err
		}
		status, _ := errors.AsType[statusError](err)
		return nil, &UnreachableError{URL: address, Status: int(status), Err: err}
	}
	return data, nil
}

// Spec gets a specification, which has to be there: a file, or a .proto file with all that it imports.
func (d *Downloader) Spec(ctx context.Context, address string) ([]byte, error) {
	if isProto(address) {
		return d.bundle(ctx, address)
	}
	return d.twice(ctx, address)
}

// twice gets a file that has to be there. A server that has it can fail once, so it is asked again.
func (d *Downloader) twice(ctx context.Context, address string) ([]byte, error) {
	data, err := d.Get(ctx, address)
	if _, away := errors.AsType[*UnreachableError](err); !away || ctx.Err() != nil {
		return data, err
	}
	select {
	case <-ctx.Done():
		return nil, err
	case <-time.After(cmp.Or(d.Pause, time.Second)):
	}
	return d.Get(ctx, address)
}

func (d *Downloader) get(ctx context.Context, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if err := onlyHTTPS(req, nil); err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ccf-plugin-harness")
	client := http.Client{Transport: d.Transport, CheckRedirect: onlyHTTPS}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp.StatusCode)
	}
	limit := cmp.Or(d.MaxBytes, files.MaxSize)
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("is larger than %d bytes", limit)
	}
	return data, nil
}

type statusError int

func (e statusError) Error() string { return fmt.Sprintf("the server answered %d", int(e)) }

func onlyHTTPS(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errors.New("only https is followed")
	}
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	return nil
}
