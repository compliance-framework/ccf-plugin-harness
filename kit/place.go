package kit

import (
	"fmt"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
)

// placeOf is the file and the line of a handler. It is no part of a request, so it is said at every log level.
func placeOf(h Handler) string {
	f := runtime.FuncForPC(reflect.ValueOf(h).Pointer())
	if f == nil {
		return ""
	}
	return short(f.FileLine(f.Entry()))
}

// placeOfPanic is the line of the emulator's own code at which a panic began. It is called while the panic is recovered.
func placeOfPanic(h Handler) string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for {
		f, more := frames.Next()
		pkg := path.Dir(f.Function) + "/" + strings.SplitN(path.Base(f.Function), ".", 2)[0]
		first, _, _ := strings.Cut(strings.TrimPrefix(pkg, "./"), "/")
		switch {
		case strings.HasSuffix(f.Function, "/kit.(*Server).run"): // the panic is in a library that the handler called
			return placeOf(h)
		case strings.HasPrefix(pkg, harness+"/kit") && !strings.HasSuffix(f.File, "_test.go"):
		case strings.Contains(first, ".") || first == "main": // what has no dot is Go's own
			return short(f.File, f.Line)
		}
		if !more {
			return placeOf(h)
		}
	}
}

const harness = "github.com/compliance-framework/ccf-plugin-harness"

// short leaves out where the emulator was built.
func short(file string, line int) string {
	file = filepath.ToSlash(file)
	return fmt.Sprintf("%s/%s:%d", path.Base(path.Dir(file)), path.Base(file), line)
}
