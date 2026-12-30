package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
)

// masker takes credentials out of the logs that a run keeps: those that it knows, and whatever has the shape of one.
type masker struct {
	mu    sync.Mutex
	known []string
}

// add makes values known. A short one would take harmless text out.
func (m *masker) add(values ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range values {
		if len(v) >= 8 && !slices.Contains(m.known, v) {
			m.known = append(m.known, v)
		}
	}
	slices.SortFunc(m.known, func(a, b string) int { return len(b) - len(a) }) // one can have another in it
}

// addCreds makes known what the emulator wrote for its clients, with the lines of the keys beside it.
func (m *masker) addCreds(file string) error {
	dir := os.DirFS(filepath.Dir(file))
	data, err := files.Read(dir, filepath.Base(file))
	if err != nil {
		return err
	}
	creds, err := contract.ParseCreds(file, data)
	if err != nil {
		return err
	}
	keys := []string{creds.App.KeyFile}
	if creds.JWT != nil {
		keys = append(keys, creds.JWT.KeyFile, creds.JWT.CredentialsFile)
	}
	creds.Instance = "" // no credential
	creds.App.KeyFile = ""
	if creds.JWT != nil {
		creds.JWT.KeyFile, creds.JWT.CredentialsFile = "", ""
	}
	var all any
	if data, err = json.Marshal(creds); err == nil {
		err = json.Unmarshal(data, &all)
	}
	if err != nil {
		return err
	}
	m.add(texts(all)...)
	for _, name := range keys {
		if name == "" {
			continue
		}
		data, err := files.Read(dir, name)
		if err != nil {
			return err
		}
		for _, line := range strings.FieldsFunc(string(data), func(r rune) bool { return strings.ContainsRune("\n\r\"\\", r) }) {
			if len(line) >= 40 { // of a key, and no line around it
				m.add(line)
			}
		}
	}
	return nil
}

func texts(v any) (out []string) {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		for _, e := range v {
			out = append(out, texts(e)...)
		}
	case map[string]any:
		for _, e := range v {
			out = append(out, texts(e)...)
		}
	}
	return out
}

func (m *masker) clean(text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.known {
		text = strings.ReplaceAll(text, v, secret.Redacted)
	}
	return secret.Mask(text)
}

// writer gives a writer that cleans whole lines, so that no credential gets by in two parts.
func (m *masker) writer(to io.Writer) *lineWriter { return &lineWriter{m: m, to: to} }

type lineWriter struct {
	m    *masker
	to   io.Writer
	mu   sync.Mutex
	rest []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rest = append(w.rest, p...)
	i := bytes.LastIndexByte(w.rest, '\n')
	if i < 0 {
		return len(p), nil
	}
	_, err := io.WriteString(w.to, w.m.clean(string(w.rest[:i+1])))
	w.rest = slices.Clone(w.rest[i+1:])
	return len(p), err
}

// Close writes a last line that has no end.
func (w *lineWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := io.WriteString(w.to, w.m.clean(string(w.rest)))
	w.rest = nil
	return err
}
