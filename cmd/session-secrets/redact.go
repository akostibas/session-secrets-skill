package main

import (
	"bytes"
	"io"
	"sort"
	"strings"
	"sync"
)

const minRedactLen = 4

type redactor struct {
	mu   sync.Mutex
	out  io.Writer
	buf  []byte
	repl []string // old, new pairs, longest secret first
}

// newRedactor replaces secret values in everything written through it. It
// holds output back until a newline so a value split across writes still
// matches; a secret that itself spans lines is also matched line by line.
func newRedactor(out io.Writer, secrets map[string]string) *redactor {
	type pat struct{ val, name string }
	var pats []pat
	for name, v := range secrets {
		pats = append(pats, pat{v, name})
		if strings.Contains(v, "\n") {
			for _, line := range strings.Split(v, "\n") {
				pats = append(pats, pat{strings.TrimSpace(line), name})
			}
		}
	}
	sort.Slice(pats, func(i, j int) bool { return len(pats[i].val) > len(pats[j].val) })
	r := &redactor{out: out}
	for _, p := range pats {
		if len(p.val) >= minRedactLen {
			r.repl = append(r.repl, p.val, "<redacted:"+p.name+">")
		}
	}
	return r
}

const maxHold = 64 << 10

func (r *redactor) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	cut := bytes.LastIndexByte(r.buf, '\n') + 1
	if cut == 0 && len(r.buf) > maxHold {
		cut = len(r.buf)
	}
	if cut > 0 {
		if err := r.emit(r.buf[:cut]); err != nil {
			return 0, err
		}
		r.buf = append(r.buf[:0], r.buf[cut:]...)
	}
	return len(p), nil
}

func (r *redactor) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.emit(r.buf)
	r.buf = r.buf[:0]
	return err
}

func (r *redactor) emit(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	s := strings.NewReplacer(r.repl...).Replace(string(b))
	_, err := io.WriteString(r.out, s)
	return err
}
