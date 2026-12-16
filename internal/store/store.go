// Package store holds the backing secret stores. A reference's scheme
// ("op://...") picks its store; add a store by registering it in All.
package store

import (
	"fmt"
	"sort"
	"strings"
)

// Field is one searchable secret location. It never carries a value.
type Field struct {
	Item  string
	Vault string
	Label string
	Type  string
	Ref   string
}

type Store interface {
	Name() string
	Scheme() string // e.g. "op://"
	// Fetch resolves name→ref to name→value, prompting the user at most once.
	Fetch(refs map[string]string) (map[string]string, error)
	Search(term string) ([]Field, error)
}

var All = []Store{&OnePassword{}}

func For(ref string) (Store, error) {
	for _, s := range All {
		if strings.HasPrefix(ref, s.Scheme()) {
			return s, nil
		}
	}
	return nil, fmt.Errorf("no store handles %q (known: %s)", ref, schemes())
}

func ByName(name string) (Store, error) {
	for _, s := range All {
		if s.Name() == name {
			return s, nil
		}
	}
	return nil, fmt.Errorf("unknown store %q (known: %s)", name, names())
}

// FetchAll groups refs by store so each store prompts once.
func FetchAll(refs map[string]string) (map[string]string, error) {
	groups := map[Store]map[string]string{}
	for name, ref := range refs {
		s, err := For(ref)
		if err != nil {
			return nil, err
		}
		if groups[s] == nil {
			groups[s] = map[string]string{}
		}
		groups[s][name] = ref
	}
	out := map[string]string{}
	for s, g := range groups {
		vals, err := s.Fetch(g)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Name(), err)
		}
		for k, v := range vals {
			out[k] = v
		}
	}
	return out, nil
}

func schemes() string {
	var out []string
	for _, s := range All {
		out = append(out, s.Scheme())
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func names() string {
	var out []string
	for _, s := range All {
		out = append(out, s.Name())
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
