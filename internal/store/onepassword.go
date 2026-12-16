package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// OnePassword reads from the 1Password CLI. It honours OP_ACCOUNT from the
// environment, like op itself.
type OnePassword struct{}

func (*OnePassword) Name() string   { return "1password" }
func (*OnePassword) Scheme() string { return "op://" }

// DumpCommand is the hidden subcommand op runs to hand resolved values back.
const DumpCommand = "__op-dump"

func opBin() string {
	// Test seam: lets tests stand in a fake op.
	if b := os.Getenv("SESSION_SECRETS_OP"); b != "" {
		return b
	}
	return "op"
}

// splitAccount pulls our ?account= parameter off a reference; op itself
// doesn't understand it.
func splitAccount(ref string) (bare, account string) {
	base, query, ok := strings.Cut(ref, "?")
	if !ok {
		return ref, ""
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return ref, ""
	}
	account = q.Get("account")
	q.Del("account")
	if len(q) == 0 {
		return base, account
	}
	return base + "?" + q.Encode(), account
}

// Fetch resolves refs with one `op run` per account, so the user sees one
// prompt each. op puts the values in our child's environment; the child
// prints them back over a pipe, never to the terminal.
func (*OnePassword) Fetch(refs map[string]string) (map[string]string, error) {
	byAccount := map[string]map[string]string{}
	for name, ref := range refs {
		bare, acct := splitAccount(ref)
		if byAccount[acct] == nil {
			byAccount[acct] = map[string]string{}
		}
		byAccount[acct][name] = bare
	}
	out := map[string]string{}
	for acct, group := range byAccount {
		vals, err := opRun(acct, group)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, vals)
	}
	return out, nil
}

func opRun(account string, refs map[string]string) (map[string]string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{"run", "--no-masking"}
	if account != "" {
		args = append(args, "--account", account)
	}
	args = append(args, "--", self, DumpCommand)
	env := os.Environ()
	for name, ref := range refs {
		args = append(args, name)
		env = append(env, name+"="+ref)
	}
	cmd := exec.Command(opBin(), args...)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("op run: %w", err)
	}
	var vals map[string]string
	if err := json.Unmarshal(out.Bytes(), &vals); err != nil {
		return nil, errors.New("op run returned unreadable output")
	}
	for name, ref := range refs {
		v, ok := vals[name]
		if !ok || v == "" || v == ref {
			return nil, fmt.Errorf("%s: %s did not resolve to a value", name, ref)
		}
	}
	return vals, nil
}

// Dump is DumpCommand's body: print the named env vars as JSON.
func Dump(names []string, w io.Writer) error {
	out := map[string]string{}
	for _, n := range names {
		out[n] = os.Getenv(n)
	}
	return json.NewEncoder(w).Encode(out)
}

type opItem struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Info     string   `json:"additional_information"`
	Tags     []string `json:"tags"`
	Vault    struct {
		Name string `json:"name"`
	} `json:"vault"`
	Fields []struct {
		Label     string `json:"label"`
		Type      string `json:"type"`
		Value     string `json:"value"`
		Reference string `json:"reference"`
	} `json:"fields"`
}

const maxSearchItems = 15

// Search covers OP_ACCOUNT if set, else every signed-in account, and tags
// each reference with its account so add never has to guess.
func (*OnePassword) Search(term string) ([]Field, error) {
	accounts := []string{os.Getenv("OP_ACCOUNT")}
	if accounts[0] == "" {
		raw, err := opJSON(nil, "account", "list", "--format", "json")
		if err != nil {
			return nil, err
		}
		var list []struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("op account list: %w", err)
		}
		accounts = accounts[:0]
		for _, a := range list {
			accounts = append(accounts, a.URL)
		}
	}
	var out []Field
	for _, acct := range accounts {
		fields, err := searchAccount(acct, term)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", acct, err)
		}
		out = append(out, fields...)
	}
	return out, nil
}

func searchAccount(account, term string) ([]Field, error) {
	list, err := opJSON(nil, "item", "list", "--account", account, "--format", "json")
	if err != nil {
		return nil, err
	}
	var items []opItem
	if err := json.Unmarshal(list, &items); err != nil {
		return nil, fmt.Errorf("op item list: %w", err)
	}
	term = strings.ToLower(term)
	var hits []opItem
	for _, it := range items {
		hay := strings.ToLower(it.Title + " " + it.Info + " " + strings.Join(it.Tags, " "))
		if strings.Contains(hay, term) {
			hits = append(hits, it)
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	if len(hits) > maxSearchItems {
		return nil, fmt.Errorf("%d items match %q; narrow the search", len(hits), term)
	}
	in, _ := json.Marshal(hits)
	got, err := opJSON(in, "item", "get", "-", "--account", account, "--format", "json")
	if err != nil {
		return nil, err
	}
	var out []Field
	dec := json.NewDecoder(bytes.NewReader(got))
	for {
		var it opItem
		if err := dec.Decode(&it); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("op item get: %w", err)
		}
		for _, f := range it.Fields {
			// op omits CONCEALED values unless --reveal, which we never ask for.
			if f.Reference == "" || (f.Value == "" && f.Type != "CONCEALED") {
				continue
			}
			ref := f.Reference + "?account=" + url.QueryEscape(account)
			if strings.Contains(f.Reference, "?") {
				ref = f.Reference + "&account=" + url.QueryEscape(account)
			}
			out = append(out, Field{Item: it.Title, Vault: it.Vault.Name, Label: f.Label, Type: f.Type, Ref: ref})
		}
	}
	return out, nil
}

func opJSON(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command(opBin(), args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("op %s: %w", strings.Join(args[:2], " "), err)
	}
	return out, nil
}
