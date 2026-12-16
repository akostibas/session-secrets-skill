// session-secrets lets a Claude Code session use secrets granted once, held
// in memory by a background agent only that session can reach, until expiry.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/akostibas/session-secrets-skill/internal/proc"
	"github.com/akostibas/session-secrets-skill/internal/store"
)

var version = "dev"

const usage = `session-secrets: secrets for one Claude Code session, held in memory until expiry.

  session-secrets search [--store NAME] TERM
      Find secrets in the backing stores. Prints references, never values.
  session-secrets add [--ttl DURATION] NAME=REF...
      Fetch secrets (one prompt per store) and hold them for this session.
      --ttl is required for the first add (max 24h) and refused afterwards:
      later adds share the first one's expiry.
  session-secrets run NAME... -- COMMAND [ARGS...]
      Run COMMAND with the named secrets as environment variables. Their
      values are replaced by <redacted:NAME> in its output.
  session-secrets list
      Show granted names, their references and the expiry. Never values.
  session-secrets revoke
      Wipe every secret for this session now.

Secrets are also wiped when the Claude Code session ends.
Stores: 1password (op://...; search covers every signed-in account).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	// No core dumps from any mode: each one can hold secrets in memory.
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "search":
		err = cmdSearch(args)
	case "add":
		err = cmdAdd(args)
	case "run":
		err = cmdRun(args) // returns only on failure
	case "list":
		err = cmdList()
	case "revoke":
		err = cmdRevoke()
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	case "__agent":
		err = agentMain()
	case store.DumpCommand:
		err = store.Dump(args, os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "session-secrets:", err)
		os.Exit(1)
	}
}

func session() (proc.ID, string, error) {
	anchor, err := proc.Anchor()
	if err != nil {
		return proc.ID{}, "", err
	}
	sock, err := socketPath(anchor)
	return anchor, sock, err
}

func cmdSearch(args []string) error {
	stores := store.All
	if len(args) >= 2 && args[0] == "--store" {
		s, err := store.ByName(args[1])
		if err != nil {
			return err
		}
		stores, args = []store.Store{s}, args[2:]
	}
	if len(args) != 1 || args[0] == "" {
		return errors.New("usage: search [--store NAME] TERM")
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	found := 0
	for _, s := range stores {
		fields, err := s.Search(args[0])
		if err != nil {
			return fmt.Errorf("%s: %w", s.Name(), err)
		}
		for _, f := range fields {
			if found == 0 {
				fmt.Fprintln(tw, "ITEM\tVAULT\tFIELD\tTYPE\tREF")
			}
			found++
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Item, f.Vault, f.Label, f.Type, f.Ref)
		}
	}
	tw.Flush()
	if found == 0 {
		fmt.Printf("nothing matches %q\n", args[0])
	}
	return nil
}

func parseTTL(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("--ttl %q: use a duration like 30m, 4h or 24h", s)
	}
	if d <= 0 || d > maxTTL {
		return 0, fmt.Errorf("--ttl must be more than 0 and at most 24h")
	}
	return d, nil
}

func cmdAdd(args []string) error {
	var ttlArg string
	refs := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--ttl" && i+1 < len(args):
			ttlArg = args[i+1]
			i++
		case strings.HasPrefix(a, "--ttl="):
			ttlArg = strings.TrimPrefix(a, "--ttl=")
		default:
			name, ref, ok := strings.Cut(a, "=")
			if !ok || !nameRE.MatchString(name) {
				return fmt.Errorf("%q: want NAME=REF, NAME a valid environment variable name", a)
			}
			if _, err := store.For(ref); err != nil {
				return err
			}
			refs[name] = ref
		}
	}
	if len(refs) == 0 {
		return errors.New("usage: add [--ttl DURATION] NAME=REF...")
	}
	anchor, sock, err := session()
	if err != nil {
		return err
	}

	sweep(filepath.Dir(sock))
	unlock, err := lockFile(sock + ".lock")
	if err != nil {
		return err
	}
	defer unlock()

	cur, running, err := call(sock, request{Op: "list"})
	if err != nil {
		return err
	}
	var expires time.Time
	if running {
		if ttlArg != "" {
			return fmt.Errorf("secrets are already granted until %s; --ttl can't change that. Leave it off to add to that grant", fmtExpiry(cur.Expires))
		}
		expires = cur.Expires
	} else {
		if ttlArg == "" {
			return fmt.Errorf("--ttl is required for the first add (at most 24h)")
		}
		ttl, err := parseTTL(ttlArg)
		if err != nil {
			return err
		}
		expires = time.Now().Add(ttl).Round(0)
		// A revoke doesn't reset the session's window: until the first
		// grant's deadline passes, a new grant can't outlast it.
		if prev, ok := readDeadline(sock); ok && time.Now().Before(prev) && expires.After(prev) {
			expires = prev
			fmt.Fprintf(os.Stderr, "note: this session's grant window ends %s; capped to that\n", fmtExpiry(prev))
		} else if !ok || !time.Now().Before(prev) {
			if err := writeDeadline(sock, expires); err != nil {
				return err
			}
		}
	}

	vals, err := store.FetchAll(refs)
	if err != nil {
		return err
	}
	if running {
		_, ok, err := call(sock, request{Op: "add", Secrets: vals, Refs: refs})
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("the grant ended while fetching; add again with --ttl")
		}
	} else if err := startAgent(agentConfig{Anchor: anchor, Expires: expires, Socket: sock, Secrets: vals, Refs: refs}); err != nil {
		return err
	}
	names := keys(refs)
	fmt.Printf("granted %s until %s\n", strings.Join(names, ", "), fmtExpiry(expires))
	return nil
}

func startAgent(cfg agentConfig) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "__agent")
	cmd.Env = []string{} // nothing inherited, e.g. DYLD_* or a stray TMPDIR
	// Own session: survives this command and Claude Code's process-group cleanup.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := json.NewEncoder(in).Encode(cfg); err != nil {
		return err
	}
	in.Close()
	got, _ := io.ReadAll(out)
	if strings.TrimSpace(string(got)) != "ready" {
		_ = cmd.Wait()
		return fmt.Errorf("agent failed to start: %s", strings.TrimSpace(string(got)))
	}
	return cmd.Process.Release()
}

func cmdRun(args []string) error {
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 1 || sep == len(args)-1 {
		return errors.New("usage: run NAME... -- COMMAND [ARGS...]")
	}
	names, argv := args[:sep], args[sep+1:]
	_, sock, err := session()
	if err != nil {
		return err
	}
	resp, ok, err := call(sock, request{Op: "get", Names: names})
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("no secrets granted for this session (expired, revoked or never added); use add --ttl")
	}

	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	cmd := exec.Command(path, argv[1:]...)
	cmd.Env = os.Environ()
	for k, v := range resp.Secrets {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stdout, stderr := newRedactor(os.Stdout, resp.Secrets), newRedactor(os.Stderr, resp.Secrets)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	stdout.Flush()
	stderr.Flush()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			os.Exit(128 + int(ws.Signal()))
		}
		os.Exit(exit.ExitCode())
	}
	if err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

func cmdList() error {
	_, sock, err := session()
	if err != nil {
		return err
	}
	resp, ok, err := call(sock, request{Op: "list"})
	if err != nil {
		return err
	}
	if !ok {
		fmt.Println("no secrets granted for this session")
		return nil
	}
	fmt.Printf("expires %s\n", fmtExpiry(resp.Expires))
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, n := range resp.Names {
		fmt.Fprintf(tw, "%s\t%s\n", n, resp.Refs[n])
	}
	return tw.Flush()
}

func cmdRevoke() error {
	_, sock, err := session()
	if err != nil {
		return err
	}
	_, ok, err := call(sock, request{Op: "revoke"})
	if err != nil {
		return err
	}
	if !ok {
		fmt.Println("nothing to revoke")
		return nil
	}
	fmt.Println("revoked: every secret for this session is wiped")
	return nil
}

// The deadline file holds only a timestamp, never a secret.
func readDeadline(sock string) (time.Time, bool) {
	b, err := os.ReadFile(sock + ".deadline")
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t, err == nil
}

func writeDeadline(sock string, t time.Time) error {
	return os.WriteFile(sock+".deadline", []byte(t.UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// sweep removes the lock and deadline files of sessions that have ended.
func sweep(dir string) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.sock.*"))
	for _, f := range files {
		var id proc.ID
		if _, err := fmt.Sscanf(filepath.Base(f), "%d-%d.sock.", &id.PID, &id.Start); err == nil && !proc.Alive(id) {
			_ = os.Remove(f)
		}
	}
}

func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func fmtExpiry(t time.Time) string {
	left := time.Until(t)
	switch {
	case left < 0:
		left = 0
	case left < time.Minute:
		left = left.Round(time.Second)
	default:
		left = left.Round(time.Minute)
	}
	in := left.String()
	if left >= time.Minute {
		in = strings.TrimSuffix(in, "0s")
	}
	return fmt.Sprintf("%s (in %s)", t.Local().Format("2006-01-02 15:04"), in)
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
