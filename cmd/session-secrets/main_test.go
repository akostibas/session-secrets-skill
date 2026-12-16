package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseTTL(t *testing.T) {
	for _, ok := range []string{"1s", "30m", "24h"} {
		if _, err := parseTTL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0s", "-1h", "24h1s", "48h", "tomorrow"} {
		if _, err := parseTTL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRedactor(t *testing.T) {
	var out bytes.Buffer
	r := newRedactor(&out, map[string]string{"TOK": "abcd1234", "PEM": "line-one-xx\nline-two-yy", "TINY": "ab"})
	r.Write([]byte("token=abcd"))
	r.Write([]byte("1234 ok\n"))
	r.Write([]byte("just line-two-yy here\nab stays"))
	r.Flush()
	want := "token=<redacted:TOK> ok\njust <redacted:PEM> here\nab stays"
	if out.String() != want {
		t.Errorf("got %q\nwant %q", out.String(), want)
	}
}

func TestRedactorLongLineSplit(t *testing.T) {
	var out bytes.Buffer
	secret := "s3cr3t-value-xyz"
	r := newRedactor(&out, map[string]string{"S": secret})
	filler := strings.Repeat("a", maxHold-5)
	r.Write([]byte(filler + secret[:8]))
	r.Write([]byte(secret[8:] + " tail"))
	r.Flush()
	if strings.Contains(out.String(), secret[:8]) || !strings.HasSuffix(out.String(), "<redacted:S> tail") {
		t.Fatalf("secret split across the hold limit leaked: ...%q", out.String()[len(out.String())-40:])
	}
}

// Integration: a real agent anchored to a throwaway shell, with a fake op.

func build(t *testing.T) (bin, fakeOp string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "session-secrets")
	if out, err := exec.Command("go", "build", "-tags", "testanchor", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	fakeOp = filepath.Join(dir, "op")
	script := `#!/bin/bash
[ "$1" = run ] || exit 1
shift; while [ "$1" != "--" ]; do shift; done; shift
while IFS='=' read -r k v; do case "$v" in op://*) export "$k=secret-${v##*/}-value";; esac; done < <(env)
exec "$@"
`
	if err := os.WriteFile(fakeOp, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, fakeOp
}

// session runs script in bash, which anchors the session; $B is the binary.
// It returns the output and bash's pid.
func runSession(t *testing.T, bin, fakeOp, script string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", "-c", `export SESSION_SECRETS_ANCHOR_PID=$$; echo "PID=$$"; `+script)
	cmd.Env = append(os.Environ(), "B="+bin, "SESSION_SECRETS_OP="+fakeOp)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("session: %v\n%s", err, out)
	}
	var pid int
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "PID=") {
			pid = atoi(t, strings.TrimPrefix(l, "PID="))
		}
	}
	return string(out), pid
}

func atoi(t *testing.T, s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func sockFor(t *testing.T, pid int) string {
	dir, err := socketDir()
	if err != nil {
		t.Fatal(err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, strconv.Itoa(pid)+"-*.sock"))
	if len(m) == 0 {
		return ""
	}
	return m[0]
}

func waitGone(t *testing.T, sock string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); os.IsNotExist(err) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("agent still running after %s (%s)", within, sock)
}

func TestSessionEndWipes(t *testing.T) {
	bin, op := build(t)
	// The agent must outlive the add command, then go when bash (the session) exits.
	out, pid := runSession(t, bin, op, `"$B" add --ttl 5m X=op://v/i/x && "$B" run X -- sh -c 'test "$X" = secret-x-value && echo GOT'`)
	if !strings.Contains(out, "GOT") {
		t.Fatalf("secret not delivered:\n%s", out)
	}
	sock := sockFor(t, pid)
	if sock == "" {
		t.Fatal("no agent socket after session ended; it should linger until it notices")
	}
	waitGone(t, sock, 6*time.Second)
}

func TestExpiry(t *testing.T) {
	bin, op := build(t)
	out, _ := runSession(t, bin, op, `"$B" add --ttl 2s X=op://v/i/x; sleep 4; "$B" list; "$B" run X -- true; echo "rc=$?"`)
	if !strings.Contains(out, "no secrets granted") || !strings.Contains(out, "rc=1") {
		t.Fatalf("secret outlived its ttl:\n%s", out)
	}
}

func TestOutsiderRefused(t *testing.T) {
	bin, op := build(t)
	// Keep the session alive in the background while this test, which is not
	// beneath it, talks to its agent directly.
	cmd := exec.Command("bash", "-c", `export SESSION_SECRETS_ANCHOR_PID=$$; "$B" add --ttl 1m X=op://v/i/x >/dev/null && echo ready; read -r _`)
	cmd.Env = append(os.Environ(), "B="+bin, "SESSION_SECRETS_OP="+op)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	buf := make([]byte, 6)
	if _, err := stdout.Read(buf); err != nil || string(buf) != "ready\n" {
		t.Fatalf("session didn't start: %q %v", buf, err)
	}
	sock := sockFor(t, cmd.Process.Pid)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	json.NewEncoder(c).Encode(request{Op: "get", Names: []string{"X"}})
	var resp response
	json.NewDecoder(c).Decode(&resp)
	if !strings.HasPrefix(resp.Err, "refused") || len(resp.Secrets) != 0 {
		t.Fatalf("outsider was served: %+v", resp)
	}
}

func TestRevokeDoesNotResetWindow(t *testing.T) {
	bin, op := build(t)
	out, _ := runSession(t, bin, op, `"$B" add --ttl 3s X=op://v/i/x && "$B" revoke && "$B" add --ttl 1h X=op://v/i/x 2>&1; "$B" list; true`)
	if !strings.Contains(out, "capped") || strings.Contains(out, "(in 1h") {
		t.Fatalf("revoke + add extended the window:\n%s", out)
	}
}
