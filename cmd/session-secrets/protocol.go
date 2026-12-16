package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/akostibas/session-secrets-skill/internal/proc"
)

const maxTTL = 24 * time.Hour

var nameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type request struct {
	Op      string            `json:"op"` // get | add | list | revoke
	Names   []string          `json:"names,omitempty"`
	Secrets map[string]string `json:"secrets,omitempty"`
	Refs    map[string]string `json:"refs,omitempty"`
}

type response struct {
	Err     string            `json:"err,omitempty"`
	Secrets map[string]string `json:"secrets,omitempty"`
	Names   []string          `json:"names,omitempty"`
	Refs    map[string]string `json:"refs,omitempty"`
	Expires time.Time         `json:"expires"`
}

// agentConfig is handed to a new agent on its stdin, never in argv or env.
type agentConfig struct {
	Anchor  proc.ID           `json:"anchor"`
	Expires time.Time         `json:"expires"`
	Socket  string            `json:"socket"`
	Secrets map[string]string `json:"secrets"`
	Refs    map[string]string `json:"refs"`
}

func socketDir() (string, error) {
	dir := filepath.Join(os.TempDir(), "session-secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode().Perm() != 0o700 || !ok || int(sys.Uid) != os.Getuid() {
		return "", fmt.Errorf("%s must be a directory you own with mode 0700", dir)
	}
	return dir, nil
}

func socketPath(anchor proc.ID) (string, error) {
	dir, err := socketDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("%d-%d.sock", anchor.PID, anchor.Start)), nil
}

// call sends one request; ok is false when no agent is listening.
func call(sock string, req request) (resp response, ok bool, err error) {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return response{}, false, nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return response{}, true, err
	}
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return response{}, true, fmt.Errorf("agent closed the connection: %w", err)
	}
	if resp.Err != "" {
		return resp, true, fmt.Errorf("%s", resp.Err)
	}
	return resp, true, nil
}
