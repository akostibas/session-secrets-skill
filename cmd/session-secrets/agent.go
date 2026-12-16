package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/akostibas/session-secrets-skill/internal/proc"
)

type agent struct {
	mu      sync.Mutex
	cfg     agentConfig
	secrets map[string][]byte
	ln      *net.UnixListener
}

// agentMain is the background holder. It never writes secrets anywhere but
// its own memory and the sockets of verified callers.
func agentMain() error {
	if err := proc.Harden(); err != nil {
		return fmt.Errorf("harden: %w", err)
	}
	var cfg agentConfig
	if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	os.Stdin.Close()
	if cfg.Expires.After(time.Now().Add(maxTTL)) {
		return fmt.Errorf("expiry %s is more than %s away", cfg.Expires, maxTTL)
	}
	a := &agent{cfg: cfg, secrets: map[string][]byte{}}
	for k, v := range cfg.Secrets {
		a.secrets[k] = []byte(v)
	}
	a.cfg.Secrets = nil
	if a.cfg.Refs == nil {
		a.cfg.Refs = map[string]string{}
	}

	_ = os.Remove(cfg.Socket)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.Socket, Net: "unix"})
	if err != nil {
		return err
	}
	a.ln = ln
	if err := os.Chmod(cfg.Socket, 0o600); err != nil {
		a.shutdown()
	}

	fmt.Println("ready")
	os.Stdout.Close()

	go a.watch()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			a.shutdown()
		}
		go a.serve(c)
	}
}

// expired compares wall-clock time: cfg.Expires came from JSON so carries no
// monotonic reading, and macOS's monotonic clock stops while the Mac sleeps.
func (a *agent) expired() bool {
	return !time.Now().Before(a.cfg.Expires)
}

func (a *agent) watch() {
	t := time.NewTicker(2 * time.Second)
	for range t.C {
		if a.expired() || !proc.Alive(a.cfg.Anchor) {
			a.shutdown()
		}
	}
}

func (a *agent) shutdown() {
	a.mu.Lock()
	for _, v := range a.secrets {
		clear(v)
	}
	a.secrets = nil
	_ = os.Remove(a.cfg.Socket)
	os.Exit(0)
}

func (a *agent) serve(c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	reply := func(r response) {
		r.Expires = a.cfg.Expires
		_ = json.NewEncoder(c).Encode(r)
	}

	pid, uid, err := proc.Peer(c)
	if err != nil || int(uid) != os.Getuid() || !proc.DescendsFrom(pid, a.cfg.Anchor) {
		reply(response{Err: "refused: caller is not part of the Claude Code session that granted these secrets"})
		return
	}
	if a.expired() {
		a.shutdown()
	}

	var req request
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		reply(response{Err: "bad request"})
		return
	}

	a.mu.Lock()
	// Again under the lock: the Mac may have slept since the check above.
	if a.expired() {
		a.mu.Unlock()
		a.shutdown()
	}
	switch req.Op {
	case "get":
		out := map[string]string{}
		var missing []string
		for _, n := range req.Names {
			if v, ok := a.secrets[n]; ok {
				out[n] = string(v)
			} else {
				missing = append(missing, n)
			}
		}
		a.mu.Unlock()
		if len(missing) > 0 {
			reply(response{Err: fmt.Sprintf("not granted: %v (granted: %v)", missing, a.names())})
			return
		}
		reply(response{Secrets: out})
	case "add":
		for k, v := range req.Secrets {
			if old, ok := a.secrets[k]; ok {
				clear(old)
			}
			a.secrets[k] = []byte(v)
			a.cfg.Refs[k] = req.Refs[k]
		}
		a.mu.Unlock()
		reply(response{Names: a.names()})
	case "list":
		refs := maps.Clone(a.cfg.Refs)
		a.mu.Unlock()
		reply(response{Names: a.names(), Refs: refs})
	case "revoke":
		a.mu.Unlock()
		reply(response{})
		c.Close()
		a.shutdown()
	default:
		a.mu.Unlock()
		reply(response{Err: "unknown op " + req.Op})
	}
}

func (a *agent) names() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for k := range a.secrets {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
