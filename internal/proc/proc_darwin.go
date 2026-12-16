// Package proc identifies processes by (pid, start time) and walks their
// ancestry, so a reused pid is never mistaken for the original process.
package proc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// ID names one process for its whole life: pids get reused, start times don't.
type ID struct {
	PID   int   `json:"pid"`
	Start int64 `json:"start"` // microseconds since the epoch
}

type info struct {
	id   ID
	ppid int
	comm string
}

var ErrNotFound = errors.New("process not found")

func lookup(pid int) (info, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return info{}, err
	}
	// The kernel returns a zeroed record rather than an error for a missing pid.
	if int(k.Proc.P_pid) != pid {
		return info{}, ErrNotFound
	}
	tv := k.Proc.P_starttime
	comm := k.Proc.P_comm[:]
	for i, c := range comm {
		if c == 0 {
			comm = comm[:i]
			break
		}
	}
	return info{
		id:   ID{PID: pid, Start: int64(tv.Sec)*1_000_000 + int64(tv.Usec)},
		ppid: int(k.Eproc.Ppid),
		comm: string(comm),
	}, nil
}

// Alive reports whether the exact process id names is still running.
func Alive(id ID) bool {
	p, err := lookup(id.PID)
	return err == nil && p.id == id
}

// ancestors returns pid and every process above it, nearest first, stopping
// before launchd (pid 1).
func ancestors(pid int) ([]info, error) {
	var out []info
	for pid > 1 {
		p, err := lookup(pid)
		if err != nil {
			return nil, fmt.Errorf("process %d: %w", pid, err)
		}
		out = append(out, p)
		if len(out) > 256 {
			return nil, errors.New("process ancestry too deep")
		}
		pid = p.ppid
	}
	return out, nil
}

// AnchorEnv overrides the anchor with a pid; it must still be an ancestor of
// the caller. Used by tests, which run outside Claude Code.
const AnchorEnv = "SESSION_SECRETS_ANCHOR_PID"

// Anchor finds the Claude Code process the caller runs under: the nearest
// ancestor named "claude". That process defines the session.
func Anchor() (ID, error) {
	chain, err := ancestors(os.Getpid())
	if err != nil {
		return ID{}, err
	}
	if v := os.Getenv(AnchorEnv); v != "" {
		want, err := strconv.Atoi(v)
		if err != nil || want <= 1 {
			return ID{}, fmt.Errorf("%s=%q is not a usable pid", AnchorEnv, v)
		}
		for _, p := range chain[1:] {
			if p.id.PID == want {
				return p.id, nil
			}
		}
		return ID{}, fmt.Errorf("%s=%d is not an ancestor of this process", AnchorEnv, want)
	}
	for _, p := range chain[1:] {
		if p.comm == "claude" {
			return p.id, nil
		}
	}
	return ID{}, errors.New("not running inside a Claude Code session (no ancestor process named \"claude\")")
}

// DescendsFrom reports whether pid is anchor itself or runs beneath it.
func DescendsFrom(pid int, anchor ID) bool {
	chain, err := ancestors(pid)
	if err != nil {
		return false
	}
	for _, p := range chain {
		if p.id == anchor {
			return true
		}
	}
	return false
}

// Peer returns the pid and uid of the process on the other end of a unix socket.
func Peer(c *net.UnixConn) (pid int, uid uint32, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var opErr error
	err = raw.Control(func(fd uintptr) {
		pid, opErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if opErr != nil {
			return
		}
		var cred *unix.Xucred
		cred, opErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if opErr == nil {
			uid = cred.Uid
		}
	})
	if err == nil {
		err = opErr
	}
	return pid, uid, err
}

// Harden stops debuggers attaching and turns off core dumps, so the secrets
// held in memory can't be read out that way by other processes of the same user.
func Harden() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return err
	}
	return unix.PtraceDenyAttach()
}
