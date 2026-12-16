package store

import "testing"

func TestSplitAccount(t *testing.T) {
	for _, c := range []struct{ in, bare, acct string }{
		{"op://V/I/f", "op://V/I/f", ""},
		{"op://V/I/f?account=my.1password.com", "op://V/I/f", "my.1password.com"},
		{"op://V/I/f?attribute=otp&account=x.example", "op://V/I/f?attribute=otp", "x.example"},
		{"op://Shannon Server/Item/password?account=a", "op://Shannon Server/Item/password", "a"},
	} {
		bare, acct := splitAccount(c.in)
		if bare != c.bare || acct != c.acct {
			t.Errorf("%s: got %q %q", c.in, bare, acct)
		}
	}
}
