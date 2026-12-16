//go:build testanchor

package proc

import (
	"fmt"
	"os"
	"strconv"
)

// AnchorEnv picks an ancestor pid as the anchor, so integration tests can run
// outside Claude Code. Release builds don't contain this.
const AnchorEnv = "SESSION_SECRETS_ANCHOR_PID"

func init() {
	anchorOverride = func(chain []info) (ID, error) {
		want, err := strconv.Atoi(os.Getenv(AnchorEnv))
		if err != nil || want <= 1 {
			return ID{}, fmt.Errorf("%s must name an ancestor pid", AnchorEnv)
		}
		for _, p := range chain[1:] {
			if p.id.PID == want {
				return p.id, nil
			}
		}
		return ID{}, fmt.Errorf("%s=%d is not an ancestor of this process", AnchorEnv, want)
	}
}
