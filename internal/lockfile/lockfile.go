// Package lockfile serialises id allocation between ldapctl processes on the
// same host. Across hosts, use separate uid/gid ranges as the deployment guide
// describes.
package lockfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// DefaultPath is the lock used by mutating commands.
const DefaultPath = "/run/lock/ldapctl.lock"

// mu is held for the whole critical section, so a second goroutine in this
// process waits as well. Callers must not acquire the lock recursively.
var mu sync.Mutex

// Acquire takes the host-wide lock. The returned function releases it and must
// be called exactly once.
func Acquire(path string) (func(), error) {
	mu.Lock()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		mu.Unlock()
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		mu.Unlock()
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	if err := lock(f); err != nil {
		f.Close()
		mu.Unlock()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() {
		_ = unlock(f)
		_ = f.Close()
		mu.Unlock()
	}, nil
}
