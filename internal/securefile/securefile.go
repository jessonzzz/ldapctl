// Package securefile writes secret-bearing files without following symlinks,
// without trusting pre-created files owned by other users, and with an
// explicit 0600 mode even when the target already exists.
package securefile

import (
	"fmt"
	"os"
	"path/filepath"
)

// Write writes data to path with mode 0600.
//
// The file is opened without following a final symlink and without blocking on
// a FIFO. An existing target must be a regular file owned by the current user;
// its mode is tightened to 0600 before anything is written.
func Write(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing %s: not a regular file (%s)", path, info.Mode().Type())
		}
		if !ownedByCurrentUser(info) {
			return fmt.Errorf("refusing %s: owned by uid %d, not the current user", path, fileOwner(info))
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect %s: %w", path, err)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file next to %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// Append opens path for appending with mode 0600, applying the same checks as
// Write. The caller closes the returned file.
func Append(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|nonBlock|noFollow, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := check(f, path); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func check(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing %s: not a regular file (%s)", path, info.Mode().Type())
	}
	if !ownedByCurrentUser(info) {
		return fmt.Errorf("refusing %s: owned by uid %d, not the current user", path, fileOwner(info))
	}
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}
