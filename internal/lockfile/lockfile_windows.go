//go:build windows

package lockfile

import "os"

// Windows is not a supported server platform; the in-process mutex still
// serialises goroutines there.
func lock(*os.File) error   { return nil }
func unlock(*os.File) error { return nil }
