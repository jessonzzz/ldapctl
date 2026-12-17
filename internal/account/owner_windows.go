//go:build windows

package account

import "os"

func fileUID(os.FileInfo) (int, bool) { return 0, false }
