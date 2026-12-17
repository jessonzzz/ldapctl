//go:build windows

package securefile

import "os"

const noFollow = 0
const nonBlock = 0

func ownedByCurrentUser(os.FileInfo) bool { return true }

func fileOwner(os.FileInfo) uint32 { return 0 }
