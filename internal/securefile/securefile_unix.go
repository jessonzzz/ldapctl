//go:build unix

package securefile

import (
	"os"
	"syscall"
)

const noFollow = syscall.O_NOFOLLOW
const nonBlock = syscall.O_NONBLOCK

func ownedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

func fileOwner(info os.FileInfo) uint32 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return 0
}
