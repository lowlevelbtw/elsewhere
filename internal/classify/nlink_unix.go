//go:build !windows

package classify

import (
	"os"
	"syscall"
)

func fileLinkCount(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
