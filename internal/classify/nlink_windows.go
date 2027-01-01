//go:build windows

package classify

import "os"

// shortcut: native Windows masking is unsupported; implement GetFileInformationByHandle if a native Windows masking backend is ever added.
func fileLinkCount(fi os.FileInfo) uint64 {
	return 1
}
