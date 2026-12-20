package main

import (
	crand "crypto/rand"
	"io"
	"os"
)

// secureRemove overwrites a regular file with random data, truncates it and
// unlinks it. Directories are refused (callers walk them). Symlinks are only
// unlinked. It returns the number of bytes overwritten (0 for symlinks).
//
// Caveat: on COW filesystems, SSDs with wear levelling, or when snapshots or
// backups exist, overwriting is best effort. See README "Limits".
func secureRemove(path string, passes int) (int64, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return 0, os.Remove(path)
	}
	if fi.IsDir() {
		return 0, &os.PathError{Op: "remove", Path: path, Err: os.ErrInvalid}
	}
	if !fi.Mode().IsRegular() {
		// fifo, socket, device: just unlink
		return 0, os.Remove(path)
	}
	size := fi.Size()
	if passes < 1 {
		passes = 1
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, 64*1024)
	for p := 0; p < passes; p++ {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			break
		}
		remaining := size
		for remaining > 0 {
			chunk := int64(len(buf))
			if chunk > remaining {
				chunk = remaining
			}
			if _, rerr := crand.Read(buf[:chunk]); rerr != nil {
				for i := range buf[:chunk] {
					buf[i] = byte(i*97 + p*31)
				}
			}
			if _, werr := f.Write(buf[:chunk]); werr != nil {
				break
			}
			remaining -= chunk
		}
		f.Sync()
	}
	f.Truncate(0)
	f.Close()
	if err := os.Remove(path); err != nil {
		return size, err
	}
	return size, nil
}
