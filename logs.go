package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// defaultLogPaths are the text logs worth scrubbing on a Linux box.
var defaultLogPaths = []string{
	"/var/log/auth.log",
	"/var/log/secure",
	"/var/log/messages",
	"/var/log/syslog",
	"/var/log/daemon.log",
	"/var/log/cron",
	"/var/log/mail.log",
	"/var/log/vsftpd.log",
	"/var/log/proftpd/proftpd.log",
	"/var/log/audit/audit.log",
}

type logStats struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Total   int    `json:"total"`
	Matched int    `json:"matched"`
	Bytes   int64  `json:"bytes"`
}

// scanTextLog counts lines matching sel without touching the file.
func scanTextLog(env *Env, absPath string, sel *Selector) (logStats, error) {
	st := logStats{Path: absPath}
	p := env.Path(absPath)
	fi, err := os.Stat(p)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if fi.IsDir() {
		return st, nil
	}
	st.Exists = true
	st.Bytes = fi.Size()
	f, err := os.Open(p)
	if err != nil {
		return st, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		line, rerr := br.ReadString('\n')
		if len(line) > 0 {
			st.Total++
			if sel.matchLine(strings.TrimRight(line, "\r\n")) {
				st.Matched++
				env.vlog("%s: match %s", absPath, strings.TrimSpace(line))
			}
		}
		if rerr != nil {
			break
		}
	}
	return st, nil
}

// filterTextLog rewrites a text log without the matching lines. The original
// file is truncated and rewritten in place (not renamed), so a syslog daemon
// holding the fd keeps writing to the same file.
func filterTextLog(env *Env, absPath string, sel *Selector) (logStats, error) {
	st, err := scanTextLog(env, absPath, sel)
	if err != nil || !st.Exists || st.Matched == 0 || env.DryRun {
		return st, err
	}
	p := env.Path(absPath)
	src, err := os.Open(p)
	if err != nil {
		return st, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".efface-*")
	if err != nil {
		src.Close()
		return st, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	bw := bufio.NewWriterSize(tmp, 1<<20)
	br := bufio.NewReaderSize(src, 1<<20)
	removed := 0
	for {
		line, rerr := br.ReadString('\n')
		if len(line) > 0 {
			if sel.matchLine(strings.TrimRight(line, "\r\n")) {
				removed++
			} else {
				if _, werr := bw.WriteString(line); werr != nil {
					src.Close()
					tmp.Close()
					return st, werr
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	src.Close()
	if err := bw.Flush(); err != nil {
		tmp.Close()
		return st, err
	}
	tmp.Close()

	// Replace content in place, preserving inode, owner and mode.
	dst, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return st, err
	}
	repl, err := os.Open(tmpName)
	if err != nil {
		dst.Close()
		return st, err
	}
	buf := make([]byte, 1<<20)
	for {
		n, rerr := repl.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				repl.Close()
				dst.Close()
				return st, werr
			}
		}
		if rerr != nil {
			break
		}
	}
	repl.Close()
	_ = dst.Sync()
	if err := dst.Close(); err != nil {
		return st, err
	}
	st.Matched = removed
	return st, nil
}
