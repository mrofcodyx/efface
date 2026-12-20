package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// wipeJournal removes systemd journal files. On a live host journald is
// stopped first and restarted afterwards so the active journal is released
// and recreated empty. On a mounted tree (--root) only files are removed.
func wipeJournal(env *Env, dry bool) (files int, bytes int64, err error) {
	var targets []string
	bases := []string{"/var/log/journal", "/run/log/journal"}
	for _, base := range bases {
		root := env.Path(base)
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if strings.Contains(d.Name(), ".journal") {
				targets = append(targets, p)
			}
			return nil
		})
	}
	if len(targets) == 0 {
		return 0, 0, nil
	}
	for _, t := range targets {
		if fi, serr := os.Stat(t); serr == nil {
			bytes += fi.Size()
		}
	}
	files = len(targets)
	if dry {
		for _, t := range targets {
			env.step("journal   %-50s would remove", t)
		}
		return files, bytes, nil
	}
	live := env.Root == "" && exists("/run/systemd/system") && findBin("systemctl") != ""
	if live {
		_ = runQuiet("systemctl", "stop", "systemd-journald.socket", "systemd-journald.service")
		defer func() {
			_ = runQuiet("systemctl", "start", "systemd-journald.socket")
			_ = runQuiet("systemctl", "start", "systemd-journald.service")
		}()
	}
	removed := 0
	for _, t := range targets {
		if rerr := os.Remove(t); rerr == nil {
			removed++
			env.vlog("journal removed %s", t)
		} else if env.Verbose {
			env.vlog("journal skip %s: %v", t, rerr)
		}
	}
	return removed, bytes, nil
}

func findBin(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

func runQuiet(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run()
}
