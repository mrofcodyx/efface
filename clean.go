package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func cmdClean(env *Env, args []string) int {
	fs2 := newFlagSet(env, "clean")
	userFlag := fs2.String("user", "", "comma separated users or uids to clean for (default: current)")
	hostFlag := fs2.String("host", "", "comma separated hosts/IPs, globs allowed")
	sinceFlag := fs2.String("since", "", "only records/log lines newer than this (-30m, -2h, 2026-12-19 10:00)")
	all := fs2.Bool("all", false, "match every record/line (ignore user/host/since)")
	allUsers := fs2.Bool("all-users", false, "history: every passwd account")
	doHistory := fs2.Bool("history", false, "(module) remove or truncate shell history files")
	doKnownHosts := fs2.Bool("known-hosts", false, "(module) remove matching entries from ~/.ssh/known_hosts")
	doLogins := fs2.Bool("logins", false, "(module) filter wtmp, btmp, utmp and lastlog")
	doLogs := fs2.Bool("logs", false, "(module) remove matching lines from text logs")
	doJournal := fs2.Bool("journal", false, "(module) wipe systemd journal files")
	doTmp := fs2.Bool("tmp", false, "(module) remove matching files in /tmp /var/tmp /dev/shm")
	doPaths := fs2.String("paths", "", "(module) comma separated files/dirs to wipe")
	extraLogs := fs2.String("extra-log", "", "comma separated extra log files to include with --logs (globs allowed)")
	match := fs2.String("match", "", "globs for --tmp (comma separated, matched on file name)")
	older := fs2.String("tmp-older", "", "with --tmp: only files modified before now-minus-duration (e.g. 2h)")
	recursive := fs2.Bool("recursive", false, "allow --paths to descend into directories")
	mode := fs2.String("mode", "wipe", "history mode: wipe (shred+unlink) or truncate")
	passes := fs2.Int("passes", 1, "overwrite passes for wiped files")
	if rc, done := parseCmd(fs2, args); done {
		return rc
	}
	if *passes < 1 {
		return env.fatalf("clean: --passes must be >= 1")
	}
	if *mode != "wipe" && *mode != "truncate" {
		return env.fatalf("clean: --mode must be wipe or truncate")
	}
	now := time.Now()
	since, err := parseTimeSpec(*sinceFlag, now)
	if err != nil {
		return env.fatalf("clean: %v", err)
	}
	// default modules: history + logins + logs
	anyModule := *doHistory || *doLogins || *doLogs || *doJournal || *doTmp || strings.TrimSpace(*doPaths) != "" || *doKnownHosts
	if !anyModule {
		*doHistory, *doLogins, *doLogs = true, true, true
	}

	userSpecs := splitList(*userFlag)
	// default target: current user
	if len(userSpecs) == 0 && *hostFlag == "" && *sinceFlag == "" && !*all {
		userSpecs = []string{env.currentUserName()}
	}
	targetUsers, uerr := env.resolveUsers(userSpecs)
	if uerr != nil && len(userSpecs) > 0 {
		return env.fatalf("clean: %v", uerr)
	}
	var names []string
	for _, u := range targetUsers {
		names = append(names, u.Name)
	}
	sel := newSelector(names, splitList(*hostFlag), since, now)
	sel.All = *all
	if sel.empty() {
		return env.fatalf("clean: no selector (give --user, --host, --since or --all)")
	}
	env.step("selector  %s%s", sel.describe(), dryTag(env))
	actions := 0
	failed := 0

	if *doHistory {
		hu := targetUsers
		if *allUsers {
			all, aerr := env.users()
			if aerr != nil {
				return env.fatalf("clean: %v", aerr)
			}
			hu = all
		}
		res, _ := cleanHistory(env, hu, *mode, *passes)
		if res.Files == 0 {
			env.step("history   (no history files for %d user(s))", len(hu))
		}
		actions += res.Removed
		failed += res.Failed
	}

	if *doKnownHosts {
		ku := targetUsers
		if *allUsers {
			all, aerr := env.users()
			if aerr != nil {
				return env.fatalf("clean: %v", aerr)
			}
			ku = all
		}
		kres := cleanKnownHosts(env, ku, sel)
		if kres.Files == 0 {
			env.step("known_hosts (no known_hosts for %d user(s))", len(ku))
		} else if kres.Matched == 0 {
			env.step("known_hosts %d file(s), %d entries, none match", kres.Files, kres.Entries)
		}
		actions += kres.Matched
		failed += kres.Failed
	}

	if *doLogins {
		for _, p := range []string{"/var/log/wtmp", "/var/log/btmp", "/run/utmp"} {
			st, ferr := filterUtmpFile(env, p, sel)
			if ferr != nil {
				env.step("logins    %-24s ERROR %v", p, ferr)
				failed++
				continue
			}
			if !st.Exists {
				if env.Verbose {
					env.step("logins    %-24s absent", p)
				}
				continue
			}
			if st.Matched == 0 {
				env.step("logins    %-24s %d records, none match", p, st.Total)
				continue
			}
			if env.DryRun {
				env.step("logins    %-24s would remove %d of %d records", p, st.Matched, st.Total)
			} else {
				env.step("logins    %-24s removed %d of %d records (%d kept)", p, st.Matched, st.Total, st.Total-st.Matched)
			}
			actions += st.Matched
		}
		// lastlog: need match count even if file missing
		if exists(env.Path("/var/log/lastlog")) {
			entries, lerr := readLastlog(env)
			if lerr != nil {
				env.step("lastlog   ERROR %v", lerr)
				failed++
			} else {
				m := 0
				for _, e := range entries {
					if lastlogMatch(sel, e) {
						m++
					}
				}
				if m == 0 {
					env.step("logins    %-24s %d entries, none match", "/var/log/lastlog", len(entries))
				} else {
					if env.DryRun {
						env.step("logins    %-24s would clear %d of %d entries", "/var/log/lastlog", m, len(entries))
					} else {
						if _, cerr := cleanLastlog(env, sel); cerr != nil {
							env.step("logins    %-24s ERROR %v", "/var/log/lastlog", cerr)
							failed++
						} else {
							env.step("logins    %-24s cleared %d of %d entries", "/var/log/lastlog", m, len(entries))
						}
					}
					actions += m
				}
			}
		} else if env.Verbose {
			env.step("logins    %-24s absent", "/var/log/lastlog")
		}
	}

	if *doLogs {
		list := append([]string{}, defaultLogPaths...)
		list = append(list, expandLogSpecs(env, splitList(*extraLogs))...)
		for _, p := range list {
			st, ferr := filterTextLog(env, p, sel)
			if ferr != nil {
				env.step("logs      %-28s ERROR %v", p, ferr)
				failed++
				continue
			}
			if !st.Exists {
				if env.Verbose {
					env.step("logs      %-28s absent", p)
				}
				continue
			}
			if st.Matched == 0 {
				env.step("logs      %-28s %d lines, none match  (%s)", p, st.Total, humanSize(st.Bytes))
				continue
			}
			if env.DryRun {
				env.step("logs      %-28s would remove %d of %d lines", p, st.Matched, st.Total)
			} else {
				env.step("logs      %-28s removed %d of %d lines (%d kept)", p, st.Matched, st.Total, st.Total-st.Matched)
			}
			actions += st.Matched
		}
	}

	if *doJournal {
		files, bytes, jerr := wipeJournal(env, env.DryRun)
		if jerr != nil {
			env.step("journal   ERROR %v", jerr)
			failed++
		} else if files == 0 {
			env.step("journal   (no journal files found)")
		} else if env.DryRun {
			env.step("journal   would remove %d files (%s)", files, humanSize(bytes))
			actions += files
		} else {
			env.step("journal   removed %d files (%s)", files, humanSize(bytes))
			actions += files
		}
	}

	if *doTmp {
		pats := splitList(*match)
		var cutoff time.Time
		if *older != "" {
			d, terr := parseDurLoose(strings.TrimPrefix(*older, "-"))
			if terr != nil {
				return env.fatalf("clean: --tmp-older: %v", terr)
			}
			cutoff = now.Add(-d)
		}
		if len(pats) == 0 && cutoff.IsZero() {
			return env.fatalf("clean: --tmp needs --match and/or --tmp-older")
		}
		n, bytes, tfailed := cleanTmp(env, pats, cutoff, *passes)
		if env.DryRun {
			env.step("tmp       would remove %d file(s) (%s)", n, humanSize(bytes))
		} else {
			env.step("tmp       removed %d file(s) (%s)", n, humanSize(bytes))
		}
		actions += n
		failed += tfailed
	}

	if *doPaths != "" {
		n, bytes, pfail, perr := cleanPaths(env, splitList(*doPaths), *recursive, *passes)
		failed += pfail
		if perr != nil {
			env.step("paths     ERROR %v", perr)
			failed++
		} else if env.DryRun {
			env.step("paths     would wipe %d path(s) (%s)", n, humanSize(bytes))
		} else {
			env.step("paths     wiped %d path(s) (%s)", n, humanSize(bytes))
		}
		actions += n
	}

	if env.DryRun {
		env.step("dry-run: nothing changed (%d action(s) planned)", actions)
	} else {
		env.step("done: %d action(s)", actions)
	}
	if failed > 0 {
		env.step("failed: %d error(s) - rerun with -v for detail", failed)
		return 1
	}
	return 0
}

// expandLogSpecs resolves --extra-log entries, expanding shell globs against
// the (possibly --root remapped) filesystem and returning the logical paths
// the log scanner expects.
func expandLogSpecs(env *Env, specs []string) []string {
	var out []string
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		if !strings.ContainsAny(spec, "*?[") {
			out = append(out, spec)
			continue
		}
		matches, _ := filepath.Glob(env.Path(spec))
		for _, m := range matches {
			if fi, err := os.Stat(m); err != nil || fi.IsDir() {
				continue
			}
			if env.Root != "" {
				if rel, err := filepath.Rel(env.Root, m); err == nil {
					m = "/" + filepath.ToSlash(rel)
				}
			}
			out = append(out, m)
		}
	}
	return out
}

func dryTag(env *Env) string {
	if env.DryRun {
		return "  [dry-run]"
	}
	return ""
}

// cleanTmp removes matching regular files and symlinks under the temp dirs.
func cleanTmp(env *Env, pats []string, cutoff time.Time, passes int) (int, int64, int) {
	roots := []string{"/tmp", "/var/tmp", "/dev/shm"}
	n := 0
	failed := 0
	var bytes int64
	for _, dir := range roots {
		base := env.Path(dir)
		_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || p == base {
				return nil
			}
			if d.IsDir() {
				return nil // directories are never removed by --tmp
			}
			name := filepath.Base(p)
			if len(pats) > 0 {
				hit := false
				for _, pat := range pats {
					if ok, _ := filepath.Match(pat, name); ok {
						hit = true
						break
					}
				}
				if !hit {
					return nil
				}
			}
			if !cutoff.IsZero() {
				fi, serr := d.Info()
				if serr != nil || !fi.ModTime().Before(cutoff) {
					return nil
				}
			}
			var sz int64
			if fi, serr := d.Info(); serr == nil {
				sz = fi.Size()
			}
			if env.DryRun {
				env.step("tmp       %-40s would remove (%s)", p, humanSize(sz))
				n++
				bytes += sz
				return nil
			}
			if _, rerr := secureRemove(p, passes); rerr != nil {
				env.step("tmp       %-40s ERROR %v", p, rerr)
				failed++
				return nil
			}
			env.vlog("tmp removed %s", p)
			n++
			bytes += sz
			return nil
		})
	}
	return n, bytes, failed
}

// cleanPaths wipes explicit files (and directories when recursive).
func cleanPaths(env *Env, paths []string, recursive bool, passes int) (int, int64, int, error) {
	var files []string
	var dirs []string
	failed := 0
	for _, raw := range paths {
		rp := env.Path(raw)
		fi, err := os.Lstat(rp)
		if err != nil {
			if os.IsNotExist(err) {
				env.vlog("paths skip %s: not found", raw)
				continue
			}
			return 0, 0, failed, err
		}
		if fi.IsDir() {
			if !recursive {
				return 0, 0, failed, fmt.Errorf("%s is a directory (use --recursive)", raw)
			}
			_ = filepath.WalkDir(rp, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil || p == rp {
					return nil
				}
				if d.IsDir() {
					dirs = append(dirs, p)
				} else {
					files = append(files, p)
				}
				return nil
			})
			dirs = append(dirs, rp)
		} else {
			files = append(files, rp)
		}
	}
	n := 0
	var bytes int64
	for _, f := range files {
		var sz int64
		if fi, err := os.Lstat(f); err == nil {
			sz = fi.Size()
		}
		if env.DryRun {
			env.step("paths     %-44s would wipe (%s)", f, humanSize(sz))
			n++
			bytes += sz
			continue
		}
		got, err := secureRemove(f, passes)
		if err != nil {
			env.step("paths     %-44s ERROR %v", f, err)
			failed++
			continue
		}
		env.vlog("paths wiped %s (%s)", f, humanSize(got))
		n++
		bytes += got
	}
	// deepest dirs first
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if env.DryRun {
			continue
		}
		_ = os.Remove(d) // only removes if empty
	}
	return n, bytes, failed, nil
}
