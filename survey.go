package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type histStatus struct {
	User   string `json:"user"`
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Bytes  int64  `json:"bytes"`
	Lines  int    `json:"lines"`
}

type journalStatus struct {
	Dir   string `json:"dir"`
	Files int    `json:"files"`
	Bytes int64  `json:"bytes"`
}

type knownHostStatus struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Entries int    `json:"entries"`
	Matched int    `json:"matched"`
}

type tempStatus struct {
	Dir        string `json:"dir"`
	Files      int    `json:"files"`
	Bytes      int64  `json:"bytes"`
	Owned      int    `json:"owned"`
	OwnedBytes int64  `json:"owned_bytes"`
	SinceHits  int    `json:"since_hits"`
}

type Survey struct {
	Root      string            `json:"root"`
	Target    string            `json:"target"`
	Users     []User            `json:"users"`
	Logins    []utmpStats       `json:"login_records"`
	Lastlog   []LastlogEntry    `json:"lastlog"`
	Histories []histStatus      `json:"histories"`
	Logs      []logStats        `json:"logs"`
	Known     []knownHostStatus `json:"known_hosts"`
	Journal   []journalStatus   `json:"journal"`
	Temp      []tempStatus      `json:"temp"`
	Atime     string            `json:"root_mount_options"`
}

func cmdSurvey(env *Env, args []string) int {
	fl := newFlagSet(env, "survey")
	userFlag := fl.String("user", "", "comma separated users or uids (default: current)")
	hostFlag := fl.String("host", "", "comma separated hosts/IPs, globs allowed")
	sinceFlag := fl.String("since", "", "only count records/log lines newer than this (-30m, -2h, 2026-12-19 10:00)")
	allUsers := fl.Bool("all-users", false, "scan histories and known_hosts of every passwd account")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	now := time.Now()
	since, err := parseTimeSpec(*sinceFlag, now)
	if err != nil {
		return env.fatalf("survey: %v", err)
	}
	userSpecs := splitList(*userFlag)
	if len(userSpecs) == 0 && *hostFlag == "" {
		userSpecs = []string{env.currentUserName()}
	}
	targetUsers, uerr := env.resolveUsers(userSpecs)
	if uerr != nil && len(userSpecs) > 0 {
		return env.fatalf("survey: %v", uerr)
	}
	var names []string
	for _, u := range targetUsers {
		names = append(names, u.Name)
	}
	sel := newSelector(names, splitList(*hostFlag), since, now)

	s := Survey{Root: env.Root, Target: sel.describe(), Users: targetUsers}

	// login records
	for _, p := range []string{"/var/log/wtmp", "/var/log/btmp", "/run/utmp"} {
		st, serr := scanUtmpFile(env, p, sel)
		if serr != nil {
			env.vlog("%s: %v", p, serr)
			continue
		}
		if st.Exists {
			s.Logins = append(s.Logins, st)
		}
	}
	// lastlog
	if entries, lerr := readLastlog(env); lerr == nil {
		for _, e := range entries {
			if lastlogMatch(sel, e) {
				s.Lastlog = append(s.Lastlog, e)
			}
		}
	}
	// histories
	histUsers := targetUsers
	if *allUsers {
		if all, aerr := env.users(); aerr == nil {
			histUsers = all
		}
	}
	for _, u := range histUsers {
		if u.Home == "" {
			continue
		}
		for _, rel := range historyFiles {
			p := filepath.Join(env.Path(u.Home), rel)
			fi, serr := os.Lstat(p)
			if serr != nil || fi.IsDir() {
				continue
			}
			lines := countLines(p)
			s.Histories = append(s.Histories, histStatus{User: u.Name, Path: joinDisplay(env, u.Home, rel), Exists: true, Bytes: fi.Size(), Lines: lines})
		}
	}
	// text logs
	for _, p := range defaultLogPaths {
		st, serr := scanTextLog(env, p, sel)
		if serr != nil {
			env.vlog("%s: %v", p, serr)
			continue
		}
		if st.Exists {
			s.Logs = append(s.Logs, st)
		}
	}
	// known_hosts
	for _, u := range histUsers {
		if u.Home == "" {
			continue
		}
		kh := joinDisplay(env, u.Home, ".ssh/known_hosts")
		st := knownHostStatus{Path: kh}
		f, oerr := os.Open(filepath.Join(env.Path(u.Home), ".ssh", "known_hosts"))
		if oerr == nil {
			st.Exists = true
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
			for sc.Scan() {
				line := sc.Text()
				if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
					continue
				}
				st.Entries++
				// known_hosts lines start with "host[,host2] keytype key"
				hostPart := line
				if i := strings.IndexAny(line, " \t"); i >= 0 {
					hostPart = line[:i]
				}
				matched := true
				if len(sel.Hosts) > 0 {
					matched = false
					for _, h := range strings.Split(hostPart, ",") {
						if sel.matchHostValue(h) {
							matched = true
							break
						}
					}
				}
				if matched {
					st.Matched++
				}
			}
			f.Close()
			s.Known = append(s.Known, st)
		}
	}
	// journal
	for _, base := range []string{"/var/log/journal", "/run/log/journal"} {
		js := journalStatus{Dir: base}
		_ = filepath.WalkDir(env.Path(base), func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return nil
			}
			if strings.Contains(d.Name(), ".journal") {
				js.Files++
				if fi, serr := os.Stat(p); serr == nil {
					js.Bytes += fi.Size()
				}
			}
			return nil
		})
		if js.Files > 0 {
			s.Journal = append(s.Journal, js)
		}
	}
	// temp artifacts
	uidSet := map[uint32]bool{}
	for _, u := range targetUsers {
		uidSet[uint32(u.UID)] = true
	}
	for _, dir := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		ts := tempStatus{Dir: dir}
		_ = filepath.WalkDir(env.Path(dir), func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() || p == env.Path(dir) {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			fi, serr := d.Info()
			if serr != nil {
				return nil
			}
			ts.Files++
			ts.Bytes += fi.Size()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && uidSet[st.Uid] {
				ts.Owned++
				ts.OwnedBytes += fi.Size()
			}
			if !since.IsZero() && fi.ModTime().After(since) {
				ts.SinceHits++
			}
			return nil
		})
		if ts.Files > 0 {
			s.Temp = append(s.Temp, ts)
		}
	}
	s.Atime = rootMountOptions(env)

	if env.JSON {
		enc := json.NewEncoder(env.Out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(s); err != nil {
			return env.fatalf("survey: %v", err)
		}
		return 0
	}
	printSurvey(env, &s)
	return 0
}

func printSurvey(env *Env, s *Survey) {
	var names []string
	for _, u := range s.Users {
		names = append(names, fmt.Sprintf("%s(uid=%d)", u.Name, u.UID))
	}
	if env.Root != "" {
		fmt.Fprintf(env.Out, "root   %s\n", env.Root)
	}
	fmt.Fprintf(env.Out, "target %s%s\n", s.Target, func() string {
		if len(names) > 0 {
			return "  users: " + strings.Join(names, " ")
		}
		return ""
	}())

	fmt.Fprintln(env.Out, "\nlogins")
	if len(s.Logins) == 0 {
		fmt.Fprintln(env.Out, "  (no login records readable)")
	}
	for _, l := range s.Logins {
		fmt.Fprintf(env.Out, "  %-18s %5d records  %5d match  %s", l.Path, l.Total, l.Matched, humanSize(l.Bytes))
		if l.Last != nil {
			fmt.Fprintf(env.Out, "  last: %s", fmtRec(l.Last))
		}
		fmt.Fprintln(env.Out)
	}
	if len(s.Lastlog) > 0 {
		fmt.Fprintln(env.Out, "  lastlog")
		for _, e := range s.Lastlog {
			fmt.Fprintf(env.Out, "    %-12s uid=%-5d %s  %-10s %s\n", e.User, e.UID, e.Time, e.Line, e.Host)
		}
	}

	fmt.Fprintln(env.Out, "\nhistory")
	if len(s.Histories) == 0 {
		fmt.Fprintln(env.Out, "  (none)")
	}
	for _, h := range s.Histories {
		fmt.Fprintf(env.Out, "  %-44s %5d lines  %s  [%s]\n", h.Path, h.Lines, humanSize(h.Bytes), h.User)
	}

	fmt.Fprintln(env.Out, "\nlogs")
	if len(s.Logs) == 0 {
		fmt.Fprintln(env.Out, "  (none)")
	}
	for _, l := range s.Logs {
		fmt.Fprintf(env.Out, "  %-30s %6d lines  %5d match  %s\n", l.Path, l.Total, l.Matched, humanSize(l.Bytes))
	}

	if len(s.Known) > 0 {
		fmt.Fprintln(env.Out, "\nknown_hosts")
		for _, k := range s.Known {
			fmt.Fprintf(env.Out, "  %-44s %d entries  %d match\n", k.Path, k.Entries, k.Matched)
		}
	}

	fmt.Fprintln(env.Out, "\njournal")
	if len(s.Journal) == 0 {
		fmt.Fprintln(env.Out, "  (none)")
	}
	for _, j := range s.Journal {
		fmt.Fprintf(env.Out, "  %-30s %d files  %s\n", j.Dir, j.Files, humanSize(j.Bytes))
	}

	fmt.Fprintln(env.Out, "\ntmp")
	if len(s.Temp) == 0 {
		fmt.Fprintln(env.Out, "  (clean)")
	}
	for _, t := range s.Temp {
		fmt.Fprintf(env.Out, "  %-12s %5d files  %s  owned-by-target %d (%s)", t.Dir, t.Files, humanSize(t.Bytes), t.Owned, humanSize(t.OwnedBytes))
		if t.SinceHits > 0 {
			fmt.Fprintf(env.Out, "  newer-than-since %d", t.SinceHits)
		}
		fmt.Fprintln(env.Out)
	}

	fmt.Fprintf(env.Out, "\natime  root mount options: %s\n", s.Atime)
}

func countLines(p string) int {
	f, err := os.Open(p)
	if err != nil {
		return 0
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	n := 0
	for {
		line, rerr := br.ReadString('\n')
		if len(line) > 0 {
			n++
		}
		if rerr != nil {
			break
		}
	}
	return n
}

func joinDisplay(env *Env, home, rel string) string {
	if env.Root == "" {
		return filepath.Join(home, rel)
	}
	return filepath.Join(home, rel)
}

func rootMountOptions(env *Env) string {
	if env.Root != "" {
		return "n/a (root override)"
	}
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 4 && fields[1] == "/" {
			return fields[3]
		}
	}
	return "unknown"
}
