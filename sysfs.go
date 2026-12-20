package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// User is one /etc/passwd entry.
type User struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// Path maps an absolute host path into the configured root tree.
func (e *Env) Path(p string) string {
	if e.Root == "" {
		return p
	}
	return filepath.Join(e.Root, strings.TrimPrefix(p, "/"))
}

// users parses <root>/etc/passwd.
func (e *Env) users() ([]User, error) {
	f, err := os.Open(e.Path("/etc/passwd"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []User
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, ":")
		if len(p) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(p[2])
		gid, err2 := strconv.Atoi(p[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, User{Name: p[0], UID: uid, GID: gid, Home: p[5], Shell: p[6]})
	}
	return out, sc.Err()
}

// currentUserName resolves who we are, preferring SUDO_USER so that
// `sudo efface ...` cleans the invoking account.
func (e *Env) currentUserName() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	users, err := e.users()
	if err == nil {
		uid := os.Getuid()
		for _, u := range users {
			if u.UID == uid {
				return u.Name
			}
		}
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "root"
}

// resolveUsers turns a list of names or numeric uids into passwd entries.
func (e *Env) resolveUsers(specs []string) ([]User, error) {
	users, err := e.users()
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		specs = []string{e.currentUserName()}
	}
	var out []User
	seen := map[string]bool{}
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		found := false
		for _, u := range users {
			if u.Name == s || strconv.Itoa(u.UID) == s {
				if !seen[u.Name] {
					seen[u.Name] = true
					out = append(out, u)
				}
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown user %q in %s", s, e.Path("/etc/passwd"))
		}
	}
	return out, nil
}

// splitList splits a comma separated flag value.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

var bsdTS = regexp.MustCompile(`^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})`)

// parseTimeSpec accepts relative (-90m, -2h, -7d), "now", ISO/RFC3339 or
// plain "YYYY-MM-DD[ HH:MM[:SS]]" in local time.
func parseTimeSpec(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if s == "now" {
		return now, nil
	}
	if strings.HasPrefix(s, "-") && len(s) > 1 {
		if d, err := time.ParseDuration(s[1:]); err == nil {
			return now.Add(-d), nil
		}
		if strings.HasSuffix(s, "d") {
			if n, err := strconv.Atoi(s[1 : len(s)-1]); err == nil {
				return now.Add(-time.Duration(n) * 24 * time.Hour), nil
			}
		}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, now.Location()); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("bad time %q (use -30m, -2h, -7d, now, or YYYY-MM-DD HH:MM:SS)", s)
}

// parseLineTime extracts a syslog-style timestamp from the start of a line.
func parseLineTime(line string, now time.Time) (time.Time, bool) {
	if m := bsdTS.FindStringSubmatch(line); m != nil {
		mon, err := time.Parse("Jan", m[1])
		if err != nil {
			return time.Time{}, false
		}
		day, _ := strconv.Atoi(m[2])
		hh, _ := strconv.Atoi(m[3])
		mm, _ := strconv.Atoi(m[4])
		ss, _ := strconv.Atoi(m[5])
		t := time.Date(now.Year(), mon.Month(), day, hh, mm, ss, 0, now.Location())
		if t.After(now.Add(48 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return t, true
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if len(line) >= len(layout) {
			if t, err := time.ParseInLocation(layout, line[:len(layout)], now.Location()); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// identChar defines what may stick to an identifier for it to be a different
// token. '/' is included so /root/.bashrc does not count as the user "root".
func identChar(b byte) bool {
	return b == '_' || b == '-' || b == '.' || b == ':' || b == '/' ||
		(b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// containsIdent reports whether tok occurs in line with identifier boundaries.
func containsIdent(line, tok string) bool {
	if tok == "" {
		return false
	}
	idx := 0
	for idx <= len(line)-len(tok) {
		i := strings.Index(line[idx:], tok)
		if i < 0 {
			return false
		}
		i += idx
		before := i == 0 || !identChar(line[i-1])
		end := i + len(tok)
		after := end >= len(line) || !identChar(line[end])
		if before && after {
			return true
		}
		idx = i + len(tok)
		if idx <= 0 {
			return false
		}
	}
	return false
}

// globToRegexp turns a simple * ? glob into an unanchored regexp.
func globToRegexp(p string) *regexp.Regexp {
	var b strings.Builder
	for _, r := range p {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	return regexp.MustCompile(b.String())
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// fileOwner extracts uid/gid for later chown of replacements.
func fileOwner(fi os.FileInfo) (int, int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func cstr(b []byte) string {
	if i := stringIndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func stringIndexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
