package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Linux glibc struct utmpx is 384 bytes on amd64/arm64 (checked against
// <bits/utmp.h>). All integers are host-endian; we assume little-endian.
const (
	utmpxSize   = 384
	lastlogSize = 292 // struct lastlog: uint32 time, char line[32], char host[256]
)

// UtmpRec is one decoded utmp/wtmp/btmp record. Raw keeps the exact bytes so
// surviving records are written back untouched.
type UtmpRec struct {
	Type int16
	PID  int32
	Line string
	User string
	Host string
	Time time.Time
	HasT bool
	Raw  []byte
}

func parseUtmpRec(b []byte) UtmpRec {
	r := UtmpRec{Raw: append([]byte(nil), b[:utmpxSize]...)}
	r.Type = int16(binary.LittleEndian.Uint16(b[0:2]))
	r.PID = int32(binary.LittleEndian.Uint32(b[4:8]))
	r.Line = cstr(b[8:40])
	r.User = cstr(b[44:76])
	r.Host = cstr(b[76:332])
	if sec := binary.LittleEndian.Uint32(b[340:344]); sec != 0 {
		r.Time = time.Unix(int64(sec), 0)
		r.HasT = true
	}
	return r
}

// readUtmpFile decodes fixed-size records; a truncated tail is preserved.
func readUtmpFile(path string) (recs []UtmpRec, tail []byte, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	n := len(data) / utmpxSize
	for i := 0; i < n; i++ {
		off := i * utmpxSize
		recs = append(recs, parseUtmpRec(data[off:off+utmpxSize]))
	}
	return recs, data[n*utmpxSize:], nil
}

type utmpStats struct {
	Path    string   `json:"path"`
	Exists  bool     `json:"exists"`
	Total   int      `json:"total"`
	Matched int      `json:"matched"`
	Bytes   int64    `json:"bytes"`
	Last    *UtmpRec `json:"last,omitempty"`
}

// scanUtmpFile counts (and optionally returns) records matching sel.
func scanUtmpFile(env *Env, absPath string, sel *Selector) (utmpStats, error) {
	st := utmpStats{Path: absPath}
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
	recs, _, err := readUtmpFile(p)
	if err != nil {
		return st, err
	}
	st.Total = len(recs)
	for i := range recs {
		r := &recs[i]
		if sel.matchRecord(r.User, r.Host, r.Time, r.HasT) {
			st.Matched++
			st.Last = r
			env.vlog("%s: match %s %s %s %s", absPath, r.Line, r.User, r.Host, r.Time.Format("2006-01-02 15:04:05"))
		}
	}
	return st, nil
}

// filterUtmpFile drops matching records and rewrites the file in place.
func filterUtmpFile(env *Env, absPath string, sel *Selector) (utmpStats, error) {
	st, err := scanUtmpFile(env, absPath, sel)
	if err != nil || !st.Exists || st.Matched == 0 {
		return st, err
	}
	if env.DryRun {
		return st, nil
	}
	p := env.Path(absPath)
	recs, tail, err := readUtmpFile(p)
	if err != nil {
		return st, err
	}
	out := make([]byte, 0, len(recs)*utmpxSize+len(tail))
	removed := 0
	for i := range recs {
		r := &recs[i]
		if sel.matchRecord(r.User, r.Host, r.Time, r.HasT) {
			removed++
			continue
		}
		out = append(out, r.Raw...)
	}
	out = append(out, tail...)
	// In-place rewrite: keeps inode, owner and mode, so daemons with the file
	// open (login, sshd, systemd) keep appending to the same file.
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return st, err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return st, err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return st, err
	}
	st.Matched = removed
	return st, nil
}

// LastlogEntry is one non-empty slot in /var/log/lastlog.
type LastlogEntry struct {
	UID  int       `json:"uid"`
	User string    `json:"user"`
	Time string    `json:"time,omitempty"`
	Line string    `json:"line,omitempty"`
	Host string    `json:"host,omitempty"`
	HasT bool      `json:"-"`
	Off  int64     `json:"-"`
	When time.Time `json:"-"`
}

func readLastlog(env *Env) ([]LastlogEntry, error) {
	data, err := os.ReadFile(env.Path("/var/log/lastlog"))
	if err != nil {
		return nil, err
	}
	users, _ := env.users()
	byUID := map[int]string{}
	for _, u := range users {
		byUID[u.UID] = u.Name
	}
	var out []LastlogEntry
	for uid := 0; (uid+1)*lastlogSize <= len(data); uid++ {
		off := uid * lastlogSize
		rec := data[off : off+lastlogSize]
		sec := binary.LittleEndian.Uint32(rec[0:4])
		if sec == 0 {
			continue
		}
		name, ok := byUID[uid]
		if !ok {
			name = "#" + strconv.Itoa(uid)
		}
		t := time.Unix(int64(sec), 0)
		out = append(out, LastlogEntry{
			UID: uid, User: name, When: t, HasT: true,
			Time: t.Format("2006-01-02 15:04:05"),
			Line: cstr(rec[4:36]), Host: cstr(rec[36:292]), Off: int64(off),
		})
	}
	return out, nil
}

func lastlogMatch(sel *Selector, e LastlogEntry) bool {
	if sel.All {
		return true
	}
	return sel.matchRecord(e.User, e.Host, e.When, e.HasT)
}

// cleanLastlog zeroes matching slots of /var/log/lastlog.
func cleanLastlog(env *Env, sel *Selector) (removed int, err error) {
	p := env.Path("/var/log/lastlog")
	entries, err := readLastlog(env)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	zeros := make([]byte, lastlogSize)
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	for _, e := range entries {
		if !lastlogMatch(sel, e) {
			env.vlog("lastlog keep uid=%d user=%s host=%s", e.UID, e.User, e.Host)
			continue
		}
		if env.DryRun {
			env.vlog("lastlog would clear uid=%d user=%s host=%s", e.UID, e.User, e.Host)
			removed++
			continue
		}
		if _, werr := f.WriteAt(zeros, e.Off); werr != nil {
			return removed, werr
		}
		env.vlog("lastlog cleared uid=%d user=%s", e.UID, e.User)
		removed++
	}
	return removed, nil
}

func fmtRec(r *UtmpRec) string {
	if r == nil {
		return "-"
	}
	t := "-"
	if r.HasT {
		t = r.Time.Format("2006-01-02 15:04:05")
	}
	return strings.TrimSpace(fmt.Sprintf("%s %-8s %-15s %s", t, r.User, r.Host, r.Line))
}
