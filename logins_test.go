package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeUtmpRec(typ int16, pid int32, line, user, host string, sec uint32) []byte {
	b := make([]byte, utmpxSize)
	binary.LittleEndian.PutUint16(b[0:2], uint16(typ))
	binary.LittleEndian.PutUint32(b[4:8], uint32(pid))
	copy(b[8:40], line)
	copy(b[44:76], user)
	copy(b[76:332], host)
	binary.LittleEndian.PutUint32(b[336:340], 1) // session
	binary.LittleEndian.PutUint32(b[340:344], sec)
	return b
}

func TestParseUtmpRec(t *testing.T) {
	sec := uint32(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC).Unix())
	raw := makeUtmpRec(7, 4242, "pts/0", "root", "10.10.1.5", sec)
	r := parseUtmpRec(raw)
	if r.Type != 7 || r.PID != 4242 || r.Line != "pts/0" || r.User != "root" || r.Host != "10.10.1.5" {
		t.Fatalf("bad decode: %+v", r)
	}
	if !r.HasT || r.Time.Unix() != int64(sec) {
		t.Fatalf("bad time: %+v", r)
	}
	if len(r.Raw) != utmpxSize {
		t.Fatalf("raw len %d", len(r.Raw))
	}
}

func TestFilterUtmpFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "var/log"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	mk := func(user, host string, age time.Duration) []byte {
		return makeUtmpRec(7, 1, "pts/0", user, host, uint32(now.Add(-age).Unix()))
	}
	data := append(makeUtmpRec(2, 1, "~", "reboot", "5.6.0", uint32(now.Add(-3*time.Hour).Unix())),
		mk("root", "10.10.1.5", time.Minute)...)
	data = append(data, mk("alice", "10.10.1.5", 2*time.Minute)...)
	data = append(data, mk("root", "192.168.1.9", 3*time.Minute)...)
	data = append(data, makeUtmpRec(8, 9, "pts/0", "root", "10.10.1.5", uint32(now.Add(-4*time.Minute).Unix()))...)
	wtmp := filepath.Join(dir, "var/log/wtmp")
	if err := os.WriteFile(wtmp, data, 0o644); err != nil {
		t.Fatal(err)
	}

	env := &Env{Root: dir, Out: os.Stdout, Err: os.Stderr}
	sel := newSelector([]string{"root"}, []string{"10.10.1.5"}, time.Time{}, now)

	st, err := filterUtmpFile(env, "/var/log/wtmp", sel)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 5 || st.Matched != 2 {
		t.Fatalf("stats: %+v", st)
	}
	out, _ := os.ReadFile(wtmp)
	if len(out) != 3*utmpxSize {
		t.Fatalf("expected 3 records left, got %d bytes", len(out))
	}
	recs, _, _ := readUtmpFile(wtmp)
	var users []string
	for _, r := range recs {
		users = append(users, r.User)
	}
	want := []string{"reboot", "alice", "root"}
	for i := range want {
		if users[i] != want[i] {
			t.Fatalf("kept users = %v, want %v", users, want)
		}
	}
	// the remaining root record must be the 192.168 one (host filter)
	if recs[2].Host != "192.168.1.9" {
		t.Fatalf("wrong root record kept: %+v", recs[2])
	}

	// dry run changes nothing
	before, _ := os.ReadFile(wtmp)
	env.DryRun = true
	st, err = filterUtmpFile(env, "/var/log/wtmp", newSelector([]string{"alice"}, nil, time.Time{}, now))
	if err != nil || st.Matched != 1 {
		t.Fatalf("dry run stats: %+v %v", st, err)
	}
	after, _ := os.ReadFile(wtmp)
	if string(before) != string(after) {
		t.Fatal("dry run modified the file")
	}
}

func TestLastlog(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "var/log"), 0o755)
	os.MkdirAll(filepath.Join(dir, "etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "etc/passwd"), []byte("root:x:0:0:root:/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\n"), 0o644)
	now := time.Now()
	ll := make([]byte, lastlogSize*2)
	binary.LittleEndian.PutUint32(ll[0:4], uint32(now.Add(-time.Hour).Unix()))
	copy(ll[4:36], "pts/0")
	copy(ll[36:292], "10.10.1.5")
	off := lastlogSize // uid 1 has zero time -> ignored
	_ = off
	binary.LittleEndian.PutUint32(ll[lastlogSize*1:lastlogSize*1+4], uint32(now.Unix()))
	copy(ll[lastlogSize*1+4:], "pts/1")
	copy(ll[lastlogSize*1+36:], "10.10.2.9")
	os.WriteFile(filepath.Join(dir, "var/log/lastlog"), ll, 0o644)

	env := &Env{Root: dir, Out: os.Stdout, Err: os.Stderr}
	entries, err := readLastlog(env)
	if err != nil || len(entries) != 2 {
		t.Fatalf("readLastlog: %v %d", err, len(entries))
	}
	sel := newSelector([]string{"root"}, nil, time.Time{}, now)
	n, err := cleanLastlog(env, sel)
	if err != nil || n != 1 {
		t.Fatalf("cleanLastlog: %v %d", err, n)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "var/log/lastlog"))
	if binary.LittleEndian.Uint32(got[0:4]) != 0 {
		t.Fatal("root lastlog slot not zeroed")
	}
	if binary.LittleEndian.Uint32(got[lastlogSize:lastlogSize+4]) == 0 {
		t.Fatal("bob lastlog slot was zeroed")
	}
}
