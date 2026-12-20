package main

import (
	"testing"
	"time"
)

func TestContainsIdent(t *testing.T) {
	cases := []struct {
		line, tok string
		want      bool
	}{
		{"Dec 19 21:00:00 host sshd[1]: Accepted password for root from 10.0.0.5", "root", true},
		{"Dec 19 21:00:00 host sshd[1]: Accepted password for rootkit from 10.0.0.5", "root", false},
		{"pam_unix(sudo:session): session opened for user bob(uid=0)", "bob", true},
		{"open /root/.bash_history failed", "root", false},
		{"user=alice uid=1000", "alice", true},
		{"alice2 logged in", "alice", false},
		{"from host 10.10.1.5 port 22", "10.10.1.5", true},
		{"from host 10.10.1.55 port 22", "10.10.1.5", false},
	}
	for _, c := range cases {
		if got := containsIdent(c.line, c.tok); got != c.want {
			t.Errorf("containsIdent(%q, %q) = %v, want %v", c.line, c.tok, got, c.want)
		}
	}
}

func TestParseTimeSpec(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.Local)
	got, err := parseTimeSpec("-30m", now)
	if err != nil || !got.Equal(now.Add(-30*time.Minute)) {
		t.Fatalf("-30m: %v %v", got, err)
	}
	got, err = parseTimeSpec("-7d", now)
	if err != nil || !got.Equal(now.Add(-7*24*time.Hour)) {
		t.Fatalf("-7d: %v %v", got, err)
	}
	got, err = parseTimeSpec("2026-12-19 10:30:00", now)
	if err != nil || got.Hour() != 10 || got.Minute() != 30 {
		t.Fatalf("abs: %v %v", got, err)
	}
	if _, err := parseTimeSpec("banana", now); err == nil {
		t.Fatal("expected error for banana")
	}
}

func TestParseLineTime(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.Local)
	ts, ok := parseLineTime("Dec 19 11:00:00 host sshd: msg", now)
	if !ok || ts.Month() != time.December || ts.Day() != 19 || ts.Hour() != 11 {
		t.Fatalf("bsd: %v %v", ts, ok)
	}
	// December line read in January belongs to the previous year
	jan := time.Date(2026, 1, 2, 12, 0, 0, 0, time.Local)
	ts, ok = parseLineTime("Dec 30 23:00:00 host x", jan)
	if !ok || ts.Year() != 2025 {
		t.Fatalf("rollover: %v %v", ts, ok)
	}
	ts, ok = parseLineTime("2026-12-19T10:00:00+00:00 host audit: x", now)
	if !ok || ts.Hour() != 10 {
		t.Fatalf("iso: %v %v", ts, ok)
	}
	if _, ok := parseLineTime("no timestamp here", now); ok {
		t.Fatal("expected no timestamp")
	}
}

func TestSelectorConjunctive(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.Local)
	since := now.Add(-2 * time.Hour)
	sel := newSelector([]string{"root"}, []string{"10.10.*"}, since, now)

	yes := []string{
		"Dec 19 11:30:00 box sshd[10]: Accepted password for root from 10.10.1.9 port 22",
		"2026-12-19T11:45:00 box sshd[11]: session for root from 10.10.1.9",
	}
	no := []string{
		"Dec 19 11:30:00 box sshd[10]: Accepted password for root from 192.168.0.7 port 22", // wrong host
		"Dec 19 09:00:00 box sshd[10]: Accepted password for root from 10.10.1.9 port 22",   // too old
		"Dec 19 11:30:00 box sshd[10]: Accepted password for bob from 10.10.1.9 port 22",    // wrong user
	}
	for _, l := range yes {
		if !sel.matchLine(l) {
			t.Errorf("expected match: %s", l)
		}
	}
	for _, l := range no {
		if sel.matchLine(l) {
			t.Errorf("expected no match: %s", l)
		}
	}
	// only host given: host decides
	hs := newSelector(nil, []string{"203.0.113.42"}, time.Time{}, now)
	if !hs.matchLine("x sshd: connection from 203.0.113.42") {
		t.Error("host-only match failed")
	}
	if hs.matchLine("x sshd: connection from 203.0.113.43") {
		t.Error("host-only false positive")
	}
	// record selector
	if !sel.matchRecord("root", "10.10.1.9", now.Add(-time.Hour), true) {
		t.Error("record should match")
	}
	if sel.matchRecord("root", "10.10.1.9", time.Time{}, false) {
		t.Error("record without time must not match when --since set")
	}
	// all
	a := &Selector{All: true}
	if !a.matchLine("anything") || !a.matchRecord("x", "y", time.Time{}, false) {
		t.Error("All selector must match everything")
	}
}
