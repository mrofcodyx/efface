package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseDurLoose(t *testing.T) {
	good := map[string]time.Duration{
		"30m":   30 * time.Minute,
		"2h":    2 * time.Hour,
		"7d":    7 * 24 * time.Hour,
		"1h30m": 90 * time.Minute,
		"0":     0,
		"45s":   45 * time.Second,
	}
	for in, want := range good {
		got, err := parseDurLoose(in)
		if err != nil || got != want {
			t.Errorf("parseDurLoose(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "banana", "-5m", "d", "5x"} {
		if _, err := parseDurLoose(in); err == nil {
			t.Errorf("parseDurLoose(%q) should fail", in)
		}
	}
}

func TestParseLineTimeZonesAndAudit(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// explicit offset is honoured: 10:00+02:00 is 08:00 UTC
	ts, ok := parseLineTime("2026-12-19T10:00:00+02:00 host x: msg", now)
	if !ok || !ts.Equal(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("iso offset: %v %v", ts, ok)
	}
	ts, ok = parseLineTime("2026-12-19T10:00:00Z host x", now)
	if !ok || ts.UTC().Hour() != 10 {
		t.Fatalf("iso Z: %v %v", ts, ok)
	}
	// zone-less stays in local time
	ts, ok = parseLineTime("2026-12-19 10:00:00 host x", now)
	if !ok || ts.Hour() != 10 || ts.Location() != now.Location() {
		t.Fatalf("iso local: %v %v", ts, ok)
	}
	// auditd epoch inside the record head
	line := `type=USER_LOGIN msg=audit(1700000001.000:100): pid=1 uid=0 addr=10.10.1.5 acct="root"`
	ts, ok = parseLineTime(line, now)
	if !ok || ts.Unix() != 1700000001 {
		t.Fatalf("audit: %v %v", ts, ok)
	}
	// an "audit(...)" far into the message body must not be taken as the time
	long := "type=X msg=hello " + strings.Repeat("a", 400) + " audit(1700000001.000:1)"
	if _, ok := parseLineTime(long, now); ok {
		t.Fatal("audit epoch past the record head should be ignored")
	}
}

func TestSelectorGlobAnchored(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	sel := newSelector(nil, []string{"10.10.*", "*.corp.example"}, time.Time{}, now)

	yes := []string{"10.10.1.55", "10.10.0.2", "a.corp.example", "HOST.CORP.EXAMPLE"}
	for _, v := range yes {
		if !sel.matchHostValue(v) {
			t.Errorf("matchHostValue(%q) = false, want true", v)
		}
	}
	no := []string{"x10.10.1.5", "210.10.1.5", "evil.corp.example.net", "corp.example"}
	for _, v := range no {
		if sel.matchHostValue(v) {
			t.Errorf("matchHostValue(%q) = true, want false", v)
		}
	}
	// free-text lines keep the glob unanchored
	if !sel.matchLine("sshd[3]: from 10.10.1.5 port 22") {
		t.Error("line glob should match inside a line")
	}
	g := newSelector(nil, []string{"nginx?"}, time.Time{}, now)
	if !g.matchHostValue("nginx1") || g.matchHostValue("nginx12") {
		t.Error("? glob must match exactly one character")
	}
}
