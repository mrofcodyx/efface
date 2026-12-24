package main

import (
	"regexp"
	"strings"
	"time"
)

// Selector decides whether a trace belongs to the operator. Every field that
// is set must match (AND); within a field, any listed value matches (OR).
// With All set, everything matches.
type Selector struct {
	All       bool
	Users     []string
	Hosts     []string
	Since     time.Time
	Now       time.Time
	exactHost []string
	globHost  []*regexp.Regexp // unanchored, for free-text log lines
	globFull  []*regexp.Regexp // anchored and case-folded, for host fields
}

func newSelector(users, hosts []string, since time.Time, now time.Time) *Selector {
	s := &Selector{Users: users, Hosts: hosts, Since: since, Now: now}
	for _, h := range hosts {
		if strings.ContainsAny(h, "*?") {
			s.globHost = append(s.globHost, globToRegexp(h, false))
			s.globFull = append(s.globFull, globToRegexp(h, true))
		} else {
			s.exactHost = append(s.exactHost, h)
		}
	}
	return s
}

// empty reports whether no criterion at all was supplied.
func (s *Selector) empty() bool {
	return !s.All && len(s.Users) == 0 && len(s.Hosts) == 0 && s.Since.IsZero()
}

func (s *Selector) matchUserValue(v string) bool {
	if len(s.Users) == 0 {
		return true
	}
	for _, u := range s.Users {
		if v == u {
			return true
		}
	}
	return false
}

// matchHostValue matches a whole host field value (a record field or a
// known_hosts entry): exact values compare case-insensitively and globs must
// cover the entire value, so 10.10.* never matches x10.10.1.5 and
// *.corp.example never matches evil.corp.example.net.
func (s *Selector) matchHostValue(v string) bool {
	if len(s.Hosts) == 0 {
		return true
	}
	lv := strings.ToLower(v)
	for _, h := range s.exactHost {
		if lv == strings.ToLower(h) {
			return true
		}
	}
	for _, re := range s.globFull {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func (s *Selector) matchTimeValue(t time.Time, has bool) bool {
	if s.Since.IsZero() {
		return true
	}
	if !has {
		return false
	}
	return !t.Before(s.Since)
}

// matchRecord applies the selector to a structured login record.
func (s *Selector) matchRecord(user, host string, t time.Time, hasTime bool) bool {
	if s.All {
		return true
	}
	return s.matchUserValue(user) && s.matchHostValue(host) && s.matchTimeValue(t, hasTime)
}

func (s *Selector) matchUsersInLine(line string) bool {
	if len(s.Users) == 0 {
		return true
	}
	for _, u := range s.Users {
		if containsIdent(line, u) {
			return true
		}
	}
	return false
}

func (s *Selector) matchHostsInLine(line string) bool {
	if len(s.Hosts) == 0 {
		return true
	}
	for _, h := range s.exactHost {
		if containsIdent(line, h) {
			return true
		}
	}
	for _, re := range s.globHost {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// matchLine applies the selector to a plain-text log line.
func (s *Selector) matchLine(line string) bool {
	if s.All {
		return true
	}
	if !s.matchUsersInLine(line) {
		return false
	}
	if !s.matchHostsInLine(line) {
		return false
	}
	if !s.Since.IsZero() {
		t, ok := parseLineTime(line, s.Now)
		if !ok || t.Before(s.Since) {
			return false
		}
	}
	return true
}

func (s *Selector) describe() string {
	if s.All {
		return "all records"
	}
	var parts []string
	if len(s.Users) > 0 {
		parts = append(parts, "user="+strings.Join(s.Users, ","))
	}
	if len(s.Hosts) > 0 {
		parts = append(parts, "host="+strings.Join(s.Hosts, ","))
	}
	if !s.Since.IsZero() {
		parts = append(parts, "since="+s.Since.Format("2006-01-02 15:04:05"))
	}
	return strings.Join(parts, " ")
}
