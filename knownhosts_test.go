package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hashedLine(salt, host string) string {
	mac := hmac.New(sha1.New, []byte(salt))
	mac.Write([]byte(host))
	return "|1|" + base64.StdEncoding.EncodeToString([]byte(salt)) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestKnownHostsField(t *testing.T) {
	cases := []struct {
		line  string
		field string
		ok    bool
	}{
		{"", "", false},
		{"# a comment", "", false},
		{"host.example ssh-ed25519 AAAAC3Nza", "host.example", true},
		{"a.example,b.example ssh-rsa AAA", "a.example,b.example", true},
		{"@cert-authority *.example ssh-rsa AAA", "*.example", true},
		{"@revoked host ssh-rsa AAA", "host", true},
		{"lonelyfield", "", false},
	}
	for _, c := range cases {
		f, ok := knownHostsField(c.line)
		if f != c.field || ok != c.ok {
			t.Errorf("knownHostsField(%q) = %q, %v; want %q, %v", c.line, f, ok, c.field, c.ok)
		}
	}
}

func TestKnownHostsHashedMatch(t *testing.T) {
	now := time.Now()
	salt := "0123456789abcdef"
	line := hashedLine(salt, "ops.internal") + " ssh-ed25519 AAAAC3Nza"
	field, ok := knownHostsField(line)
	if !ok {
		t.Fatal("hashed line not parsed")
	}
	if !knownHostsFieldMatches(newSelector(nil, []string{"ops.internal"}, time.Time{}, now), field) {
		t.Error("exact host should match its hash")
	}
	if !knownHostsFieldMatches(newSelector(nil, []string{"OPS.INTERNAL"}, time.Time{}, now), field) {
		t.Error("exact host match should fold case")
	}
	if knownHostsFieldMatches(newSelector(nil, []string{"ops.internal.evil"}, time.Time{}, now), field) {
		t.Error("different host must not match the hash")
	}
	if knownHostsFieldMatches(newSelector(nil, []string{"ops.*"}, time.Time{}, now), field) {
		t.Error("a glob cannot match a hashed host (documented limit)")
	}
	// no host criterion: everything in the file is covered
	if !knownHostsFieldMatches(newSelector([]string{"root"}, nil, time.Time{}, now), field) {
		t.Error("no host selector should match every field")
	}
}

func TestCleanKnownHosts(t *testing.T) {
	dir := t.TempDir()
	sshDir := filepath.Join(dir, "root", ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(sshDir, "known_hosts")
	content := "# comment kept\n" +
		"10.10.1.5 ssh-ed25519 AAAA\n" +
		"a.example,b.example ssh-rsa BBBB\n" +
		hashedLine("somesalt", "ops.internal") + " ssh-ed25519 CCCC\n" +
		"plain.example ssh-ed25519 DDDD\n"
	if err := os.WriteFile(kh, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	env := &Env{Root: dir, Out: io.Discard, Err: io.Discard}
	users := []User{{Name: "root", UID: 0, Home: "/root"}}
	sel := newSelector([]string{"root"}, []string{"10.10.*", "b.example", "ops.internal"}, time.Time{}, time.Now())

	env.DryRun = true
	r := cleanKnownHosts(env, users, sel)
	if r.Matched != 3 || r.Entries != 4 || r.Failed != 0 {
		t.Fatalf("dry run counts: %+v", r)
	}
	if got, _ := os.ReadFile(kh); string(got) != content {
		t.Fatal("dry run modified the file")
	}

	env.DryRun = false
	r = cleanKnownHosts(env, users, sel)
	if r.Matched != 3 || r.Failed != 0 {
		t.Fatalf("clean counts: %+v", r)
	}
	got, _ := os.ReadFile(kh)
	want := "# comment kept\nplain.example ssh-ed25519 DDDD\n"
	if string(got) != want {
		t.Fatalf("file after clean:\n%s\nwant:\n%s", got, want)
	}
	fi, _ := os.Stat(kh)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode changed: %o", fi.Mode().Perm())
	}

	// no host criterion: the whole file's entries go, comments and blanks stay
	r = cleanKnownHosts(env, users, newSelector([]string{"root"}, nil, time.Time{}, time.Now()))
	if r.Matched != 1 || r.Failed != 0 {
		t.Fatalf("all-entries counts: %+v", r)
	}
	got, _ = os.ReadFile(kh)
	if strings.TrimSpace(string(got)) != "# comment kept" {
		t.Fatalf("expected only the comment to survive, got %q", got)
	}
}
