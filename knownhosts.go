package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

// known_hosts: every ssh session to a new host leaves one line in the
// operator's ~/.ssh/known_hosts. This module removes the entries covered by
// the selector (exact host, glob or OpenSSH hashed "|1|salt|hmac" entries),
// keeping the rest of the file byte-identical.

// knownHostsField returns the host field of a known_hosts line. The line form
// is "[@marker ]host[,host...] keytype key [comment]". ok is false for blank
// lines and comments.
func knownHostsField(line string) (field string, ok bool) {
	trim := strings.TrimLeft(line, " \t")
	if trim == "" || strings.HasPrefix(trim, "#") {
		return "", false
	}
	fields := strings.Fields(trim)
	if len(fields) < 2 {
		return "", false
	}
	if strings.HasPrefix(fields[0], "@") {
		if len(fields) < 3 {
			return "", false
		}
		return fields[1], true
	}
	return fields[0], true
}

func b64dec(s string) ([]byte, bool) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

// hashedHostMatches checks an OpenSSH hashed host "|1|base64(salt)|base64(hmac-sha1)"
// against the exact host values of the selector. Glob patterns cannot be
// matched against a hash (the plaintext is not in the file).
func hashedHostMatches(spec string, exact []string) bool {
	if !strings.HasPrefix(spec, "|1|") {
		return false
	}
	parts := strings.Split(spec, "|")
	if len(parts) != 4 {
		return false
	}
	salt, ok1 := b64dec(parts[2])
	want, ok2 := b64dec(parts[3])
	if !ok1 || !ok2 {
		return false
	}
	for _, c := range exact {
		for _, cand := range []string{c, strings.ToLower(c)} {
			mac := hmac.New(sha1.New, salt)
			mac.Write([]byte(cand))
			if hmac.Equal(mac.Sum(nil), want) {
				return true
			}
		}
	}
	return false
}

// knownHostsFieldMatches applies the selector's host criteria to a known_hosts
// host field (comma separated list, entries possibly hashed).
func knownHostsFieldMatches(sel *Selector, field string) bool {
	if sel.All || len(sel.Hosts) == 0 {
		return true
	}
	for _, h := range strings.Split(field, ",") {
		if strings.HasPrefix(h, "|1|") {
			if hashedHostMatches(h, sel.exactHost) {
				return true
			}
			continue
		}
		if sel.matchHostValue(h) {
			return true
		}
	}
	return false
}

type knownHostsResult struct {
	Files   int
	Entries int
	Matched int
	Failed  int
}

// cleanKnownHosts removes the matching entries from the users' known_hosts.
func cleanKnownHosts(env *Env, users []User, sel *Selector) knownHostsResult {
	var res knownHostsResult
	for _, u := range users {
		if u.Home == "" {
			continue
		}
		p := filepath.Join(env.Path(u.Home), ".ssh", "known_hosts")
		fi, err := os.Lstat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		res.Files++
		f, err := os.Open(p)
		if err != nil {
			env.step("known_hosts %-34s ERROR %v", p, err)
			res.Failed++
			continue
		}
		var keep [][]byte
		entries, matched := 0, 0
		sc := bufio.NewReaderSize(f, 1<<20)
		for {
			line, rerr := sc.ReadBytes('\n')
			if len(line) > 0 {
				field, ok := knownHostsField(string(line))
				if ok {
					entries++
					if knownHostsFieldMatches(sel, field) {
						matched++
						env.vlog("known_hosts %s: drop %s", p, field)
						if rerr != nil {
							break
						}
						continue
					}
				}
				keep = append(keep, line)
			}
			if rerr != nil {
				break
			}
		}
		f.Close()
		res.Entries += entries
		if matched == 0 {
			continue
		}
		if env.DryRun {
			env.step("known_hosts %-34s would remove %d of %d entries", p, matched, entries)
			res.Matched += matched
			continue
		}
		out := make([]byte, 0, fi.Size())
		for _, l := range keep {
			out = append(out, l...)
		}
		dst, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			env.step("known_hosts %-34s ERROR %v", p, err)
			res.Failed++
			continue
		}
		_, werr := dst.Write(out)
		_ = dst.Sync()
		cerr := dst.Close()
		if werr != nil || cerr != nil {
			if werr == nil {
				werr = cerr
			}
			env.step("known_hosts %-34s ERROR %v", p, werr)
			res.Failed++
			continue
		}
		res.Matched += matched
		env.step("known_hosts %-34s removed %d of %d entries (%d kept)", p, matched, entries, entries-matched)
	}
	return res
}
