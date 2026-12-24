package main

import (
	"os"
	"path/filepath"
)

// historyFiles are the per-user files that remember what the operator typed.
var historyFiles = []string{
	".bash_history",
	".zsh_history",
	".sh_history",
	".python_history",
	".mysql_history",
	".sqlite_history",
	".node_repl_history",
	".rediscli_history",
	".lesshst",
	".viminfo",
	".wget-hsts",
	".local/share/fish/fish_history",
}

type historyResult struct {
	User    string
	Files   int
	Removed int
	Failed  int
	Bytes   int64
}

// cleanHistory wipes (or truncates) the history files of the given users.
func cleanHistory(env *Env, users []User, mode string, passes int) (historyResult, error) {
	var res historyResult
	for _, u := range users {
		res.User = u.Name
		if u.Home == "" {
			continue
		}
		home := env.Path(u.Home)
		for _, rel := range historyFiles {
			p := filepath.Join(home, rel)
			fi, err := os.Lstat(p)
			if err != nil || fi.IsDir() {
				continue
			}
			res.Files++
			if env.Verbose {
				env.vlog("history %s %.0f B", p, float64(fi.Size()))
			}
			if env.DryRun {
				res.Removed++
				res.Bytes += fi.Size()
				env.step("history   %-40s would %s (%s)", p, historyVerb(mode), humanSize(fi.Size()))
				continue
			}
			if mode == "truncate" {
				if err := os.Truncate(p, 0); err != nil {
					env.step("history   %-40s ERROR %v", p, err)
					res.Failed++
					continue
				}
				res.Removed++
				res.Bytes += fi.Size()
				env.step("history   %-40s truncated (%s)", p, humanSize(fi.Size()))
				continue
			}
			n, err := secureRemove(p, passes)
			if err != nil {
				env.step("history   %-40s ERROR %v", p, err)
				res.Failed++
				continue
			}
			res.Removed++
			res.Bytes += n
			env.step("history   %-40s wiped (%s)", p, humanSize(n))
		}
	}
	return res, nil
}

func historyVerb(mode string) string {
	if mode == "truncate" {
		return "truncate"
	}
	return "wipe"
}
