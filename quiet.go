package main

import (
	"fmt"
	"os"
)

const quietSnippet = `# efface quiet — stop this shell from recording history
unset HISTFILE
HISTFILE=/dev/null
HISTSIZE=0
HISTFILESIZE=0
export HISTIGNORE='*'
set +o history 2>/dev/null || true
`

const quietDropIn = `# shell history off (installed by efface)
unset HISTFILE
HISTFILE=/dev/null
HISTSIZE=0
HISTFILESIZE=0
export HISTIGNORE='*'
set +o history 2>/dev/null || true
`

func cmdQuiet(env *Env, args []string) int {
	fs := newFlagSet(env, "quiet")
	install := fs.Bool("install", false, "write a profile.d drop-in for all future logins")
	remove := fs.Bool("remove", false, "remove the profile.d drop-in")
	dropPath := fs.String("path", "/etc/profile.d/00-shell-quiet.sh", "drop-in path used with --install/--remove")
	if rc, done := parseCmd(fs, args); done {
		return rc
	}
	if *install && *remove {
		return env.fatalf("quiet: --install and --remove are exclusive")
	}
	if *install {
		p := env.Path(*dropPath)
		if env.DryRun {
			env.step("quiet     %-40s would write drop-in (mode 0644)", *dropPath)
			fmt.Fprint(env.Out, quietDropIn)
			return 0
		}
		if err := os.MkdirAll(dirOf(p), 0o755); err != nil {
			return env.fatalf("quiet: %v", err)
		}
		if err := os.WriteFile(p, []byte(quietDropIn), 0o644); err != nil {
			return env.fatalf("quiet: %v", err)
		}
		env.step("quiet     %-40s installed", *dropPath)
		return 0
	}
	if *remove {
		p := env.Path(*dropPath)
		if env.DryRun {
			env.step("quiet     %-40s would remove", *dropPath)
			return 0
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return env.fatalf("quiet: %v", err)
		}
		env.step("quiet     %-40s removed", *dropPath)
		return 0
	}
	// Default: print shell statements for the caller to eval.
	fmt.Fprint(env.Out, quietSnippet)
	return 0
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			if i == 0 {
				return "/"
			}
			return p[:i]
		}
	}
	return "."
}
