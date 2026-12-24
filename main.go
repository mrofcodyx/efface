// efface — Linux OPSEC and anti-forensics kit.
//
// Single static binary. Standard library only.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

var version = "0.2.0"

var usageText = `efface ` + version + ` — Linux OPSEC and anti-forensics kit

usage: efface [global flags] <command> [command flags]

commands:
  survey    inventory of traces left on this host (read-only)
  clean     remove history, login records, log lines, journal, temp files
  stomp     set atime/mtime of files to a reference time
  quiet     print (or install) shell settings that stop history recording

global flags (also accepted after the command):
  --root DIR      operate on a mounted tree instead of /
  -n, --dry-run   show what would change, touch nothing
  -v, --verbose   list every item examined
  --json          machine-readable output (survey)
  -V, --version   print version
  -h, --help      command help

run "efface <command> -h" for the flags of each command.
`

// Env carries host-wide options shared by every command.
type Env struct {
	Root    string // prefix for absolute paths ("" = host root)
	DryRun  bool
	Verbose bool
	JSON    bool
	Out     io.Writer
	Err     io.Writer
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	env := &Env{Out: os.Stdout, Err: os.Stderr}
	if len(args) == 0 {
		fmt.Fprint(env.Out, usageText)
		return 2
	}

	// Pull leading global flags off the front so both
	//   efface --root tree clean --user bob
	// and
	//   efface clean --root tree --user bob
	// work. Only --root takes a value.
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-h" || a == "--help" {
			fmt.Fprint(env.Out, usageText)
			return 0
		}
		if a == "-V" || a == "--version" {
			fmt.Fprintf(env.Out, "efface %s\n", version)
			return 0
		}
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		name := a
		hasVal := strings.Contains(a, "=")
		if name == "--root" || name == "-root" {
			i++
			if !hasVal {
				i++
			}
			continue
		}
		i++
	}
	prefix, rest := args[:i], args[i:]
	if len(rest) == 0 {
		fmt.Fprint(env.Out, usageText)
		return 2
	}

	gfs := flag.NewFlagSet("efface", flag.ContinueOnError)
	gfs.SetOutput(env.Err)
	bindCommon(gfs, env)
	if err := gfs.Parse(prefix); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cmd, cargs := rest[0], rest[1:]
	switch cmd {
	case "survey":
		return cmdSurvey(env, cargs)
	case "clean":
		return cmdClean(env, cargs)
	case "stomp":
		return cmdStomp(env, cargs)
	case "quiet":
		return cmdQuiet(env, cargs)
	default:
		fmt.Fprintf(env.Err, "efface: unknown command %q\n", cmd)
		fmt.Fprint(env.Err, usageText)
		return 2
	}
}

// bindCommon registers the global flags on a FlagSet.
func bindCommon(fs *flag.FlagSet, env *Env) {
	fs.StringVar(&env.Root, "root", env.Root, "operate on DIR as filesystem root")
	fs.BoolVar(&env.DryRun, "n", env.DryRun, "dry run, change nothing")
	fs.BoolVar(&env.DryRun, "dry-run", env.DryRun, "dry run, change nothing")
	fs.BoolVar(&env.Verbose, "v", env.Verbose, "verbose")
	fs.BoolVar(&env.Verbose, "verbose", env.Verbose, "verbose")
	fs.BoolVar(&env.JSON, "json", env.JSON, "JSON output")
}

func newFlagSet(env *Env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Err)
	bindCommon(fs, env)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: efface %s [flags]%s\n\nflags:\n", name, usageArgs(name))
		fs.PrintDefaults()
	}
	return fs
}

// usageArgs adds the positional part of a command's usage line.
func usageArgs(name string) string {
	switch name {
	case "stomp":
		return " PATH..."
	case "survey", "clean", "quiet":
		return ""
	}
	return ""
}

// parseCmd parses a command's flags. When done is true the command must return
// rc right away: 0 for -h/--help, 2 for a bad flag.
func parseCmd(fs *flag.FlagSet, args []string) (rc int, done bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 2, true
	}
	return 0, false
}

// fatalf prints and returns the exit code for argument errors.
func (e *Env) fatalf(format string, a ...any) int {
	fmt.Fprintf(e.Err, "efface: "+format+"\n", a...)
	return 1
}

// step prints one result line.
func (e *Env) step(format string, a ...any) {
	fmt.Fprintf(e.Out, format+"\n", a...)
}

// vlog prints only in verbose mode.
func (e *Env) vlog(format string, a ...any) {
	if e.Verbose {
		fmt.Fprintf(e.Out, "  "+format+"\n", a...)
	}
}
