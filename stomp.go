package main

import (
	crand "crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func cmdStomp(env *Env, args []string) int {
	fs := newFlagSet(env, "stomp")
	ref := fs.String("ref", "", "take atime/mtime from this reference file")
	at := fs.String("at", "", "set atime/mtime to this time (absolute, now, or -30m)")
	recursive := fs.Bool("r", false, "descend into directories")
	recursiveLong := fs.Bool("recursive", false, "descend into directories")
	follow := fs.Bool("follow", false, "follow symlinks and touch the target")
	atOnly := fs.Bool("atime-only", false, "only change atime")
	mtOnly := fs.Bool("mtime-only", false, "only change mtime")
	jitterFlag := fs.String("jitter", "", "add a random +/- offset per file, e.g. 30m (max 7d)")
	if rc, done := parseCmd(fs, args); done {
		return rc
	}
	paths := fs.Args()
	if len(paths) == 0 {
		fmt.Fprintln(env.Err, "usage: efface stomp [--ref FILE | --at TIME] [-r] [--follow] [--atime-only|--mtime-only] PATH...")
		return 2
	}
	if (*ref == "") == (*at == "") {
		return env.fatalf("stomp: give exactly one of --ref FILE or --at TIME")
	}
	if *atOnly && *mtOnly {
		return env.fatalf("stomp: --atime-only and --mtime-only are exclusive")
	}
	var jitter time.Duration
	if *jitterFlag != "" {
		d, jerr := parseDurLoose(*jitterFlag)
		if jerr != nil {
			return env.fatalf("stomp: --jitter: %v", jerr)
		}
		if d > 7*24*time.Hour {
			return env.fatalf("stomp: --jitter must be at most 7d")
		}
		jitter = d
	}
	now := time.Now()
	var wantAt, wantMt time.Time
	if *ref != "" {
		fi, err := os.Stat(env.Path(*ref))
		if err != nil {
			return env.fatalf("stomp: --ref: %v", err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return env.fatalf("stomp: cannot read times of %s", *ref)
		}
		wantAt = time.Unix(st.Atim.Sec, st.Atim.Nsec)
		wantMt = time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	} else {
		t, err := parseTimeSpec(*at, now)
		if err != nil {
			return env.fatalf("stomp: %v", err)
		}
		wantAt, wantMt = t, t
	}
	rec := *recursive || *recursiveLong
	done := 0
	for _, root := range paths {
		var list []string
		rp := env.Path(root)
		fi, err := os.Lstat(rp)
		if err != nil {
			env.step("stomp     %-40s ERROR %v", root, err)
			continue
		}
		if fi.IsDir() {
			if !rec {
				env.step("stomp     %-40s is a directory (use -r)", root)
				continue
			}
			_ = filepath.WalkDir(rp, func(p string, d os.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				list = append(list, p)
				return nil
			})
			// children first, then the directory itself: deepest paths first
			sort.Slice(list, func(i, j int) bool {
				di := strings.Count(list[i], string(filepath.Separator))
				dj := strings.Count(list[j], string(filepath.Separator))
				if di != dj {
					return di > dj
				}
				return len(list[i]) > len(list[j])
			})
		} else {
			list = []string{rp}
		}
		for _, p := range list {
			disp := p
			if rel, rerr := filepath.Rel(env.RootOrDot(), p); rerr == nil && env.Root != "" {
				disp = "/" + filepath.ToSlash(rel)
			}
			at, mt := wantAt, wantMt
			if jitter > 0 {
				off := randOffset(jitter)
				at, mt = wantAt.Add(off), wantMt.Add(off)
				if at.After(now) {
					at = now
				}
				if mt.After(now) {
					mt = now
				}
			}
			if env.DryRun {
				env.step("stomp     %-46s would set mtime=%s atime=%s", disp, fmtNano(mt), fmtNano(at))
				done++
				continue
			}
			if err := setFileTimes(p, at, mt, *atOnly, *mtOnly, *follow); err != nil {
				env.step("stomp     %-46s ERROR %v", disp, err)
				continue
			}
			done++
			env.step("stomp     %-46s mtime=%s atime=%s", disp, fmtNano(mt), fmtNano(at))
		}
	}
	if env.DryRun {
		env.step("dry-run: %d path(s) unchanged", done)
	}
	return 0
}

func fmtNano(t time.Time) string {
	return t.Format("2006-01-02 15:04:05.000000000")
}

// randOffset returns a random duration in [-j, +j].
func randOffset(j time.Duration) time.Duration {
	if j <= 0 {
		return 0
	}
	n, err := crand.Int(crand.Reader, big.NewInt(int64(2*j)+1))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64() - int64(j))
}

// RootOrDot returns the root prefix or "." for relative calculations.
func (e *Env) RootOrDot() string {
	if e.Root == "" {
		return "/"
	}
	return e.Root
}

// setFileTimes calls utimensat directly for nanosecond precision.
func setFileTimes(path string, wantAt, wantMt time.Time, atOnly, mtOnly, follow bool) error {
	var curAt, curMt time.Time
	if atOnly || mtOnly {
		var fi os.FileInfo
		var err error
		if follow {
			fi, err = os.Stat(path)
		} else {
			fi, err = os.Lstat(path)
		}
		if err != nil {
			return err
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			curAt = time.Unix(st.Atim.Sec, st.Atim.Nsec)
			curMt = time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
		} else {
			curAt, curMt = fi.ModTime(), fi.ModTime()
		}
	}
	at, mt := wantAt, wantMt
	if atOnly {
		mt = curMt
	}
	if mtOnly {
		at = curAt
	}
	ts := []syscall.Timespec{
		syscall.NsecToTimespec(at.UnixNano()),
		syscall.NsecToTimespec(mt.UnixNano()),
	}
	flags := atSymlinkNoFollow
	if follow {
		flags = 0
	}
	return utimensat(path, ts, flags)
}

const (
	atFDCWD           = -100
	atSymlinkNoFollow = 0x100
)

// utimensat(2) through the raw syscall for nanosecond precision. The syscall
// package does not export these constants on Linux.
func utimensat(path string, ts []syscall.Timespec, flags int) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	fd := atFDCWD
	_, _, errno := syscall.Syscall6(syscall.SYS_UTIMENSAT,
		uintptr(fd), uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&ts[0])), uintptr(flags), 0, 0)
	runtime.KeepAlive(ts)
	runtime.KeepAlive(p)
	if errno != 0 {
		return errno
	}
	return nil
}
