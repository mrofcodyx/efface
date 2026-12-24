# efface

Linux OPSEC and anti-forensics kit. One static binary, four verbs, Go standard
library only.

`survey` reads. `clean` erases. `stomp` backdates. `quiet` stops recording.

[Português](README.pt-BR.md)

* * *

## I. WHAT IT IS

A Linux host keeps three kinds of memory after an authorized engagement: login
accounting (wtmp, btmp, utmp, lastlog), text logs (auth, audit, syslog) and
per-user residue (history files, temp artifacts, `~/.ssh/known_hosts`).
`efface` handles all of them from one CLI with one rule:

    selector   whose traces   --user  --host (exact or glob)  --since  --all
    module     which traces   --history --known-hosts --logins --logs
                              --journal --tmp --paths
    dry-run    -n             print the plan, move no byte

Files are rewritten *in place* (truncate + write), never renamed: a daemon
holding the fd keeps writing to the same inode, owner and mode stay, no `.old`
survivor appears.

* * *

## II. INSTALL

One command, needs the Go toolchain (1.22+). Installs into `$(go env GOPATH)/bin`:

    go install github.com/mrofcodyx/efface@latest

`efface` lands there; add that directory to `PATH` if it is not already
(usually `~/go/bin`). Pin a version with `@v0.2.0`.

Or build from source:

    go build -trimpath -ldflags "-s -w -X main.version=0.2.0" -o efface .

    make build      # host platform
    make static     # dist/efface-linux-amd64 + -arm64, CGO off

No third-party modules.

* * *

## III. THE FOUR VERBS

    efface survey --user root --host '10.10.*'
        Read-only inventory: login records per file with the latest match,
        lastlog slots, history, text logs, known_hosts, journal, tmp, mount
        options. --json for tooling, --all-users for every passwd account.

    efface clean --user root --host '10.10.*'
        Erase by selector. With no module flag, runs the default trio
        --history --logins --logs. -n prints the plan and touches nothing.

    efface stomp --ref /etc/hostname /tmp/payload /tmp/.cache
        Copy atime/mtime from a reference file, or --at TIME (-30m, -2h, -7d,
        now, 'YYYY-MM-DD HH:MM:SS'). -r recursive, --follow symlinks,
        --mtime-only / --atime-only, --jitter 30m scatters each file.

    efface quiet
        Print shell statements that stop history recording:
        eval "$(efface quiet)". --install writes /etc/profile.d/00-shell-quiet.sh,
        --remove deletes it, --path X overrides the location.

### Flags

```
global (before or after the command)
  --root DIR      operate on DIR as filesystem root (offline image)
  -n, --dry-run   show the plan, change nothing
  -v, --verbose   list every item examined
  --json          machine-readable output (survey)
  -V, --version   print version

selectors
  --user a,b      users or uids (default: current, $SUDO_USER aware)
  --host h1,h2    hosts/IPs, globs allowed
  --since T       only at/after T (-30m, -2h, -7d, now, YYYY-MM-DD HH:MM:SS)
  --all           match everything, ignore user/host/since

clean
  --history       wipe or truncate per-user history files
  --known-hosts   remove matching entries from ~/.ssh/known_hosts
  --logins        filter wtmp, btmp, utmp; zero lastlog slots
  --logs          drop matching lines from text logs, rewrite in place
  --journal       remove systemd journal files (stops journald on live host)
  --tmp           remove files in /tmp /var/tmp /dev/shm by --match/--tmp-older
  --paths LIST    wipe explicit files (dirs with --recursive)
  --all-users     --history / --known-hosts: every passwd account
  --extra-log L   extra log files for --logs (globs expanded)
  --match G       --tmp file-name globs, comma separated
  --tmp-older D   --tmp age filter, e.g. 30m, 2h, 7d
  --recursive     --paths may descend into directories
  --mode M        --history: wipe (default) or truncate
  --passes N      overwrite passes for wiped files (default 1)

stomp
  --ref FILE | --at TIME, -r/--recursive, --follow,
  --atime-only / --mtime-only, --jitter DUR (random +/- offset, max 7d)

quiet
  --install, --remove, --path FILE
```

Exit codes: `0` done or nothing matched (also `-h`), `1` argument or module
error, `2` usage error.

* * *

## IV. SELECTORS

    user=    passwd name or uid in records; whole-word identifier in text
             lines ('/' counts as a word character, so /root/.bashrc does not
             match user root)
    host=    exact or glob; records match only when the glob covers the whole
             host (10.10.* does not match x10.10.1.5); text lines match
             anywhere; an exact host never matches as a substring
    since=   records at/after T; lines need a timestamp: BSD syslog,
             ISO/RFC3339 (zone honoured) or auditd's audit(epoch:seq)
    --all    bypasses all three

Fields AND together, values inside a field OR together. Hashed known_hosts
entries (`|1|salt|hmac`) match exact hosts only; a glob cannot read a hash.

* * *

## V. LIMITS

Declared, not hidden.

    ctime cannot be backdated - any write, stomp included, bumps it to now.
    Overwriting is best effort: journaling, SSD wear levelling, CoW snapshots
    and backups keep copies. --passes N overwrites N times; nothing beats a
    snapshot.
    In-place keeps the inode: a tool that recorded the old size or checksum
    sees the change. --mode truncate leaves an empty history file visible;
    wipe removes it, which is itself a visible absence on an active account.
    Journal removal on a live host stops journald briefly; entries already
    shipped to a remote collector are not recalled.
    utmpx (384 B) and lastlog (292 B) layouts are glibc x86_64/aarch64
    little-endian; a trailing partial record is preserved untouched.
    --tmp never deletes directories and matches file names only.
    quiet is not retroactive: combine with clean --history.

* * *

## VI. LAYOUT

    main.go        CLI, usage, global flags
    sysfs.go       path mapping, passwd, time specs, identifier and glob match
    selector.go    selector semantics (user / host / since / all)
    logins.go      utmpx + lastlog codecs, in-place filter, slot zeroing
    logs.go        text log scan, in-place rewrite
    history.go     per-user history inventory, wipe or truncate
    knownhosts.go  ~/.ssh/known_hosts cleanup, plain and hashed entries
    shred.go       overwrite + truncate + unlink
    journal.go     systemd journal collection and removal
    stomp.go       utimensat(2) via raw syscall, recursive, jitter
    quiet.go       shell history snippet, profile.d drop-in
    survey.go      read-only inventory, human and JSON
    clean.go       module orchestration

* * *

## VII. CREDITS

The problem space is public: Aegrah/PANIX, d4rk007/RedGhost,
PaulNorman01/Forensia (Windows side) and the Linux post-exploitation literature
on utmp and lastlog formats informed what to cover. Original Go, licence MIT.
