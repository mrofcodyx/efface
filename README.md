# efface

Linux OPSEC and anti-forensics kit. One static binary, four verbs, Go standard
library only.

`survey` reads. `clean` erases. `stomp` backdates. `quiet` stops recording.

[Português](README.pt-BR.md) · [every flag and path](docs/USAGE.md) · [test transcript](docs/TESTS.md)

* * *

## I. WHAT IT IS

A Linux host remembers three things after an authorized engagement: who logged
in and from where (wtmp, btmp, utmp, lastlog, auth/audit/syslog), what the
account typed (history files), and what was left behind afterwards (timestamps,
temp files, `~/.ssh/known_hosts`, systemd journal). `efface` handles all of it
from one CLI built on one idea:

    selector   whose traces   --user  --host (exact or glob)  --since  --all
    module     which traces   --history --known-hosts --logins --logs
                              --journal --tmp --paths
    dry-run    -n             print the plan, move no byte

Files are rewritten *in place* (truncate + write), never renamed: a daemon
holding the fd keeps writing to the same inode, owner and mode stay, no `.old`
survivor appears.

* * *

## II. BUILD

    go build -trimpath -ldflags "-s -w -X main.version=0.2.0" -o efface .

    make build          # host platform
    make static         # dist/efface-linux-amd64 + -arm64, CGO off
    make test           # unit tests
    make integration    # 66 checks on a synthetic tree (python3 fixture)

Go 1.22 or newer. No third-party modules.

* * *

## III. THE FOUR VERBS

    efface survey --user root --host '10.10.*'
        Read-only inventory: login records per file with the latest match,
        lastlog slots, history, text logs, known_hosts, journal, tmp, mount
        options. --json for tooling, --all-users for every passwd account.

    efface clean --user root --host '10.10.*'
        Erase by selector. With no module flag, runs the default trio
        --history --logins --logs. Add -n and the tree stays byte-identical.

    efface stomp --ref /etc/hostname /tmp/payload /tmp/.cache
        Copy atime/mtime from a reference file, or set --at TIME (-30m, -2h,
        -7d, now, 'YYYY-MM-DD HH:MM:SS'). -r recursive, --follow symlinks,
        --mtime-only / --atime-only, --jitter 30m scatters each file by a
        random offset.

    efface quiet
        Print shell statements that stop history recording: eval "$(efface quiet)".
        --install writes /etc/profile.d/00-shell-quiet.sh for future logins,
        --remove deletes it.

Flags, module behaviour and every touched path: [docs/USAGE.md](docs/USAGE.md).

* * *

## IV. SELECTORS

    user=    passwd name or uid in records; whole-word identifier in text
             lines ('/' counts as a word character, so /root/.bashrc does not
             match user root)
    host=    exact or glob; a record matches only when the glob covers the
             whole host (10.10.* does not match x10.10.1.5); text lines match
             anywhere in the line; never a substring for exact hosts
    since=   records at or after T; text lines need a timestamp: BSD syslog,
             ISO/RFC3339 (the zone offset is honoured) or auditd's
             audit(epoch:seq)
    --all    bypasses all three

Fields AND together, values inside a field OR together. Hashed known_hosts
entries (`|1|salt|hmac`) match exact hosts only; a glob cannot read a hash.

* * *

## V. LIMITS

Declared, not hidden. Full text in [docs/USAGE.md](docs/USAGE.md#limits).

    ctime cannot be backdated - any write, stomp included, bumps it to now.
    Overwriting is best effort: journaling, SSD wear levelling, CoW snapshots
    and backups keep copies. --passes N overwrites N times; nothing beats a
    snapshot.
    In-place keeps the inode: a tool that recorded the old size or checksum
    sees the change.
    Journal removal on a live host stops journald briefly; entries already
    shipped to a remote collector are not recalled.
    utmpx (384 B) and lastlog (292 B) layouts are glibc x86_64/aarch64
    little-endian; a trailing partial record is preserved untouched.
    --tmp never deletes directories.

* * *

## VI. TESTS

    go test ./...              13 unit tests
    bash test/integration.sh   66 checks against a fixture tree via --root

Recorded run: [docs/TESTS.md](docs/TESTS.md). Exercise everything with
`--root DIR` or inside a VM, never against the host you are sitting on.

* * *

## VII. LAYOUT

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
    test/          gen.py fixture + integration.sh assertions
    docs/          USAGE.md (reference), TESTS.md (captured run)

* * *

## VIII. CREDITS

The problem space is public: Aegrah/PANIX, d4rk007/RedGhost,
PaulNorman01/Forensia (Windows side) and the Linux post-exploitation literature
on utmp and lastlog formats informed what to cover. The code is original Go,
no code copied. Licence MIT.
