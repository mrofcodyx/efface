<p align="center"><img src="assets/banner-paper.svg" alt="efface" width="100%"></p>

# efface

Linux OPSEC and anti-forensics kit — one static binary, four verbs, no
dependencies beyond libc-free Go stdlib.

`survey` reads. `clean` erases. `stomp` backdates. `quiet` stops recording.
[Read in Portuguese](README.pt-BR.md)

* * *

## I. WHAT IT IS

After an authorized engagement, a Linux host keeps three kinds of memory:
login accounting (wtmp, btmp, utmp, lastlog), text logs (auth, audit, syslog),
and per-user residue (history files, temp artifacts, known_hosts). `efface`
handles all of them from a single CLI with one consistent idea:

    a selector says whose traces to touch;
    a module says which trace classes to touch;
    dry-run shows the result before a byte moves.

    cmd      effect                                  touches inode
    ------   -------------------------------------   ---------------------
    survey   read-only inventory of traces            no
    clean    remove selected traces                   in place (same inode)
    stomp    set atime/mtime from --ref or --at       utimensat(2), nanosecond
    quiet    shell history suppression snippet        optional profile.d

Everything filters *in place* (truncate + rewrite), never by rename. A syslog
daemon or login daemon holding the fd keeps writing to the same file; owner
and mode are untouched; no `.old` survivor is created.

* * *

## II. BUILD

    go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o efface .

or

    make build          # host platform
    make static         # dist/efface-linux-amd64 + dist/efface-linux-arm64 (CGO off)
    make test           # unit tests
    make integration    # 48 checks on a synthetic tree (--root), needs python3

Requires Go 1.22 or newer. No third-party modules.

* * *

## III. THE FOUR VERBS

### survey — look first

Read-only. Prints what exists for a selector: record counts and matches per
login file with the latest matching record, lastlog slots, history files with
line counts, matching line counts per text log, known_hosts entries, journal
size, temp file inventory (total and owned by target uid), and the root mount
options (relatime vs strictatime).

    $ efface survey --user root --host '10.10.*'

    target user=root host=10.10.*  users: root(uid=0)

    logins
      /var/log/wtmp         40 records     28 match  15.0 KiB  last: 2026-12-16 06:17:24 root 179.108.55.227 pts/0
      /var/log/btmp          0 records      0 match  0 B
      lastlog
        root  uid=0  2026-12-16 06:17:24  pts/0  179.108.55.227

    history
      /root/.bash_history       275 lines  6.7 KiB  [root]

    logs
      /var/log/auth.log        812 lines     64 match  91.0 KiB

    known_hosts
      /root/.ssh/known_hosts    6 entries  6 match

    journal
      /var/log/journal          8 files  96.0 MiB

    tmp
      /tmp      428 files  57.2 MiB  owned-by-target 426 (57.2 MiB)

    atime  root mount options: rw,relatime,discard,errors=remount-ro

`--json` emits the same data for tooling. `--all-users` scans every passwd
account's history and known_hosts.

### clean — erase by selector

Modules are opt-in flags; when no module flag is given, clean runs the
default trio `--history --logins --logs`.

    --history        wipe (shred + unlink) or truncate per-user history files
    --logins         filter wtmp, btmp, utmp records; zero lastlog slots
    --logs           drop matching lines from text logs, rewrite in place
    --journal        remove systemd journal files (stops journald on live hosts)
    --tmp            remove files under /tmp /var/tmp /dev/shm matching --match
                     and/or older than --tmp-older
    --paths LIST     wipe explicit files (or directories with --recursive)

Module flags:

    --user a,b        users or numeric uids (default: current, $SUDO_USER aware)
    --host h1,h2      hosts / IPs, globs allowed (10.10.*)
    --since T         only records or log lines at/after T
    --all             match every record/line, ignore user/host/since
    --all-users       --history: every passwd account (default: target users)
    --extra-log LIST  extra log files for --logs
    --match GLOBS     --tmp file-name globs, comma separated
    --tmp-older DUR    --tmp age filter, e.g. 30m, 2h, 7d
    --recursive       --paths may descend into directories
    --mode MODE       --history: wipe (default) or truncate
    --passes N        overwrite passes for every wiped file (default 1)

Example — erase root's traces that came from the 10.10.0.0/16 range:

    $ efface clean --user root --host '10.10.*'
    selector  user=root host=10.10.*

    history   /root/.bash_history          wiped (6.7 KiB)
    logins    /var/log/wtmp            removed 28 of 40 records (12 kept)
    logins    /var/log/btmp            removed 2 of 6 records (4 kept)
    logins    /run/utmp                removed 1 of 2 records (1 kept)
    logins    /var/log/lastlog         cleared 1 of 2 entries
    logs      /var/log/auth.log        removed 64 of 812 lines (748 kept)
    done: 96 action(s)

Add `-n` before running anything: every module prints its plan and the tree is
left byte-identical (the integration suite asserts this with sha256 over the
whole fixture).

The selector is the safety mechanism. With no selector at all and no `--all`,
clean defaults to the current user (`$SUDO_USER`, else the passwd entry for
your uid). `--user bob` alone removes every bob trace regardless of origin;
combining fields narrows to the intersection (bob **and** 10.10.* **and**
within the last hour).

### stomp — backdate to a plausible time

One `utimensat(2)` call per path, nanosecond precision, no shell round-trip.

    $ efface stomp --ref /etc/hostname /tmp/payload /tmp/.cache
    $ efface stomp --at '2021-06-07 08:09:10' -r /tmp/work
    $ efface stomp --at '-3h' --mtime-only notes.txt

    --ref FILE     copy atime and mtime from FILE (stat its times, not its content)
    --at TIME      absolute (YYYY-MM-DD[ HH:MM[:SS]]), RFC3339, now, or -30m / -2h / -7d
    -r, --recursive   descend; children are stamped before their parent
    --follow       follow symlinks and stamp the target instead of the link
    --atime-only   change only atime
    --mtime-only   change only mtime

Symlinks are stamped as symlinks by default (`AT_SYMLINK_NOFOLLOW`). ctime is
set by the kernel on every inode change and cannot be written — see Limits.

### quiet — stop the shell from writing history

Prints statements for the current shell:

    $ eval "$(efface quiet)"

or installs a drop-in for every future login shell:

    $ efface quiet --install              # /etc/profile.d/00-shell-quiet.sh
    $ efface quiet --remove
    $ efface quiet --install --path /etc/profile.d/custom.sh   # custom location

    # drop-in content
    unset HISTFILE
    HISTFILE=/dev/null
    HISTSIZE=0
    HISTFILESIZE=0
    export HISTIGNORE='*'
    set +o history 2>/dev/null || true

* * *

## IV. SELECTORS

    user=  exact passwd name or uid in structured records; identifier match in
           text logs (word boundaries, and '/' counts as a word character so
           the path /root/.bashrc does not match user "root")
    host=  exact or case-insensitive in records; exact or glob in text lines
           ('10.10.*', '*.corp.example'); substrings never match (10.10.1.5 does
           not match 10.10.1.55)
    since= BSD syslog timestamps (Dec 19 21:00:00, year inferred, rollover
           handled) and ISO/RFC3339 prefixes; lines without a timestamp do not
           match a --since selector
    --all  bypasses all three

Fields AND together, values inside a field OR together. A line or record is
removed only when every populated field matches.

* * *

## V. WHAT GETS TOUCHED

    logins      /var/log/wtmp  /var/log/btmp  /run/utmp
                /var/log/lastlog  (slot zeroed, 292 bytes)
    logs        /var/log/auth.log  /var/log/secure  /var/log/messages
                /var/log/syslog  /var/log/daemon.log  /var/log/cron
                /var/log/mail.log  /var/log/vsftpd.log
                /var/log/proftpd/proftpd.log  /var/log/audit/audit.log
    history     ~/.bash_history ~/.zsh_history ~/.sh_history
                ~/.python_history ~/.mysql_history ~/.sqlite_history
                ~/.node_repl_history ~/.rediscli_history ~/.lesshst
                ~/.viminfo ~/.wget-hsts
                ~/.local/share/fish/fish_history
    journal     /var/log/journal/**/*.journal  /run/log/journal/**/*.journal
    tmp         /tmp  /var/tmp  /dev/shm   (regular files and symlinks only;
                directories are never removed by --tmp)
    quiet       /etc/profile.d/00-shell-quiet.sh (only with --install)

Paths are resolved under `--root DIR` when given. `--root` is how the test
suite exercises every module against a disposable tree; it is also useful on
an offline mounted image.

    $ efface --root /mnt/image clean --all --logs --logins -n

* * *

## VI. LIMITS

Declared, not hidden.

- **ctime cannot be backdated.** Any write to an inode (including stomp) bumps
  ctime to now. `stat` shows it; `debugfs`/`find -cnewer` can too. Only the
  kernel controls it. Plan around it: stomping a file makes it *look* just
  touched in ctime terms, so prefer `--at` values close to the session time.
- **Overwriting is best effort.** `clean` writes random bytes over a file,
  fsyncs, truncates and unlinks. On ext4/xfs journaling buffers may still hold
  blocks; on SSDs wear levelling relocates overwritten sectors; on btrfs/zfs
  snapshots and CoW keep the old copy; backups keep everything. One pass is
  the default; `--passes N` overwrites N times. None of it defeats snapshots.
- **In-place rewrite keeps the inode.** That is deliberate (daemons keep
  appending to the same file), but tools that noted the inode's earlier size
  or checksum will see the change. `--mode truncate` leaves an empty
  `<user>.history` file visible to `ls`; `wipe` removes it entirely, which is
  itself a visible absence on an active account.
- **Binary record layout is glibc x86_64/aarch64.** utmpx records are 384
  bytes, lastlog slots 292 bytes, little-endian, verified against
  `<bits/utmp.h>` and a live Debian 13 host. Musl/libc-free builds that
  diverge from this layout are not handled; the parser bounds-checks and
  preserves a truncated tail rather than corrupting the file.
- **Journal removal on a live host stops journald** to release the active
  journal, then starts it again. If another unit (systemd-journal-remote,
  auditd ForwardToSyslog, rsyslog shipping) already exported entries, removing
  local files does not recall them. Stop shipping before cleaning, or accept
  the copies exist.
- **Text log time filter only sees line-start timestamps.** Multi-line records
  (stack traces, audit records split across lines, syslog entries without a
  timestamp on the continuation line) are matched individually; a continuation
  line without its own timestamp fails a `--since` selector.
- **`--tmp` does not look inside directories' contents beyond the glob/age
  test on files; it never deletes directories.** Empty subdirectories linger.
  Use `--paths DIR --recursive` for deliberate directory removal.
- **quiet is not retroactive.** It stops the shell from recording; it does not
  clean memory of a running shell, other shells, terminal scrollback, a
  wrapper logger (script, tee, audit execve), or the history already written.
  Combine with `clean --history`.
- **What efface does not touch at all:** auth in other logs you didn't list
  via `--extra-log`, PAM/wtmp consumer caches, bash in-memory history of other
  processes, page cache, swap, kernel ring buffer, eBPF/tracing buffers,
  cloud control-plane audit (CloudTrail, GCP audit, Azure activity), network
  captures, file-system free space beyond the overwrite above, filesystem
  snapshots, backups, and remote SIEM copies.

* * *

## VII. PLAYBOOK

    # 0. know the host (read-only)
    efface survey --user "$USER" --host '10.10.5.17'

    # 1. rehearse: nothing changes
    efface -n clean --user "$USER" --host '10.10.5.17' --logins --logs --history

    # 2. apply
    efface clean --user "$USER" --host '10.10.5.17' --logins --logs --history

    # 3. artefacts created during the session
    efface clean --tmp --match 'koth_*,poc_*,scan_*' --tmp-older 30m
    efface clean --paths /tmp/stage,/home/op/loot.tar --recursive

    # 4. survivors' timestamps
    efface stomp --ref /etc/hostname /tmp/.keep

    # 5. shell for the rest of the session
    eval "$(efface quiet)"

    # 6. verify with the same eyes that looked first
    efface survey --user "$USER" --host '10.10.5.17'

If the survey still shows a match, you stopped at the wrong layer: add the
log file with `--extra-log`, or accept a limit from section VI (ctime,
remote shipping, snapshot).

* * *

## VIII. TESTS

    go test ./...          # selector matching, utmpx/lastlog codec, in-place filter
    bash test/integration.sh

`test/integration.sh` builds a synthetic filesystem tree (`test/gen.py`: passwd,
wtmp/btmp/utmp records, lastlog slots, auth.log, audit.log, history files,
known_hosts, journal files, temp artifacts) and drives the built binary with
`--root` through 48 assertions: survey output and JSON, dry-run byte-identity
(sha256 of the whole tree), record-level filtering with exact surviving
records, log line filtering with mode preservation, lastlog slot zeroing,
idempotent second run, truncate mode, `--all`, tmp glob and age filters, paths
with and without `--recursive`, journal removal, quiet snippet eval and
install/remove, stomp nanosecond copy, recursive stamping, mtime-only
behaviour, exit codes.

Verified on Debian 13, kernel 6.12.121, Go 1.23.4: unit tests pass,
integration PASS=48 FAIL=0. See [docs/TESTS.md](docs/TESTS.md) for the
captured transcript of the passing run.

* * *

## IX. LAYOUT

    main.go        CLI dispatch, env, shared flags
    sysfs.go       path mapping, passwd parsing, time specs, identifier match
    selector.go    selector semantics (user/host/since/all)
    logins.go      utmpx codec + filter, lastlog codec + zeroing
    logs.go        text log scan and in-place rewrite
    history.go     per-user history inventory and wipe/truncate
    shred.go       overwrite + truncate + unlink
    journal.go     systemd journal collection and removal
    stomp.go       utimensat via raw syscall, recursive stamping
    quiet.go       shell history snippet and profile.d drop-in
    survey.go      read-only inventory, human and JSON output
    clean.go       module orchestration for `clean`
    test/gen.py    synthetic forensic fixture
    test/integration.sh  end-to-end assertions on --root tree

* * *

## X. CREDITS

The problem space is public: Aegrah/PANIX, d4rk007/RedGhost, PaulNorman01's
Forensia (Windows-side), and the Linux post-exploitation literature on utmp
and lastlog formats informed what to cover. The code here is original Go, no
code copied. Licence MIT.
