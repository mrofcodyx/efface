# efface — reference

Every flag, module, touched path and limit. For the overview see
[../README.md](../README.md); for the captured test run see [TESTS.md](TESTS.md).

## Global flags

Accepted before or after the command:

```
--root DIR      operate on DIR as filesystem root (offline image, tests)
-n, --dry-run   print the plan, change nothing
-v, --verbose   list every item examined and every match found
--json          machine-readable output (survey)
-V, --version   print version
-h, --help      global usage; efface <command> -h prints that command's flags
```

`--root DIR` remaps every absolute path (`/var/log/wtmp` -> `DIR/var/log/wtmp`,
`/root/.bash_history` -> `DIR/root/.bash_history`, ...) and also replaces the
passwd lookup with `DIR/etc/passwd`.

## Exit codes

```
0   done, or nothing matched
1   argument error, or a module operation failed (the run prints
    "failed: N error(s)" and still finishes the remaining modules)
2   usage error: unknown command, unknown flag
0   also for -h / --help
```

## Selectors

```
--user a,b     users or numeric uids. In structured records (wtmp, btmp, utmp,
               lastlog) an exact name/uid comparison; in text logs a
               whole-word identifier match (word chars are [A-Za-z0-9._/@-],
               so /root/.bashrc does not match user "root")
--host h1,h2   hosts or IPs, globs with * and ? allowed.
               records and known_hosts: the glob must cover the whole host
                 and is case-insensitive: 10.10.* matches 10.10.1.55 but not
                 x10.10.1.5; *.corp.example matches a.corp.example but not
                 evil.corp.example.net
               text lines: exact hosts match as whole words, globs anywhere
                 in the line
--since T      only records/lines at or after T. Accepts -30m, -2h, -7d, now,
               YYYY-MM-DD, 'YYYY-MM-DD HH:MM[:SS]', ISO/RFC3339.
               Line timestamps understood: BSD syslog ('Dec 19 10:00:00', year
               inferred, rollover handled), ISO/RFC3339 prefix with or
               without zone (zone honoured), auditd audit(<epoch>.<ms>:<seq>)
               inside the first 200 bytes. A line with no timestamp never
               matches a --since selector.
--all          match everything, ignore the other three fields
```

Fields AND together, values inside a field OR together. With no selector at
all and no `--all`, `clean` targets the current user (`$SUDO_USER` aware);
`survey` does the same.

Hashed OpenSSH known_hosts entries (`|1|base64(salt)|base64(hmac-sha1)`) match
the exact `--host` values listed (case-folded); a glob cannot match a hash
because the plaintext is not in the file. With no `--host` at all, every entry
of the selected users' file is covered.

## survey

Read-only. Modules it inspects: `/var/log/wtmp`, `/var/log/btmp`, `/run/utmp`,
`/var/log/lastlog`, the history list below, the default logs below plus
`--extra-log`, `~/.ssh/known_hosts`, `/var/log/journal` and `/run/log/journal`,
`/tmp`, `/var/tmp`, `/dev/shm`, and the root mount options from `/proc/mounts`.

```
--user a,b     users or uids (default: current)
--host h1,h2   hosts/IPs, globs allowed
--since T      count only records/lines at or after T
--all-users    scan histories and known_hosts of every passwd account
--json         emit the same data as JSON
```

## clean

Modules are opt-in flags. When no module flag is given: `--history --logins
--logs`.

```
--history       wipe (overwrite+unlink) or truncate per-user history files
--known-hosts   remove matching entries from ~/.ssh/known_hosts
--logins        filter wtmp, btmp, utmp records; zero matching lastlog slots
--logs          drop matching lines from text logs, rewrite in place
--journal       remove systemd journal files (stops journald on a live host)
--tmp           remove files under /tmp /var/tmp /dev/shm matching --match
                and/or older than --tmp-older
--paths LIST    wipe explicit files (or directories with --recursive)
```

Module options:

```
--all-users       with --history / --known-hosts: every passwd account
--extra-log LIST  extra log files for --logs; comma separated; shell globs
                  are expanded (e.g. '/var/log/*.log*')
--match GLOBS     with --tmp: file-name globs, comma separated
--tmp-older DUR   with --tmp: keep files modified after now-DUR; e.g. 30m, 2h, 7d
--recursive       --paths may descend into directories
--mode MODE       with --history: wipe (default) or truncate
--passes N        overwrite passes for every wiped file (history, --tmp, --paths)
```

Example — root's traces that came from 10.10.0.0/16, including ssh trust:

```
$ efface clean --user root --host '10.10.*' --history --known-hosts --logins --logs
selector  user=root host=10.10.*
history   /root/.bash_history           wiped (6.7 KiB)
known_hosts /root/.ssh/known_hosts      removed 1 of 3 entries (2 kept)
logins    /var/log/wtmp                 removed 28 of 40 records (12 kept)
logins    /var/log/lastlog              cleared 1 of 2 entries
logs      /var/log/auth.log             removed 64 of 812 lines (748 kept)
done: 95 action(s)
```

### What clean touches

```
history      ~/.bash_history ~/.zsh_history ~/.sh_history
             ~/.python_history ~/.mysql_history ~/.sqlite_history
             ~/.node_repl_history ~/.rediscli_history ~/.lesshst
             ~/.viminfo ~/.wget-hsts
             ~/.local/share/fish/fish_history
known_hosts  ~/.ssh/known_hosts   (matching entries; comments and other
             entries byte-identical; hashed entries matched by exact host)
logins       /var/log/wtmp  /var/log/btmp  /run/utmp
             /var/log/lastlog  (slot zeroed, 292 bytes)
logs         /var/log/auth.log  /var/log/secure  /var/log/messages
             /var/log/syslog  /var/log/daemon.log  /var/log/cron
             /var/log/mail.log  /var/log/vsftpd.log
             /var/log/proftpd/proftpd.log  /var/log/audit/audit.log
journal      /var/log/journal/**/*.journal  /run/log/journal/**/*.journal
tmp          /tmp  /var/tmp  /dev/shm   (regular files and symlinks only;
             directories are never removed by --tmp)
paths        exactly what --paths names
```

Every rewrite is in place: the file is truncated and written, not renamed, so
the inode, owner and mode stay and daemons keep their fd.

## stomp

One `utimensat(2)` per path, nanosecond precision, no shell round-trip.

```
--ref FILE        copy atime and mtime from FILE (stat its times, not content)
--at TIME         absolute or relative (see --since formats)
-r, --recursive   descend; children are stamped before their parent
--follow          follow symlinks and stamp the target instead of the link
--atime-only      change only atime
--mtime-only      change only mtime
--jitter DUR      add a random offset in [-DUR, +DUR] per file (max 7d);
                  results are clamped to now
```

`--ref` and `--at` are exclusive; `--atime-only` and `--mtime-only` are
exclusive. Symlinks are stamped as symlinks by default
(`AT_SYMLINK_NOFOLLOW`).

## quiet

```
efface quiet                     print the snippet for eval
efface quiet --install           write /etc/profile.d/00-shell-quiet.sh (0644)
efface quiet --remove            delete it
efface quiet --install --path X  custom drop-in location
```

Snippet:

```
unset HISTFILE
HISTFILE=/dev/null
HISTSIZE=0
HISTFILESIZE=0
export HISTIGNORE='*'
set +o history 2>/dev/null || true
```

## Limits

- **ctime cannot be backdated.** Any write to an inode (stomp included) bumps
  ctime to now. `stat`, `debugfs`, `find -cnewer` see it. Plan `--at` values
  close to the session time.
- **Overwriting is best effort.** `clean` writes random bytes, fsyncs,
  truncates and unlinks. ext4/xfs journals may still hold blocks; SSD wear
  levelling relocates overwritten sectors; btrfs/zfs snapshots and CoW keep
  the old copy; backups keep everything. `--passes N` overwrites N times.
  Nothing beats a snapshot.
- **In-place rewrite keeps the inode.** Deliberate (daemons keep appending),
  but a tool that recorded the earlier size or checksum sees the change.
  `--mode truncate` leaves an empty `<user>.history` visible; `wipe` removes it
  entirely, which is itself a visible absence on an active account.
- **Binary record layouts are glibc x86_64/aarch64.** utmpx records are 384
  bytes, lastlog slots 292 bytes, little-endian. The parser bounds-checks and
  preserves a truncated tail rather than corrupting the file.
- **Journal removal on a live host stops journald** to release the active
  journal, then starts it again. Entries already shipped elsewhere (remote
  journald, rsyslog, SIEM) are not recalled.
- **Text time filter sees the line's own timestamp.** Continuation lines
  (stack traces, split audit records) are matched individually and fail a
  `--since` selector unless they carry a timestamp.
- **Hashed known_hosts entries need an exact host.** Globs cannot be compared
  against HMAC-SHA1 hashes.
- **`--tmp` never deletes directories.** Empty subdirectories linger; use
  `--paths DIR --recursive` for deliberate directory removal.
- **`--tmp` globs match the file name only** (`koth_*`, not `*/koth_*`).
- **Failed operations make the run exit 1** and are listed as `ERROR` lines;
  the remaining modules still execute.
