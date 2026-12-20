# Test record

Run on a Debian 13 (trixie) host, kernel 6.12.121+deb13-amd64, glibc 2.41,
Go 1.23.4 linux/amd64.

    go version     go1.23.4 linux/amd64
    uname -r       6.12.121+deb13-amd64
    glibc          2.41

* * *

## 1. Static analysis

    gofmt -l .          (empty)
    go vet ./...        (clean)

## 2. Unit tests

    $ go test -v ./...

    === RUN   TestParseUtmpRec
    --- PASS: TestParseUtmpRec (0.00s)
    === RUN   TestFilterUtmpFile
    --- PASS: TestFilterUtmpFile (0.00s)
    === RUN   TestLastlog
    --- PASS: TestLastlog (0.00s)
    === RUN   TestContainsIdent
    --- PASS: TestContainsIdent (0.00s)
    === RUN   TestParseTimeSpec
    --- PASS: TestParseTimeSpec (0.00s)
    === RUN   TestParseLineTime
    --- PASS: TestParseLineTime (0.00s)
    === RUN   TestSelectorConjunctive
    --- PASS: TestSelectorConjunctive (0.00s)
    PASS
    ok  	github.com/mrofcodyx/efface	0.006s

## 3. End-to-end on a synthetic filesystem tree

`test/integration.sh` generates the fixture with `test/gen.py`, builds the
binary, and drives it with `--root` — the real host files are never touched by
this script.

    $ bash test/integration.sh

    ok   - survey lists wtmp with matches
    ok   - survey shows 2 matches on wtmp
    ok   - survey lists auth.log
    ok   - survey lists root history
    ok   - survey --json parses
    ok   - dry-run leaves tree untouched
    ok   - dry-run reports wtmp plan
    ok   - dry-run reports auth.log plan
    ok   - dry-run reports lastlog plan
        | selector  user=root host=10.10.*
        | history   /tmp/efface-it.yXA4fj/root/.bash_history wiped (31 B)
        | history   /tmp/efface-it.yXA4fj/root/.python_history wiped (10 B)
        | logins    /var/log/wtmp            removed 2 of 5 records (3 kept)
        | logins    /var/log/btmp            removed 1 of 3 records (2 kept)
        | logins    /run/utmp                removed 1 of 2 records (1 kept)
        | logins    /var/log/lastlog         cleared 1 of 2 entries
        | logs      /var/log/auth.log            removed 2 of 5 lines (3 kept)
        | logs      /var/log/audit/audit.log     removed 1 of 2 lines (1 kept)
        | done: 10 action(s)
    ok   - wtmp kept 3 records
    ok   - wtmp kept reboot,alice,root@192
    ok   - btmp kept 2 bob records
    ok   - utmp kept alice only
    ok   - auth.log lost all 10.10.1.5 lines
    ok   - auth.log kept bob/other lines (3)
    ok   - audit.log root entry removed
    ok   - audit.log bob entry kept
    ok   - auth.log mode preserved
    ok   - root history wiped
    ok   - root python_history wiped
    ok   - bob history untouched
    ok   - lastlog root zeroed, bob kept
    ok   - second clean finds nothing
    ok   - truncate keeps empty file
    ok   - auth.log emptied with --all
    ok   - audit.log emptied with --all
    ok   - tmp koth_dump removed
    ok   - tmp payload removed
    ok   - tmp keepme preserved
    ok   - old temp removed by age
    ok   - fresh file kept by age
    ok   - paths dir needs --recursive
    ok   - paths dir removed recursively
    ok   - journal files gone
    ok   - journal reported 2 files
    ok   - quiet snippet has HISTFILE
    ok   - quiet snippet safe to eval in bash
    ok   - quiet --install wrote drop-in
    ok   - quiet --remove deleted drop-in
    ok   - stomp --ref copies mtime ns
    ok   - stomp --ref copies atime ns
    ok   - stomp -r sets child mtime
    ok   - stomp -r sets dir mtime
    ok   - stomp --mtime-only sets mtime ~2h ago
    ok   - stomp --mtime-only leaves atime alone
    ok   - verbose survey exits 0
    ok   - unknown command exits nonzero
    ok   - --version prints
    
    PASS=48 FAIL=0

## 4. Cross-compilation

    $ make static
    dist/efface-linux-amd64   2498712 bytes   ELF 64-bit LSB executable, statically linked
    dist/efface-linux-arm64   2556056 bytes
    $ ./dist/efface-linux-amd64 --version
    efface 0.1.0

## 5. Live read-only smoke test

`survey` against the real root of the test host (no writes):

    $ ./efface survey

    target user=root  users: root(uid=0)

    logins
      /var/log/wtmp         40 records     28 match  15.0 KiB  last: 2026-12-16 06:17:24 root     179.108.55.227  pts/0
      /var/log/btmp          0 records      0 match  0 B
      lastlog
        root         uid=0     2026-12-16 06:17:24  pts/0      179.108.55.227

    history
      /root/.bash_history                            275 lines  6.7 KiB  [root]
      /root/.python_history                            1 lines  7 B  [root]

    logs
      (none)

    known_hosts
      /root/.ssh/known_hosts                       6 entries  6 match

    journal
      /var/log/journal               8 files  96.0 MiB

    tmp
      /tmp           428 files  57.2 MiB  owned-by-target 426 (57.2 MiB)
      /var/tmp         4 files  6.6 MiB  owned-by-target 4 (6.6 MiB)

    atime  root mount options: rw,relatime,discard,errors=remount-ro

The counts above are the host's real wtmp, real lastlog slots and real
journal files, which confirms the utmpx/lastlog codec against glibc 2.41 and
that the selector matched the 28 root records from the operator's own sessions.
