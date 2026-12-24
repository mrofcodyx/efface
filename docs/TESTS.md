# Test record

Run on a Debian 13 (trixie) host, kernel 6.12.121+deb13-amd64, glibc 2.41, Go go1.23.4 linux/amd64.

    go version    go version go1.23.4 linux/amd64
    uname -r      6.12.121+deb13-amd64
    glibc         2.41

* * *

## 1. Static analysis

    gofmt -l .          (0 files)
    go vet ./...        (clean)

## 2. Unit tests

    $ go test -v ./...

    === RUN   TestKnownHostsField
    --- PASS: TestKnownHostsField (0.00s)
    === RUN   TestKnownHostsHashedMatch
    --- PASS: TestKnownHostsHashedMatch (0.00s)
    === RUN   TestCleanKnownHosts
    --- PASS: TestCleanKnownHosts (0.00s)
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
    === RUN   TestParseDurLoose
    --- PASS: TestParseDurLoose (0.00s)
    === RUN   TestParseLineTimeZonesAndAudit
    --- PASS: TestParseLineTimeZonesAndAudit (0.00s)
    === RUN   TestSelectorGlobAnchored
    --- PASS: TestSelectorGlobAnchored (0.00s)
    PASS
    ok  	github.com/mrofcodyx/efface	0.005s

## 3. End-to-end on a synthetic filesystem tree

    $ bash test/integration.sh

    ok   - survey lists wtmp with matches
    ok   - survey shows 2 matches on wtmp
    ok   - survey lists auth.log
    ok   - survey lists root history
    ok   - survey counts known_hosts entries and matches one
    ok   - survey --json parses
    ok   - dry-run leaves tree untouched
    ok   - dry-run reports wtmp plan
    ok   - dry-run reports auth.log plan
    ok   - dry-run reports lastlog plan
        | selector  user=root host=10.10.*
        | history   /tmp/efface-it.wZhjmD/root/.bash_history wiped (31 B)
        | history   /tmp/efface-it.wZhjmD/root/.python_history wiped (10 B)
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
    ok   - known-hosts dry-run plans 1 of 3 entries
    ok   - known_hosts 10.10.1.5 entry gone
    ok   - known_hosts other.example kept
    ok   - known_hosts comment kept
    ok   - known_hosts hashed entry kept for another host
    ok   - known_hosts mode preserved
    ok   - hashed known_hosts entry removed by exact host
    ok   - known_hosts one entry left
    ok   - second clean finds nothing
    ok   - truncate keeps empty file
    ok   - auth.log emptied with --all
    ok   - audit.log emptied with --all
    ok   - extra-log glob expanded
    ok   - extra log root line removed
    ok   - extra log bob line kept
    ok   - extra log healthcheck kept
    ok   - extra log mode preserved
    ok   - tmp koth_dump removed
    ok   - tmp payload removed
    ok   - tmp keepme preserved
    ok   - old temp removed by age
    ok   - fresh file kept by age
    ok   - --tmp honours --passes
    ok   - paths dir needs --recursive
    ok   - paths error exits 1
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
    ok   - stomp --jitter stays within +/-30s
    ok   - verbose survey exits 0
    ok   - unknown command exits nonzero
    ok   - clean -h exits 0
    ok   - --version prints
    
    PASS=66 FAIL=0

## 4. Static binaries

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=0.2.0" -o dist/efface-linux-amd64 .
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=0.2.0" -o dist/efface-linux-arm64 .
    -rwxr-xr-x 1 root   root   2584728 Dec 24 13:42 efface-linux-amd64
    -rwxr-xr-x 1 root   root   2556056 Dec 24 13:43 efface-linux-arm64

## 5. Version

    $ ./efface --version
    efface 0.2.0
