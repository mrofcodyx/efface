#!/bin/bash
# End-to-end test on a synthetic filesystem tree via --root. Runs on Linux.
# usage: bash test/integration.sh
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
BIN="${BIN:-./efface}"
ROOT="$(mktemp -d /tmp/efface-it.XXXXXX)"
trap 'rm -rf "$ROOT"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "ok   - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL - $1"; }
check() { # desc, actual, expected
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got [$2] want [$3])"; fi
}
contains() { # desc, file, needle
  if grep -q -- "$3" "$2"; then ok "$1"; else bad "$1 (missing: $3)"; fi
}
not_contains() {
  if grep -q -- "$3" "$2"; then bad "$1 (found: $3)"; else ok "$1"; fi
}

if [ ! -x "$BIN" ]; then
  echo "build first: go build -o efface ." >&2
  exit 1
fi

python3 test/gen.py "$ROOT" >/dev/null || { echo "fixture failed"; exit 1; }

# record counts helper (reads 384-byte utmpx records)
count_recs() { python3 - "$1" <<'PY'
import sys, os
p = sys.argv[1]
print(os.path.getsize(p)//384 if os.path.exists(p) else -1)
PY
}
rec_users() { python3 - "$1" <<'PY'
import sys, os
p = sys.argv[1]
d = open(p,'rb').read()
out=[]
for i in range(0, len(d)-383, 384):
    out.append(d[i+44:i+76].split(b'\0')[0].decode()+":"+d[i+76:i+332].split(b'\0')[0].decode())
print(",".join(out))
PY
}

### survey
"$BIN" --root "$ROOT" survey --user root --host '10.10.*' > /tmp/efface_survey.txt
contains "survey lists wtmp with matches" /tmp/efface_survey.txt "/var/log/wtmp"
contains "survey shows 2 matches on wtmp" /tmp/efface_survey.txt "2 match"
contains "survey lists auth.log" /tmp/efface_survey.txt "/var/log/auth.log"
contains "survey lists root history" /tmp/efface_survey.txt "/root/.bash_history"
contains "survey counts known_hosts entries and matches one" /tmp/efface_survey.txt "3 entries  1 match"
"$BIN" --root "$ROOT" survey --user root --host '10.10.*' --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["users"][0]["name"]=="root"; assert len(d["login_records"])>=3'
check "survey --json parses" "$?" "0"

### dry run must not touch anything
BEFORE="$(find "$ROOT" -type f -exec sha256sum {} + | sort | sha256sum)"
"$BIN" --root "$ROOT" -n clean --user root --host '10.10.*' > /tmp/efface_dry.txt
AFTER="$(find "$ROOT" -type f -exec sha256sum {} + | sort | sha256sum)"
check "dry-run leaves tree untouched" "$BEFORE" "$AFTER"
contains "dry-run reports wtmp plan" /tmp/efface_dry.txt "would remove 2 of 5 records"
contains "dry-run reports auth.log plan" /tmp/efface_dry.txt "would remove 2 of 5 lines"
contains "dry-run reports lastlog plan" /tmp/efface_dry.txt "would clear 1"

### real clean: root from 10.10.* 
"$BIN" --root "$ROOT" clean --user root --host '10.10.*' > /tmp/efface_clean.txt
cat /tmp/efface_clean.txt | sed 's/^/    | /'
check "wtmp kept 3 records" "$(count_recs "$ROOT/var/log/wtmp")" "3"
check "wtmp kept reboot,alice,root@192" "$(rec_users "$ROOT/var/log/wtmp")" "reboot:6.1.0-31-amd64,alice:10.10.1.5,root:192.168.1.9"
check "btmp kept 2 bob records" "$(count_recs "$ROOT/var/log/btmp")" "2"
check "utmp kept alice only" "$(rec_users "$ROOT/run/utmp")" "alice:10.10.1.5"
AUTH_LOST="$(grep -c '10.10.1.5' "$ROOT/var/log/auth.log")"
check "auth.log lost all 10.10.1.5 lines" "$AUTH_LOST" "0"
check "auth.log kept bob/other lines (3)" "$(wc -l < "$ROOT/var/log/auth.log")" "3"
not_contains "audit.log root entry removed" "$ROOT/var/log/audit/audit.log" 'root'
contains "audit.log bob entry kept" "$ROOT/var/log/audit/audit.log" 'bob'
check "auth.log mode preserved" "$(stat -c %a "$ROOT/var/log/auth.log")" "640"
check "root history wiped" "$([ -e "$ROOT/root/.bash_history" ] && echo present || echo gone)" "gone"
check "root python_history wiped" "$([ -e "$ROOT/root/.python_history" ] && echo present || echo gone)" "gone"
contains "bob history untouched" "$ROOT/home/bob/.bash_history" "ls -la"
python3 - "$ROOT/var/log/lastlog" <<'PY'
import struct, sys
d = open(sys.argv[1],'rb').read()
root_t = struct.unpack_from('<I', d, 0)[0]
bob_t = struct.unpack_from('<I', d, 292*1000)[0]
sys.exit(0 if root_t == 0 and bob_t != 0 else 1)
PY
check "lastlog root zeroed, bob kept" "$?" "0"

### known-hosts module
"$BIN" --root "$ROOT" -n clean --user root --host '10.10.*' --known-hosts > /tmp/efface_kh_dry.txt
contains "known-hosts dry-run plans 1 of 3 entries" /tmp/efface_kh_dry.txt "would remove 1 of 3 entries"
"$BIN" --root "$ROOT" clean --user root --host '10.10.*' --known-hosts > /tmp/efface_kh.txt
check "known_hosts 10.10.1.5 entry gone" "$(grep -c '10.10.1.5' "$ROOT/root/.ssh/known_hosts")" "0"
contains "known_hosts other.example kept" "$ROOT/root/.ssh/known_hosts" "other.example"
contains "known_hosts comment kept" "$ROOT/root/.ssh/known_hosts" "# operator notes"
contains "known_hosts hashed entry kept for another host" "$ROOT/root/.ssh/known_hosts" "|1|"
check "known_hosts mode preserved" "$(stat -c %a "$ROOT/root/.ssh/known_hosts")" "644"
"$BIN" --root "$ROOT" clean --user root --host 'hashed.example' --known-hosts > /dev/null
check "hashed known_hosts entry removed by exact host" "$(grep -c '|1|' "$ROOT/root/.ssh/known_hosts")" "0"
check "known_hosts one entry left" "$(grep -vc '^#' "$ROOT/root/.ssh/known_hosts")" "1"

### second run is a no-op
"$BIN" --root "$ROOT" clean --user root --host '10.10.*' --history --logins --logs > /tmp/efface_clean2.txt
contains "second clean finds nothing" /tmp/efface_clean2.txt "none match"

### history --mode truncate
"$BIN" --root "$ROOT" clean --user bob --history --mode truncate > /dev/null
check "truncate keeps empty file" "$(stat -c %s "$ROOT/home/bob/.bash_history")" "0"

### all selector wipes every log line
"$BIN" --root "$ROOT" clean --all --logs > /tmp/efface_all.txt
check "auth.log emptied with --all" "$(wc -l < "$ROOT/var/log/auth.log")" "0"
check "audit.log emptied with --all" "$(wc -l < "$ROOT/var/log/audit/audit.log")" "0"

### extra-log glob
"$BIN" --root "$ROOT" clean --user root --host '10.10.*' --logs --extra-log '/var/log/extra_*.log' > /tmp/efface_extralog.txt
contains "extra-log glob expanded" /tmp/efface_extralog.txt "/var/log/extra_svc.log"
check "extra log root line removed" "$(grep -c '10.10.1.5' "$ROOT/var/log/extra_svc.log")" "0"
contains "extra log bob line kept" "$ROOT/var/log/extra_svc.log" "bob"
contains "extra log healthcheck kept" "$ROOT/var/log/extra_svc.log" "healthcheck"
check "extra log mode preserved" "$(stat -c %a "$ROOT/var/log/extra_svc.log")" "600"

### tmp module
"$BIN" --root "$ROOT" clean --tmp --match 'koth_*,payload_*' > /dev/null
check "tmp koth_dump removed" "$([ -e "$ROOT/tmp/koth_dump.bin" ] && echo present || echo gone)" "gone"
check "tmp payload removed" "$([ -e "$ROOT/dev/shm/payload_xyz" ] && echo present || echo gone)" "gone"
check "tmp keepme preserved" "$([ -e "$ROOT/tmp/keepme.txt" ] && echo present || echo gone)" "present"
"$BIN" --root "$ROOT" clean --tmp --tmp-older 1h > /tmp/efface_tmpold.txt
check "old temp removed by age" "$([ -e "$ROOT/tmp/fresh_old.dat" ] && echo present || echo gone)" "gone"
check "fresh file kept by age" "$([ -e "$ROOT/tmp/keepme.txt" ] && echo present || echo gone)" "present"
echo pass > "$ROOT/tmp/pass_test.bin"
"$BIN" --root "$ROOT" clean --tmp --match 'pass_test.bin' --passes 3 > /dev/null
check "--tmp honours --passes" "$([ -e "$ROOT/tmp/pass_test.bin" ] && echo present || echo gone)" "gone"

### paths module
"$BIN" --root "$ROOT" clean --paths /tmp/wipe_me > /tmp/efface_patherr.txt 2>&1; RC=$?
contains "paths dir needs --recursive" /tmp/efface_patherr.txt "use --recursive"
check "paths error exits 1" "$RC" "1"
"$BIN" --root "$ROOT" clean --paths /tmp/wipe_me --recursive > /dev/null
check "paths dir removed recursively" "$([ -e "$ROOT/tmp/wipe_me" ] && echo present || echo gone)" "gone"

### journal module
"$BIN" --root "$ROOT" clean --journal > /tmp/efface_journal.txt
check "journal files gone" "$(find "$ROOT/var/log/journal" -type f | wc -l)" "0"
contains "journal reported 2 files" /tmp/efface_journal.txt "removed 2 files"

### quiet
SNIP="$("$BIN" --root "$ROOT" quiet)"
check "quiet snippet has HISTFILE" "$(echo "$SNIP" | grep -c 'HISTFILE=/dev/null')" "1"
check "quiet snippet safe to eval in bash" "$(bash -c 'eval "$1"; echo ok' _ "$SNIP")" "ok"
"$BIN" --root "$ROOT" quiet --install > /dev/null
contains "quiet --install wrote drop-in" "$ROOT/etc/profile.d/00-shell-quiet.sh" "HISTFILE=/dev/null"
"$BIN" --root "$ROOT" quiet --remove > /dev/null
check "quiet --remove deleted drop-in" "$([ -e "$ROOT/etc/profile.d/00-shell-quiet.sh" ] && echo present || echo gone)" "gone"

### stomp
echo ref > "$ROOT/tmp/ref.txt"
echo a > "$ROOT/tmp/stomp_a.txt"
mkdir -p "$ROOT/tmp/stompdir"
echo b > "$ROOT/tmp/stompdir/b.txt"
touch -d "2020-01-02 03:04:05.123456789 UTC" "$ROOT/tmp/ref.txt" 2>/dev/null || python3 - "$ROOT/tmp/ref.txt" <<'PY'
import os, sys
t = 1577934245123456789
os.utime(sys.argv[1], ns=(t, t))
PY
"$BIN" --root "$ROOT" stomp --ref /tmp/ref.txt /tmp/stomp_a.txt > /dev/null
check "stomp --ref copies mtime ns" "$(stat -c %.9Y "$ROOT/tmp/ref.txt")" "$(stat -c %.9Y "$ROOT/tmp/stomp_a.txt")"
check "stomp --ref copies atime ns" "$(stat -c %.9X "$ROOT/tmp/ref.txt")" "$(stat -c %.9X "$ROOT/tmp/stomp_a.txt")"
"$BIN" --root "$ROOT" stomp --at '2021-06-07 08:09:10' --recursive /tmp/stompdir > /dev/null
check "stomp -r sets child mtime" "$(stat -c %y "$ROOT/tmp/stompdir/b.txt" | cut -c1-19)" "2021-06-07 08:09:10"
check "stomp -r sets dir mtime" "$(stat -c %y "$ROOT/tmp/stompdir" | cut -c1-19)" "2021-06-07 08:09:10"
AT_BEFORE="$(stat -c %.9X "$ROOT/tmp/stomp_a.txt")"
NOW="$(date +%s)"
"$BIN" --root "$ROOT" stomp --at '-2h' --mtime-only /tmp/stomp_a.txt > /dev/null
AFTER_MT="$(stat -c %Y "$ROOT/tmp/stomp_a.txt")"
AT_AFTER="$(stat -c %.9X "$ROOT/tmp/stomp_a.txt")"
AGE=$((NOW - AFTER_MT))
if [ "$AGE" -ge 7100 ] && [ "$AGE" -le 7300 ]; then ok "stomp --mtime-only sets mtime ~2h ago"; else bad "stomp --mtime-only age=$AGE"; fi
if [ "$AT_BEFORE" = "$AT_AFTER" ]; then ok "stomp --mtime-only leaves atime alone"; else bad "stomp --mtime-only touched atime"; fi
echo j > "$ROOT/tmp/stomp_jit.txt"
"$BIN" --root "$ROOT" stomp --at '2021-06-07 08:09:10' --jitter 30s /tmp/stomp_jit.txt > /dev/null
RBASE=$(date -d '2021-06-07 08:09:10' +%s)
JIT=$(stat -c %Y "$ROOT/tmp/stomp_jit.txt")
JDIFF=$((JIT - RBASE))
if [ "$JDIFF" -ge -31 ] && [ "$JDIFF" -le 31 ]; then ok "stomp --jitter stays within +/-30s"; else bad "stomp --jitter diff=$JDIFF"; fi

### verbose + unknown flag + help exit codes
"$BIN" --root "$ROOT" survey --user root --host '10.10.*' -v >/dev/null; check "verbose survey exits 0" "$?" "0"
"$BIN" nonsense >/dev/null 2>&1; check "unknown command exits nonzero" "$([ $? -ne 0 ] && echo y)" "y"
"$BIN" clean -h >/dev/null 2>&1; check "clean -h exits 0" "$?" "0"
"$BIN" --version | grep -q '^efface '; check "--version prints" "$?" "0"

echo
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
