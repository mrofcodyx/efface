#!/usr/bin/env python3
"""Build a fake filesystem tree full of forensic traces for integration tests."""
import os, struct, sys, time, hmac, hashlib, base64

root = sys.argv[1]
now = int(time.time())

# OpenSSH hashed known_hosts entry: |1|base64(salt)|base64(hmac-sha1(salt, host))
_H_SALT = b'0123456789abcdef'
_H_MAC = hmac.new(_H_SALT, b'hashed.example', hashlib.sha1).digest()
HASHED_OPS = (b'|1|' + base64.b64encode(_H_SALT) + b'|' + base64.b64encode(_H_MAC))

def put(path, data, mode=0o644):
    p = os.path.join(root, path.lstrip('/'))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f:
        f.write(data)
    os.chmod(p, mode)

def utmp(typ, pid, line, user, host, sec):
    b = bytearray(384)
    struct.pack_into('<h', b, 0, typ)
    struct.pack_into('<i', b, 4, pid)
    b[8:8 + len(line)] = line.encode()
    b[44:44 + len(user)] = user.encode()
    b[76:76 + len(host)] = host.encode()
    struct.pack_into('<i', b, 336, 1)
    struct.pack_into('<I', b, 340, sec)
    return bytes(b)

def lastlog(sec, line, host):
    b = bytearray(292)
    struct.pack_into('<I', b, 0, sec)
    b[4:4 + len(line)] = line.encode()
    b[36:36 + len(host)] = host.encode()
    return bytes(b)

put('/etc/passwd', (
    "root:x:0:0:root:/root:/bin/bash\n"
    "bob:x:1000:1000::/home/bob:/bin/bash\n"
    "alice:x:1001:1001::/home/alice:/bin/zsh\n"
).encode())
put('/etc/group', b"root:x:0:\nbob:x:1000:\nalice:x:1001:\n")
put('/etc/hostname', b"box\n")
os.makedirs(os.path.join(root, 'etc/profile.d'), exist_ok=True)
os.makedirs(os.path.join(root, 'etc/sudoers.d'), exist_ok=True)

wtmp = [
    utmp(2, 1, "~", "reboot", "6.1.0-31-amd64", now - 3 * 3600),
    utmp(7, 100, "pts/0", "root", "10.10.1.5", now - 60),
    utmp(7, 101, "pts/1", "alice", "10.10.1.5", now - 120),
    utmp(7, 102, "pts/2", "root", "192.168.1.9", now - 180),
    utmp(8, 100, "pts/0", "root", "10.10.1.5", now - 240),
]
put('/var/log/wtmp', b"".join(wtmp))
put('/var/log/btmp', b"".join([
    utmp(6, 200, "ssh:notty", "bob", "10.10.1.5", now - 300),
    utmp(6, 201, "ssh:notty", "bob", "10.10.1.6", now - 320),
    utmp(6, 202, "ssh:notty", "root", "10.10.9.9", now - 340),
]))
put('/run/utmp', b"".join([
    utmp(7, 300, "pts/0", "root", "10.10.1.5", now - 10),
    utmp(7, 301, "pts/1", "alice", "10.10.1.5", now - 20),
]))

ll = bytearray(292 * 1001)
for uid, sec, host in ((0, now - 3600, "10.10.1.5"), (1000, now - 7200, "10.10.2.9")):
    ll[uid * 292:(uid + 1) * 292] = lastlog(sec, "pts/%d" % uid, host)
put('/var/log/lastlog', bytes(ll))

auth = (
    "Dec 19 10:00:01 box sshd[1]: Accepted password for root from 10.10.1.5 port 2222 ssh2\n"
    "Dec 19 10:00:05 box sshd[2]: Accepted password for bob from 10.10.2.9 port 2222 ssh2\n"
    "Dec 19 10:00:09 box sshd[3]: Failed password for root from 10.10.1.5 port 2222 ssh2\n"
    "2026-12-19T10:05:00+00:00 box sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/ls\n"
    "2026-12-19T10:06:00+00:00 box sudo: bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/id\n"
)
put('/var/log/auth.log', auth.encode(), 0o640)
put('/var/log/audit/audit.log', (
    'type=USER_LOGIN msg=audit(1700000001.000:100): pid=1 uid=0 auid=0 tty=ssh rport=2222 '
    'addr=10.10.1.5 acct="root" exe="/usr/sbin/sshd"\n'
    'type=USER_LOGIN msg=audit(1700000002.000:101): pid=1 uid=0 auid=1000 tty=ssh rport=2222 '
    'addr=10.10.2.9 acct="bob" exe="/usr/sbin/sshd"\n'
).encode())
# non-default log reached through --extra-log with a glob
put('/var/log/extra_svc.log', (
    "Dec 19 10:00:01 box svc[9]: login ok for root from 10.10.1.5\n"
    "Dec 19 10:00:02 box svc[9]: login ok for bob from 10.10.2.9\n"
    "Dec 19 10:00:03 box svc[9]: healthcheck ok\n"
).encode(), 0o600)

put('/root/.bash_history', b"id\nuname -a\nnmap -sV 10.10.1.5\n")
put('/root/.python_history', b"import os\n")
put('/home/bob/.bash_history', b"ls -la\n")
put('/home/alice/.zsh_history', b": 1700000000:0;whoami\n")

put('/root/.ssh/known_hosts', (
    b"# operator notes\n"
    b"10.10.1.5 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n"
    b"other.example ssh-ed25519 AAAA\n"
    + HASHED_OPS + b" ssh-ed25519 AAAA\n"
))
put('/home/bob/.ssh/known_hosts', b"10.10.2.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n")

put('/tmp/koth_dump.bin', b"A" * 2048)
put('/tmp/keepme.txt', b"keep\n")
put('/tmp/fresh_old.dat', b"old\n")
put('/var/tmp/efface_test_old', b"old\n")
put('/dev/shm/payload_xyz', b"B" * 512)
put('/tmp/wipe_me/one.txt', b"1\n")
put('/tmp/wipe_me/sub/two.txt', b"2\n")

for f in ('/tmp/fresh_old.dat', '/var/tmp/efface_test_old'):
    p = os.path.join(root, f.lstrip('/'))
    old = now - 7200
    os.utime(p, (old, old))

put('/var/log/journal/abc123/system.journal', b"fakejournal" * 100)
put('/var/log/journal/abc123/user-1000.journal', b"fakejournal" * 50)
print("fixture ok:", root)
