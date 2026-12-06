#!/usr/bin/env python3
"""Isolated Fail2Ban lifecycle test; uses a private socket and file-only actions.

Run as root with TMPDIR on an isolated filesystem. Does not use system services,
the host Fail2Ban configuration/database, or any firewall commands.
"""
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time

assert os.geteuid() == 0, "Run in an isolated root Linux environment"
assert shutil.which("fail2ban-client"), "Install Fail2Ban in the test environment"
parent = Path(os.environ["TMPDIR"]).resolve(strict=True)
source = (Path(__file__).resolve().parent.parent / "server-guard.sh").read_text()
names = ("fail2ban_value", "fail2ban_default_action", "fail2ban_update", "fail2ban_ready", "fail2ban_sync_ssh", "mutate")
functions = []
for name in names:
    match = re.search(r"^" + name + r"\(\) \{\n.*?^\}", source, re.M | re.S)
    assert match, name
    functions.append(match.group())

with tempfile.TemporaryDirectory(prefix="guard-f2b-live-", dir=parent) as temp:
    root = Path(temp)
    config = root / "etc/fail2ban"
    for directory in (config / "jail.d", config / "filter.d", config / "action.d", root / "transaction"):
        directory.mkdir(parents=True)
    (root / "input.log").touch()
    (config / "fail2ban.conf").write_text(
        f"[Definition]\nloglevel = INFO\nlogtarget = {root}/daemon.log\ndbfile = {root}/bans.sqlite3\n"
    )
    (config / "filter.d/sshd.conf").write_text(
        "[Definition]\nfailregex = ^NO_MATCH <HOST>$\njournalmatch = _SYSTEMD_UNIT=guard-no-such-service.service\n"
    )
    (config / "action.d/record.conf").write_text(
        f"[Definition]\nactionstart = echo 'start <name> port=<port>' >> {root}/actions.log\n"
        f"actionstop = echo 'stop <name>' >> {root}/actions.log\n"
        f"actionban = echo 'ban <name> <ip> port=<port>' >> {root}/actions.log\n"
        f"actionunban = echo 'unban <name> <ip>' >> {root}/actions.log\n"
        "[Init]\nname = default\nport = 22\n"
    )
    (config / "jail.conf").write_text(
        f"[DEFAULT]\nbackend = polling\nfilter = sshd\nlogpath = {root}/input.log\n"
        "usedns = no\nfindtime = 600\nbantime = 3600\nmaxretry = 9\n"
        "action = record[name=%(__name__)s, port=\"%(port)s\"]\nport = 22\n"
    )
    other = config / "jail.d/other.local"
    other.write_text("[other]\nenabled = true\nmaxretry = 9\n")
    (config / "jail.d/server-guard.local").write_text(
        '[server-guard-sshd]\nenabled = false ; initially off\nignoreip = 203.0.113.21 ; first address\n    2001:db8::21\n'
        'action = record[name=%(__name__)s, port="%(port)s"]\n'
    )
    client = ["fail2ban-client", "-c", str(config), "-s", str(root / "socket"), "-p", str(root / "pid")]

    def call(*args, check=True):
        return subprocess.run(client + list(args), text=True, capture_output=True, timeout=25, check=check)

    wrapper = root / "operation.sh"
    wrapper.write_text("\n".join(functions) + r'''
set -euo pipefail
ROOT=$1; ACTION=$2; TX=$ROOT/transaction; CLIENT=192.0.2.100
PORTS=(2222 2299); F2B_MAXRETRY=5; F2B_FINDTIME=600; F2B_BANTIME=3600
has() { command -v "$1" >/dev/null; }
die() { echo "$*" >&2; exit 1; }
say() { echo "$1"; }
backend_change() { :; }
os() {
 local cmd=$1; shift
 case $cmd in
  fail2ban-client) command fail2ban-client -c "$ROOT/etc/fail2ban" -s "$ROOT/socket" -p "$ROOT/pid" "$@";;
  systemctl)
   case "$*" in 'enable fail2ban'|'is-active --quiet fail2ban') :;; *) echo "Unexpected service operation: $*" >&2; return 1;; esac;;
  *) echo "Unexpected command: $cmd $*" >&2; return 1;;
 esac
}
case $ACTION in
 sync) PORTS=(2299); fail2ban_sync_ssh;;
 increment) ACTION=fail2ban-enable; F2B_BANTIME=2; F2B_INCREMENT=true; F2B_FACTOR=1; F2B_MAXTIME=8; mutate;;
 *) mutate;;
esac
''')

    def operation(action):
        subprocess.run(["bash", str(wrapper), str(root), action], check=True, timeout=40, capture_output=True, text=True)

    def wait_for_ban(jail, address, action_count=1):
        # Ban actions and database restoration run asynchronously after a client
        # command returns. Require the actual action, not only the queued ticket.
        for _ in range(50):
            actions = root / "actions.log"
            if (address in call("get", jail, "banip").stdout and actions.exists()
                    and sum(line.startswith(f"ban {jail} {address} ")
                            for line in actions.read_text().splitlines()) >= action_count):
                return
            time.sleep(.1)
        raise AssertionError(f"Ban did not become active: {jail} {address}")

    try:
        call("start")
        call("set", "other", "banip", "198.51.100.9")
        wait_for_ban("other", "198.51.100.9")
        # A global reload would apply this unrelated pending change.
        other.write_text("[other]\nenabled = false\nmaxretry = 1\n")
        operation("fail2ban-enable")  # Previously absent jail must start, too.
        call("status", "server-guard-sshd")
        ignored = call("get", "server-guard-sshd", "ignoreip").stdout
        assert "203.0.113.21" in ignored and "2001:db8::21" in ignored
        call("set", "server-guard-sshd", "banip", "198.51.100.10")
        wait_for_ban("server-guard-sshd", "198.51.100.10")
        operation("fail2ban-enable")  # Rebuild the action and restore its ban.
        wait_for_ban("server-guard-sshd", "198.51.100.10", 2)
        owned = config / "jail.d/server-guard.local"
        owned.write_text(owned.read_text().replace("enabled = true", "enabled =\n    YES ; retain"))
        operation("sync")
        wait_for_ban("server-guard-sshd", "198.51.100.10", 3)
        assert "ban server-guard-sshd 198.51.100.10 port=2299\n" in (root / "actions.log").read_text()
        operation("increment")
        observed = []
        for iteration in range(4):
            call("set", "server-guard-sshd", "banip", "198.51.100.30")
            wait_for_ban("server-guard-sshd", "198.51.100.30", iteration + 1)
            for _ in range(50):
                with sqlite3.connect(root / "bans.sqlite3") as db:
                    record = db.execute("SELECT bantime, bancount FROM bips WHERE ip=? AND jail=?",
                                        ("198.51.100.30", "server-guard-sshd")).fetchone()
                if record and record[1] >= iteration + 1:
                    observed.append(record[0])
                    break
                time.sleep(.1)
            else:
                raise AssertionError("Incremental ban was not saved")
            if iteration < 3:
                # Administrative unban intentionally clears ban history. Let
                # each ban expire so a genuine repeated ban retains its count.
                for _ in range(120):
                    if "198.51.100.30" not in call("get", "server-guard-sshd", "banip").stdout:
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError("Short test ban did not expire")
        assert observed == [2, 4, 8, 8], observed
        print("PASS: real Fail2Ban grows repeat bans 2/4/8/8 seconds and respects the configured cap")
        operation("fail2ban-disable")
        assert call("status", "server-guard-sshd", check=False).returncode != 0
        operation("fail2ban-disable")  # Already stopped is harmless.
        assert call("get", "other", "maxretry").stdout.strip() == "9"
        assert "198.51.100.9" in call("get", "other", "banip").stdout
        actions = (root / "actions.log").read_text()
        assert "stop other" not in actions
        assert "port=2222,2299" in actions
        print("PASS: real Fail2Ban targeted enable/re-enable/SSH sync/disable preserves another jail and restores owned bans")
    except Exception:
        for name in ("daemon.log", "actions.log"):
            if (root / name).exists():
                print((root / name).read_text())
        raise
    finally:
        # Only the private daemon is stopped, never the host service.
        call("stop", check=False)
        for _ in range(50):
            if not (root / "socket").exists():
                break
            time.sleep(.1)
