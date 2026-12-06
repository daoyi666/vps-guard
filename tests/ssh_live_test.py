#!/usr/bin/env python3
"""Root-only Linux loopback smoke test; never changes host SSH/firewall files.

Uses the production candidate builder, real OpenSSH and disposable keys. Run
with TMPDIR pointing to an isolated directory. No external port is exposed.
"""
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time


def run(args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs)


assert os.geteuid() == 0, "Run in an isolated root Linux test environment"
parent = Path(os.environ["TMPDIR"]).resolve(strict=True)
source = (Path(__file__).resolve().parent.parent / "server-guard.sh").read_text()
builder = re.search(r"^ssh_harden_candidate\(\) \{\n.*?^\}", source, re.M | re.S)
assert builder, "Production candidate builder not found"
with tempfile.TemporaryDirectory(prefix="guard-live-", dir=parent) as directory:
    root = Path(directory)
    config = root / "etc/ssh/sshd_config"
    config.parent.mkdir(parents=True)
    (root / "builder.sh").write_text(builder.group() + "\n")
    for name in ("host", "client", "imported"):
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root / name)])
    sockets = [socket.socket(), socket.socket()]
    for sock in sockets:
        sock.bind(("127.0.0.1", 0))
    old, new = [sock.getsockname()[1] for sock in sockets]
    for sock in sockets:
        sock.close()
    config.write_text(
        f"Port {old}\nPort {new}\nListenAddress 127.0.0.1\n"
        f"HostKey {root / 'host'}\nPidFile {root / 'sshd.pid'}\n"
        f"AuthorizedKeysFile {root / 'client.pub'}\n"
        "PermitRootLogin yes\nUsePAM no\nPasswordAuthentication yes\n"
        "KbdInteractiveAuthentication no\nLogLevel VERBOSE\n"
    )
    pub = (root / "host.pub").read_text().strip()
    known = root / "known_hosts"
    known.write_text(f"[127.0.0.1]:{old} {pub}\n[127.0.0.1]:{new} {pub}\n")
    base = ["ssh", "-F", "/dev/null", "-o", "ConnectTimeout=3", "-o", "ConnectionAttempts=1",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
            "-i", str(root / "client")]

    def login(port, command="printf connected"):
        return run(base + ["-o", "BatchMode=yes", "-p", str(port), "root@127.0.0.1", command], timeout=10)

    def methods():
        result = subprocess.run(base + ["-vv", "-o", "PubkeyAuthentication=no", "-o",
            "KbdInteractiveAuthentication=no", "-o", "NumberOfPasswordPrompts=0", "-o",
            "PreferredAuthentications=password", "-p", str(new), "root@127.0.0.1", "true"],
            text=True, capture_output=True, timeout=10)
        assert result.returncode != 0
        return re.findall(r"Authentications that can continue: ([^\r\n]+)", result.stderr)

    def candidate(action):
        result = run(["bash", "-c", 'set -euo pipefail; source "$1"; ACTION=$2; ROOT=$3; '
                      'PORTS=("$4"); ssh_harden_candidate', "test", str(root / "builder.sh"),
                      action, str(root), str(new)])
        target = root / "candidate"
        target.write_text(result.stdout)
        run(["/usr/sbin/sshd", "-t", "-f", str(target)])
        config.write_text(result.stdout)

    run(["/usr/sbin/sshd", "-t", "-f", str(config)])
    daemon = subprocess.Popen(["/usr/sbin/sshd", "-D", "-f", str(config), "-E", str(root / "sshd.log")])
    existing = None
    try:
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", new), timeout=0.2):
                    break
            except OSError:
                assert daemon.poll() is None, "Test daemon exited"
                time.sleep(0.1)
        assert login(old).stdout == "connected"
        installer = re.search(r"^key_install\(\) \(\n.*?^\)", source, re.M | re.S)
        assert installer, "Production public key installer not found"
        (root / "validated").write_text((root / "imported.pub").read_text())
        (root / "import.sh").write_text(installer.group() + r'''
set -euo pipefail
KEY_WORK=$1; KEY_DIR=$1; KEY_TARGET=$1/client.pub
KEY_UID=0; KEY_GID=0
os() { command "$@"; }
say() { :; }
ui_printf() { :; }
se_mode() { SE_MODE=Disabled; }
key_install
''')
        run(["bash", str(root / "import.sh"), str(root)])
        imported = base.copy()
        imported[imported.index("-i") + 1] = str(root / "imported")
        assert run(imported + ["-o", "BatchMode=yes", "-p", str(old),
                              "root@127.0.0.1", "printf imported"]).stdout == "imported"
        assert login(old).stdout == "connected"
        print("PASS: real OpenSSH accepts an imported key immediately and retains the original authorization", flush=True)
        assert any("password" in item for item in methods()), "Baseline must offer password"
        candidate("ssh-key-only")
        daemon.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        assert login(new).stdout == "connected"
        offered = methods()
        assert offered and set(offered) == {"publickey"}, offered
        print("PASS: real OpenSSH permits the key and advertises only publickey after reload", flush=True)
        existing = subprocess.Popen(base + ["-o", "BatchMode=yes", "-p", str(old),
            "root@127.0.0.1", "printf ready; sleep 3; printf survived"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert existing.stdout.read(5) == "ready"
        candidate("ssh-close-port")
        daemon.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        assert login(new).stdout == "connected"
        try:
            with socket.create_connection(("127.0.0.1", old), timeout=1):
                raise AssertionError("Old port is still listening")
        except (ConnectionRefusedError, TimeoutError):
            pass
        out, err = existing.communicate(timeout=10)
        assert existing.returncode == 0 and out == "survived", err
        print("PASS: old loopback port closes, new key login works, existing old-port session survives", flush=True)
    finally:
        if existing is not None and existing.poll() is None:
            existing.terminate()
            existing.wait(timeout=10)
        if daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=10)
