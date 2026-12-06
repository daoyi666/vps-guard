#!/usr/bin/env bash
# Sourced by guard_test.sh. Keys are generated only in the isolated test root.
reset_ssh_fixture() {
 reset_fixture "${1:-ufw}"
 export GUARD_TEST_ADAPTER=$HERE/ssh_hardening_adapter.sh
 mkdir -p "$GUARD_TEST_ROOT/root/.ssh" "$GUARD_TEST_ROOT/etc/ssh/sshd_config.d"
 chmod 700 "$GUARD_TEST_ROOT/root" "$GUARD_TEST_ROOT/root/.ssh"
 ssh-keygen -q -t ed25519 -N '' -f "$GUARD_TEST_ROOT/fixture/hostkey"
 ssh-keygen -q -t ed25519 -N '' -f "$GUARD_TEST_ROOT/fixture/clientkey"
 cp "$GUARD_TEST_ROOT/fixture/clientkey.pub" "$GUARD_TEST_ROOT/root/.ssh/authorized_keys"
 chmod 600 "$GUARD_TEST_ROOT/root/.ssh/authorized_keys"
 printf 'Port 2222\nPort 2200\nPort 2022\nInclude /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\n' > "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
 fp=$(ssh-keygen -lf "$GUARD_TEST_ROOT/fixture/clientkey.pub" -E sha256 | awk '{print $2}')
 read -r ip cp _ _ <<< "$SSH_CONNECTION"
 printf 'Accepted publickey for root from %s port %s ssh2: ED25519 %s\n' "$ip" "$cp" "$fp" > "$GUARD_TEST_ROOT/fixture/login-record"
}
unchanged_reject() {
 local before after
 before=$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config")
 reject "$@"
 after=$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config")
 [[ $before == "$after" ]]
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
 ! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log" 2>/dev/null
}
reset_ssh_fixture
before=$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config")
run plan ssh-key-only > "$work/key-plan"
[[ $before == "$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config")" ]]
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
printf '3\n4\nN\n5\n\n0\n0\n' | run menu > "$work/ssh-menu"
grep -q '已取消' "$work/ssh-menu"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
metadata=$(stat -c '%u:%g:%a' "$GUARD_TEST_ROOT/etc/ssh/sshd_config")
key_hash=$(sha256sum "$GUARD_TEST_ROOT/root/.ssh/authorized_keys")
run apply ssh-key-only --apply > "$work/key-apply"
[[ $metadata == "$(stat -c '%u:%g:%a' "$GUARD_TEST_ROOT/etc/ssh/sshd_config")" ]]
[[ $key_hash == "$(sha256sum "$GUARD_TEST_ROOT/root/.ssh/authorized_keys")" ]]
[[ -z $(find "$GUARD_TEST_ROOT/etc/ssh" -name '.server-guard.*' -print) ]]
run apply ssh-key-only --apply > /dev/null
[[ $(grep -c '^AuthenticationMethods publickey$' "$GUARD_TEST_ROOT/etc/ssh/sshd_config") == 1 ]]
grep -qx 'PasswordAuthentication no' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
grep -qx 'KbdInteractiveAuthentication no' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
! grep -Eq 'MUTATE (iptables|ip6tables|nft|ufw|firewall-cmd)' "$GUARD_TEST_ROOT/fixture/log"
ok 'Key-only preview/cancel is read-only; apply is idempotent and does not change firewall or keys'
for failure in no-journal no-ancestry custom-start invalid-candidate; do
 reset_ssh_fixture
 touch "$GUARD_TEST_ROOT/fixture/$failure"
 unchanged_reject apply ssh-key-only --apply
done
reset_ssh_fixture
sed -i 's/Accepted publickey/Accepted password/' "$GUARD_TEST_ROOT/fixture/login-record"
unchanged_reject apply ssh-key-only --apply
reset_ssh_fixture
sed -i 's/port 45000/port 45001/' "$GUARD_TEST_ROOT/fixture/login-record"
unchanged_reject apply ssh-key-only --apply
ok 'Missing/stale journal, wrong process/connection, password login and startup overrides fail before writes'
reset_ssh_fixture
: > "$GUARD_TEST_ROOT/root/.ssh/authorized_keys"
unchanged_reject apply ssh-key-only --apply
reset_ssh_fixture
chmod 666 "$GUARD_TEST_ROOT/root/.ssh/authorized_keys"
unchanged_reject apply ssh-key-only --apply
reset_ssh_fixture
printf 'Match User root\n PasswordAuthentication yes\n' > "$GUARD_TEST_ROOT/etc/ssh/sshd_config.d/conditional.conf"
unchanged_reject apply ssh-key-only --apply
reset_ssh_fixture
printf 'Include /etc/ssh/sshd_config.d/cycle.conf\n' > "$GUARD_TEST_ROOT/etc/ssh/sshd_config.d/cycle.conf"
unchanged_reject apply ssh-key-only --apply
ok 'Missing authorized key, unsafe permissions, included Match and Include cycles fail closed'
reset_ssh_fixture
unchanged_reject apply ssh-close-port --port 2222 --apply
reset_ssh_fixture
printf 'Port 2200\n' > "$GUARD_TEST_ROOT/etc/ssh/sshd_config.d/old-port.conf"
unchanged_reject apply ssh-close-port --port 2200 --apply
reset_ssh_fixture
printf 'ListenAddress 0.0.0.0:2200\n' >> "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
unchanged_reject apply ssh-close-port --port 2200 --apply
ok 'Current port, included old Port and explicit ListenAddress cannot be silently removed'
for backend in ufw iptables nftables firewalld; do
 reset_ssh_fixture "$backend"
 run apply firewall-allow --port 8443 --apply >/dev/null
 run apply fail2ban-enable --apply >/dev/null
 : > "$GUARD_TEST_ROOT/fixture/log"
 run apply ssh-close-port --port 2200 --apply > "$work/close-$backend"
 if [[ $backend == ufw || $backend == iptables ]]; then
  awk '/^MUTATE (iptables-restore|ip6tables-restore)/ {restore=NR} /^MUTATE fail2ban-client reload --restart server-guard-sshd$/ {sync=NR} END {exit !(restore && sync>restore)}' "$GUARD_TEST_ROOT/fixture/log"
 fi
 ! grep -qx 'Port 2200' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
 grep -qx 'Port 2222' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
 ! grep '^port =' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local" | grep -qw 2200
 run ports > "$work/remaining-ports"
 grep -qx 'owned tcp 8443' "$work/remaining-ports"
 ! grep -qx 'protected-ssh tcp 2200' "$work/remaining-ports"
 no_recovery
done
ok 'All four backends close old SSH, retain current and business ports, synchronize Fail2ban and remove owned allowances'
reset_ssh_fixture
touch "$GUARD_TEST_ROOT/fixture/ssh-reload-fail"
reject apply ssh-key-only --apply
[[ $(cat "$(backup_dir)/result") == failed ]]
! grep -Eq 'MUTATE (iptables|ip6tables|nft|ufw|firewall-cmd)' "$GUARD_TEST_ROOT/fixture/log"
ok 'Reload failure is reported with a backup and never removes firewall allowances'
reset_ssh_fixture
run apply firewall-allow --port 8443 --apply >/dev/null
before=$(sha256sum "$GUARD_TEST_ROOT/fixture/v4" "$GUARD_TEST_ROOT/fixture/v6" "$GUARD_TEST_ROOT/etc/ufw/before.rules")
touch "$GUARD_TEST_ROOT/fixture/old-listener-stuck"
reject apply ssh-close-port --port 2200 --apply
[[ $(cat "$(backup_dir)/result") == failed ]]
[[ $before == "$(sha256sum "$GUARD_TEST_ROOT/fixture/v4" "$GUARD_TEST_ROOT/fixture/v6" "$GUARD_TEST_ROOT/etc/ufw/before.rules")" ]]
ok 'An old listener that survives reload prevents firewall cleanup and success reporting'
reset_ssh_fixture
run apply fail2ban-enable --maxretry 7 --findtime 900 --bantime 7200 --apply >/dev/null
printf '3\n3\n2299\ny\n0\n0\n' | run menu > "$work/ssh-flow-add"
original_connection=$SSH_CONNECTION
export SSH_CONNECTION='2001:db8::20 45001 2001:db8::1 2299'
printf 'Accepted publickey for root from 2001:db8::20 port 45001 ssh2: ED25519 %s\n' "$fp" > "$GUARD_TEST_ROOT/fixture/login-record"
printf '3\n4\ny\n5\n2222\ny\n0\n0\n' | run menu > "$work/ssh-flow-finish"
grep -qx 'PasswordAuthentication no' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
grep -qx 'Port 2299' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
! grep -qx 'Port 2222' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
for setting in 'maxretry = 7' 'findtime = 900' 'bantime = 7200'; do
 grep -qx "$setting" "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
done
! grep '^port =' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local" | grep -qw 2222
grep '^port =' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local" | grep -qw 2299
export SSH_CONNECTION=$original_connection
ok 'SSH submenu 3/4/5 completes a verified-session migration while retaining customized Fail2ban limits'
