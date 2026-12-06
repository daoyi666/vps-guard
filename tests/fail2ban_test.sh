#!/usr/bin/env bash
# shellcheck disable=SC2154 # Sourced by guard_test.sh.
reset_fixture
run apply fail2ban-enable --increment true --ban-factor 1.5 --ban-maxtime 604800 --apply >/dev/null
jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
grep -qx 'bantime.increment = true' "$jail"
grep -qx 'bantime.factor = 1.5' "$jail"
grep -qx 'bantime.maxtime = 604800' "$jail"
run apply ssh-port --port 2299 --apply >/dev/null
grep -qx 'bantime.factor = 1.5' "$jail"
run apply fail2ban-enable --increment false --apply >/dev/null
grep -qx 'bantime.increment = false' "$jail"
grep -qx 'bantime.factor = 1.5' "$jail"
grep -qx '\[other-jail\]' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/user.local"
ok 'Incremental ban settings belong only to the tool jail, survive SSH sync, and can be disabled'
reset_fixture
run apply fail2ban-enable --increment true --apply >/dev/null
grep -qx 'bantime.factor = 1' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
grep -qx 'bantime.maxtime = 604800' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
for opts in '--increment yes' '--ban-factor 0' '--ban-factor 101' '--ban-factor 1;id' '--ban-maxtime 0' '--ban-maxtime 99999999'; do
 reject plan fail2ban-enable $opts
done
reset_fixture
touch "$GUARD_TEST_ROOT/fixture/no-ban-database"
reject apply fail2ban-enable --increment true --apply
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Incremental bans use bounded defaults and reject invalid input or a disabled persistent database'
reset_fixture
printf '4\n9\ntrue\n2\n3600\nN\n0\n0\n' | run menu > "$work/increment-cancel"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
printf '4\n9\ntrue\n2\n3600\ny\n0\n0\n' | run menu > "$work/increment-apply"
grep -q '已生效' "$work/increment-apply"
grep -qx 'bantime.factor = 2' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
ok 'Incremental ban menu previews, cancels, and applies jail settings'
reset_fixture
run apply fail2ban-enable --apply >/dev/null
run apply fail2ban-disable --apply >/dev/null
grep -q '^MUTATE fail2ban-client reload --restart --if-exists server-guard-sshd$' "$GUARD_TEST_ROOT/fixture/log"
grep -q '^MUTATE fail2ban-client reload --if-exists server-guard-sshd$' "$GUARD_TEST_ROOT/fixture/log"
! grep -Eq '^MUTATE (fail2ban-client reload|systemctl reload-or-restart fail2ban)$' "$GUARD_TEST_ROOT/fixture/log"
ok 'Enabling and disabling SSH protection reloads only the tool jail on an active service'
reset_fixture
touch "$GUARD_TEST_ROOT/fixture/admin-masked"
reject apply fail2ban-enable --apply
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'An administrator Fail2ban mask rejects activation before writing configuration'
reset_fixture
run apply fail2ban-enable --apply >/dev/null
jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
sed -i 's/^findtime = .*/findtime = 10m/;s/^bantime = .*/bantime = 1h/;s/^enabled = .*/enabled = YES   ; keep enabled/' "$jail"
run apply ssh-port --port 2299 --apply >/dev/null
grep -qx 'enabled = true' "$jail"
grep -q 'fail2ban-client <reload> <--restart> <server-guard-sshd>' "$GUARD_TEST_ROOT/fixture/log"
printf '4\n3\n\n\n\ny\n0\n0\n' | run menu > "$work/preserve-time-policy"
grep -q '已生效' "$work/preserve-time-policy"
grep -qx 'findtime = 10m' "$jail"
grep -qx 'bantime = 1h' "$jail"
ok 'Boolean aliases and existing time expressions survive SSH sync and blank policy input'
reset_fixture
jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
cat > "$jail" <<'EOF'
[server-guard-sshd]
enabled = true
ignoreip =
    198.51.100.21
    2001:db8::21
port =
    22
action = administrator-custom[
    name=preserve-this]
maxretry =
    8
EOF
run apply fail2ban-enable --maxretry 6 --apply >/dev/null
grep -q '^ignoreip = .*198.51.100.21.*2001:db8::21' "$jail"
! grep -Eq '^    (198.51.100.21|2001:db8::21|22)$' "$jail"
grep -qx '    name=preserve-this]' "$jail"
grep -qx 'maxretry = 6' "$jail"
! grep -qx '    8' "$jail"
sed -i 's/^enabled = true$/enabled =\n    YES ; keep enabled/' "$jail"
run apply ssh-port --port 2299 --apply >/dev/null
grep -qx 'enabled = true' "$jail"
grep -q '^ignoreip = .*198.51.100.21.*2001:db8::21' "$jail"
ok 'Multiline whitelist and managed options are normalized while custom action continuations survive'
without_firewall() {
 local service
 for service in nftables netfilter-persistent iptables ip6tables ufw firewalld; do echo 0 > "$GUARD_TEST_ROOT/fixture/services/$service.active"; done
 : > "$GUARD_TEST_ROOT/fixture/v4"; : > "$GUARD_TEST_ROOT/fixture/v6"; : > "$GUARD_TEST_ROOT/fixture/nft"
}
for family in ubuntu rocky; do
 reset_fixture
 printf 'ID=%s\nVERSION_ID="%s"\n' "$family" "$([[ $family == ubuntu ]] && echo 24 || echo 9)" > "$GUARD_TEST_ROOT/etc/os-release"
 without_firewall
 before=$(sha256sum "$GUARD_TEST_ROOT/etc/iptables/rules.v4" "$GUARD_TEST_ROOT/etc/iptables/rules.v6")
 run apply fail2ban-enable --apply >/dev/null
 run apply fail2ban-disable --apply >/dev/null
 run apply fail2ban-enable --maxretry 4 --apply >/dev/null
 [[ $before == "$(sha256sum "$GUARD_TEST_ROOT/etc/iptables/rules.v4" "$GUARD_TEST_ROOT/etc/iptables/rules.v6")" ]]
 grep -qx 'maxretry = 4' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
 [[ $(cat "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/user.local") == $'[other-jail]\nenabled=true' ]]
 no_recovery
 ok "$family Fail2ban enables/disables repeatedly without a firewall or a pending workflow"
done
reset_fixture
run apply fail2ban-enable --apply >/dev/null
grep -qx 'banaction = nftables-multiport' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
ok 'Default Fail2ban action explicitly uses an available nft command'
reset_fixture
touch "$GUARD_TEST_ROOT/fixture/missing-nft"
run apply fail2ban-enable --apply >/dev/null
grep -qx 'banaction = iptables-multiport' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
run apply fail2ban-disable --apply >/dev/null
run apply fail2ban-enable --apply >/dev/null
grep -qx 'banaction = iptables-multiport' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
ok 'Missing nft falls back to available dual-stack iptables and persists the choice'
reset_fixture
touch "$GUARD_TEST_ROOT/fixture/missing-nft" "$GUARD_TEST_ROOT/fixture/missing-ip6tables"
reject apply fail2ban-enable --apply
grep -q 'No usable Fail2ban ban command' "$work/reject.log"
[[ ! -e $GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Missing ban executables refuses enabling before configuration or service writes'
for setting in 'banaction = administrator-custom' 'action = administrator-custom'; do
 reset_fixture
 printf '[server-guard-sshd]\nenabled = false\n%s\n' "$setting" > "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
 run apply fail2ban-enable --apply >/dev/null
 grep -Fxq "$setting" "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
 ! grep -Eq '^banaction = (nftables|iptables)-multiport$' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
done
ok 'Explicit administrator actions are preserved'
original_adapter=$GUARD_TEST_ADAPTER
export GUARD_TEST_ADAPTER=$HERE/fail2ban_install_adapter.sh
missing_fail2ban() {
 reset_fixture; without_firewall
 touch "$GUARD_TEST_ROOT/fixture/missing-fail2ban-client"
 echo 0 > "$GUARD_TEST_ROOT/fixture/services/fail2ban.active"
 echo 0 > "$GUARD_TEST_ROOT/fixture/services/fail2ban.enabled"
}
for family in ubuntu rocky; do
 missing_fail2ban
 printf 'ID=%s\nVERSION_ID="%s"\n' "$family" "$([[ $family == ubuntu ]] && echo 24 || echo 9)" > "$GUARD_TEST_ROOT/etc/os-release"
 run plan fail2ban-enable > "$work/plan"
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard && ! -f $GUARD_TEST_ROOT/fixture/install.log ]]
 reject apply fail2ban-enable
 printf '4\n2\nN\n0\n0\n' | run menu > "$work/cancel"
 [[ ! -f $GUARD_TEST_ROOT/fixture/install.log ]]
 printf '4\n2\ny\n0\n0\n' | run menu > "$work/install"
 grep -q '已生效' "$work/install"
 [[ ! -f $GUARD_TEST_ROOT/fixture/missing-fail2ban-client && ! -f $GUARD_TEST_ROOT/fixture/fail2ban-masked ]]
 [[ $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.active") == 1 && $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.enabled") == 1 ]]
 if [[ $family == ubuntu ]]; then grep -q 'apt-get <-y> <install> <fail2ban> <python3-systemd>' "$GUARD_TEST_ROOT/fixture/install.log"
 else grep -q 'dnf <-y> <install> <fail2ban-server> <python3-systemd>' "$GUARD_TEST_ROOT/fixture/install.log"; fi
 run apply fail2ban-enable --maxretry 8 --apply >/dev/null
 grep -qx 'maxretry = 8' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
 no_recovery
 ok "$family missing dependency is installed after Y, then applies without another confirmation"
done
for failure in package-fail package-partial-fail admin-masked; do
 missing_fail2ban; touch "$GUARD_TEST_ROOT/fixture/$failure"
 reject apply fail2ban-enable --apply
 [[ ! -f $GUARD_TEST_ROOT/fixture/fail2ban-masked && ! -f $GUARD_TEST_ROOT/var/lib/server-guard/pending ]]
 [[ $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.active") == 0 && $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.enabled") == 0 ]]
 if [[ $failure == admin-masked ]]; then [[ ! -f $GUARD_TEST_ROOT/fixture/install.log ]]; fi
done
ok 'Installation failures clean temporary masks without starting the daemon'
reset_fixture
echo 0 > "$GUARD_TEST_ROOT/fixture/services/fail2ban.active"
echo 0 > "$GUARD_TEST_ROOT/fixture/services/fail2ban.enabled"
touch "$GUARD_TEST_ROOT/fixture/fail2ban-jail-fail"
reject apply fail2ban-enable --apply
grep -q 'SSH jail did not start' "$work/reject.log"
[[ $(cat "$(backup_dir)/result") == failed ]]
[[ -f $GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local && $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.enabled") == 1 ]]
no_recovery
ok 'Jail readiness failure is reported and backed up without automatic rollback'
reset_fixture
run apply fail2ban-enable --apply >/dev/null
run apply fail2ban-whitelist --ip 198.51.100.0/24 --apply >/dev/null
run apply fail2ban-whitelist --ip 2001:db8::/32 --apply >/dev/null
jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
grep -q '198.51.100.0/24' "$jail"; grep -q '2001:db8::/32' "$jail"
for bad_cidr in 198.51.100.0/0 198.51.100.0/33 198.51.100.0/08 2001:db8::/129; do
 reject plan fail2ban-whitelist --ip "$bad_cidr"
done
reject plan fail2ban-whitelist-remove --ip 127.0.0.1/8
reject plan fail2ban-whitelist-remove --ip 2001:db8::20
run apply fail2ban-whitelist-remove --ip 198.51.100.0/24 --apply >/dev/null
! grep -q '198.51.100.0/24' "$jail"
grep -q '2001:db8::/32' "$jail"
printf '4\n3\n4\n10m\n2h\ny\n9\ny\n1.5\n7d\ny\n6\n1\ny\n10\n1\ny\n0\n0\n' | run menu > "$work/f2b-ux-menu"
grep -qx 'maxretry = 4' "$jail"
grep -qx 'findtime = 600' "$jail"
grep -qx 'bantime = 7200' "$jail"
grep -qx 'bantime.increment = true' "$jail"
grep -qx 'bantime.maxtime = 604800' "$jail"
grep -q 'fail2ban-client <set> <server-guard-sshd> <unbanip> <198.51.100.7>' "$GUARD_TEST_ROOT/fixture/log"
! grep -q '2001:db8::/32' "$jail"
ok 'CIDR whitelist add/remove, friendly menu durations, y/n increment toggle, and numbered unban/whitelist removal work'
reject plan fail2ban-whitelist --ip all
: > "$GUARD_TEST_ROOT/fixture/log"
run apply fail2ban-unban --ip all --apply > "$work/unban-all"
grep -q '已从本工具防护全部解封 IP 数：1' "$work/unban-all"
grep -q 'fail2ban-client <set> <server-guard-sshd> <unbanip> <198.51.100.7>' "$GUARD_TEST_ROOT/fixture/log"
! grep -q 'fail2ban-client <unban> <--all>' "$GUARD_TEST_ROOT/fixture/log"
printf '4\n6\nall\ny\n0\n0\n' | run menu > "$work/unban-all-menu"
grep -q '已从本工具防护全部解封' "$work/unban-all-menu"
ok 'fail2ban-unban --ip all unbans all IPs in server-guard-sshd only (CLI and menu)'
touch "$GUARD_TEST_ROOT/fixture/dual-stack-bans"
: > "$GUARD_TEST_ROOT/fixture/log"
run apply fail2ban-unban --ip all --apply > "$work/unban-dual"
grep -q '已从本工具防护全部解封 IP 数：2' "$work/unban-dual"
grep -q 'fail2ban-client <set> <server-guard-sshd> <unbanip> <2001:db8::7>' "$GUARD_TEST_ROOT/fixture/log"
: > "$GUARD_TEST_ROOT/fixture/log"
printf '4\n6\n2\ny\n0\n0\n' | run menu > "$work/unban-v6-number"
grep -q 'fail2ban-client <set> <server-guard-sshd> <unbanip> <2001:db8::7>' "$GUARD_TEST_ROOT/fixture/log"
ok 'Bulk and numbered unban preserve complete IPv6 addresses'
export GUARD_TEST_ADAPTER=$original_adapter
