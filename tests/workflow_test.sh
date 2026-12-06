#!/usr/bin/env bash
# Sourced by guard_test.sh: lifecycle and SSH/Fail2ban integration contracts.
reset_fixture iptables
for family in v4 v6; do
 awk '/^-A INPUT / && !added++ {print ":f2b-existing - [0:0]"; print "-A INPUT -p tcp -m multiport --dports 2222 -j f2b-existing"; print "-A f2b-existing -s 192.0.2.9 -j DROP"; print "-A f2b-existing -j RETURN"} {print}' "$GUARD_TEST_ROOT/fixture/$family" > "$work/ban-runtime"
 cp "$work/ban-runtime" "$GUARD_TEST_ROOT/fixture/$family"
done
for action in firewall-restart firewall-disable firewall-start; do
 run apply "$action" --apply >/dev/null
 for family in v4 v6; do
  grep -qx -- '-A f2b-existing -s 192.0.2.9 -j DROP' "$GUARD_TEST_ROOT/fixture/$family"
  grep -qx -- '-A INPUT -p tcp -m multiport --dports 2222 -j f2b-existing' "$GUARD_TEST_ROOT/fixture/$family"
  ! grep -q 'f2b-existing' "$GUARD_TEST_ROOT/etc/iptables/rules.$family"
 done
done
ok 'iptables reload/stop/start preserves live dual-stack bans without persisting dynamic bans'
rm "$GUARD_TEST_ROOT/etc/iptables/rules.v4" "$GUARD_TEST_ROOT/etc/iptables/rules.v6"
run apply firewall-restart --apply >/dev/null
for family in v4 v6; do
 grep -qx -- '-A f2b-existing -s 192.0.2.9 -j DROP' "$GUARD_TEST_ROOT/fixture/$family"
 ! grep -q 'f2b-existing' "$GUARD_TEST_ROOT/etc/iptables/rules.$family"
done
ok 'Missing iptables persistent files are rebuilt without freezing dynamic bans into boot rules'
rm "$GUARD_TEST_ROOT/etc/iptables/rules.v4" "$GUARD_TEST_ROOT/etc/iptables/rules.v6"
run apply firewall-allow --port 8443 --apply >/dev/null
for family in v4 v6; do
 grep -qx -- '-A f2b-existing -s 192.0.2.9 -j DROP' "$GUARD_TEST_ROOT/fixture/$family"
 ! grep -q 'f2b-existing' "$GUARD_TEST_ROOT/etc/iptables/rules.$family"
done
ok 'Ordinary iptables port changes also avoid persisting runtime bans when saved files are absent'
for backend in iptables ufw; do
 reset_fixture "$backend"
 for family in v4 v6; do
  awk '/^-A / && !added++ {print ":f2b-existing - [0:0]"; print "-A INPUT -p tcp --dport 2222 -j f2b-existing"; print "-A f2b-existing -s 192.0.2.9 -j DROP"; print "-A f2b-existing -j RETURN"} {print}' "$GUARD_TEST_ROOT/fixture/$family" > "$work/live-ban"
  cp "$work/live-ban" "$GUARD_TEST_ROOT/fixture/$family"
 done
 run apply firewall-clear --scope all --apply >/dev/null
 for family in v4 v6; do
  grep -qx -- '-A f2b-existing -s 192.0.2.9 -j DROP' "$GUARD_TEST_ROOT/fixture/$family"
  if [[ $backend == ufw ]]; then
   awk '/^-A INPUT .* -j f2b-existing$/ {ban=NR} /^-A INPUT -j ufw6?-before-input$/ {hook=NR} /^-A ufw6?-before-input -j SG_INPUT$/ {inside=1} END {exit !(ban && hook>ban && inside)}' "$GUARD_TEST_ROOT/fixture/$family"
  else
   awk '/^-A INPUT .* -j f2b-existing$/ {ban=NR} /^-A INPUT -j SG_INPUT$/ {allow=NR} END {exit !(ban && allow>ban)}' "$GUARD_TEST_ROOT/fixture/$family"
  fi
 done
 ! grep -q 'f2b-existing' "$(persistent_file "$backend")"
 ok "$backend clear-all retains independent bans before SSH allowances without persisting bans"
done
reset_fixture firewalld
run apply firewall-allow --port 8443 --apply >/dev/null
: > "$GUARD_TEST_ROOT/fixture/log"
run apply firewall-clear --apply >/dev/null
! grep -Eq -- '--remove-port=(2022|2200|2222)/tcp' "$GUARD_TEST_ROOT/fixture/log"
! grep -q '8443/tcp' "$GUARD_TEST_ROOT/fixture/fw-ports"
grep -qx 'runtime public 2222' "$GUARD_TEST_ROOT/var/lib/server-guard/firewalld.owned"
grep -qx 'permanent public 2222' "$GUARD_TEST_ROOT/var/lib/server-guard/firewalld.owned"
ok 'Clearing owned firewalld ports never removes protected SSH allowances or their ownership'
reset_fixture nftables
touch "$GUARD_TEST_ROOT/fixture/foreign-nft"
printf 'table inet f2b-table {\n set banned { type ipv4_addr; elements = { 192.0.2.9 }; }\n}\n' > "$GUARD_TEST_ROOT/fixture/f2b-nft"
saved_bans=$(sha256sum "$GUARD_TEST_ROOT/fixture/f2b-nft")
for action in firewall-restart firewall-disable firewall-start; do
 run apply "$action" --apply >/dev/null
 [[ -f $GUARD_TEST_ROOT/fixture/foreign-nft && $saved_bans == "$(sha256sum "$GUARD_TEST_ROOT/fixture/f2b-nft")" ]]
done
ok 'nftables lifecycle restores the independent Fail2ban table after service-level flush'
touch "$GUARD_TEST_ROOT/fixture/lifecycle-fail-after-stop"
reject apply firewall-disable --apply
[[ -f $GUARD_TEST_ROOT/fixture/foreign-nft && $saved_bans == "$(sha256sum "$GUARD_TEST_ROOT/fixture/f2b-nft")" ]]
grep -q ' failed - firewall-disable$' "$GUARD_TEST_ROOT/var/lib/server-guard/audit.log"
[[ ! -f $GUARD_TEST_ROOT/var/lib/server-guard/latest && ! -e $GUARD_TEST_ROOT/var/lib/server-guard/.runtime-op ]]
ok 'nftables failure after service stop still restores independent bans and logs runtime failure without creating backups'
reset_fixture firewalld
echo 2222 > "$GUARD_TEST_ROOT/fixture/require-reload-port"
touch "$GUARD_TEST_ROOT/fixture/fail2ban-partof"
run apply firewall-restart --apply >/dev/null
grep -q 'MUTATE firewall-cmd --reload' "$GUARD_TEST_ROOT/fixture/log"
! grep -Eq 'MUTATE systemctl (stop|restart) (firewalld|ssh|sshd|fail2ban)( |$)|--complete-reload' "$GUARD_TEST_ROOT/fixture/log"
[[ $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.active") == 1 ]]
grep -qw '2222/tcp' "$GUARD_TEST_ROOT/fixture/fw-ports"
ok 'firewalld reload prepares persistent SSH access without restarting SSH, firewalld or Fail2ban'
reset_fixture firewalld
echo '%%REJECT%%' > "$GUARD_TEST_ROOT/fixture/fw-target"
echo REJECT > "$GUARD_TEST_ROOT/etc/firewalld/fixture-target"
touch "$GUARD_TEST_ROOT/fixture/masquerade" "$GUARD_TEST_ROOT/fixture/fail2ban-partof"
run apply firewall-restart --apply >/dev/null
run apply firewall-disable --apply >/dev/null
[[ $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.active") == 1 ]]
grep -q 'MUTATE systemctl start fail2ban' "$GUARD_TEST_ROOT/fixture/log"
run apply firewall-start --apply >/dev/null
ok 'firewalld default reject/NAT settings work and PartOf-stopped Fail2ban is restarted'
touch "$GUARD_TEST_ROOT/fixture/lifecycle-fail-after-stop"
reject apply firewall-disable --apply
[[ $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.active") == 1 ]]
grep -q ' failed - firewall-disable$' "$GUARD_TEST_ROOT/var/lib/server-guard/audit.log"
ok 'firewalld partial stop failure restores the previously active Fail2ban service'
for unsupported in no-ban-database firewalld-ban-action; do
 reset_fixture firewalld
 touch "$GUARD_TEST_ROOT/fixture/$unsupported"
 reject apply firewall-disable --apply
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
done
ok 'firewalld stop refuses nonpersistent or firewall-dependent Fail2ban actions before writes'
for backend in ufw firewalld iptables nftables; do
 reset_fixture "$backend"
 run apply firewall-allow --port 8443 --apply >/dev/null
 saved=$(sha256sum "$(persistent_file "$backend")")
 run plan firewall-disable > "$work/stop-plan"
 [[ $saved == "$(sha256sum "$(persistent_file "$backend")")" ]]
 run apply firewall-disable --apply >/dev/null
 [[ $saved == "$(sha256sum "$(persistent_file "$backend")")" ]]
 [[ $(cat "$GUARD_TEST_ROOT/var/lib/server-guard/firewall.backend") == "$backend" ]]
 run apply firewall-start --apply >/dev/null
 run ports > "$work/restarted-ports"
 grep -qx 'owned tcp 8443' "$work/restarted-ports"
 run apply firewall-restart --apply >/dev/null
 run ports > "$work/reloaded-ports"
 grep -qx 'owned tcp 8443' "$work/reloaded-ports"
 [[ $(find "$GUARD_TEST_ROOT/var/lib/server-guard/transactions" -mindepth 1 -maxdepth 1 -type d | wc -l) == 1 ]]
 grep -q ' applied - firewall-restart$' "$GUARD_TEST_ROOT/var/lib/server-guard/audit.log"
 no_recovery
 ok "$backend stop retains saved ports; start/reload restores them without creating extra backups"
done
reset_fixture ufw
run apply firewall-allow --port 8443 --apply >/dev/null
touch "$GUARD_TEST_ROOT/fixture/firewall-masked"
reject apply firewall-start --apply
reject apply firewall-restart --apply
run apply firewall-disable --apply >/dev/null
ok 'Administrative masks prevent start/reload; stopping retains configuration'
for backend in ufw firewalld nftables iptables; do
 reset_fixture "$backend"
 touch "$GUARD_TEST_ROOT/fixture/foreign-nft"
 run apply fail2ban-enable --maxretry 4 --findtime 900 --bantime 7200 --apply >/dev/null
 run apply firewall-allow --port 8443 --apply >/dev/null
 run apply ssh-port --port 2299 --apply >/dev/null
 jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
 grep -qx 'port = 2022,2200,2222,2299' "$jail"
 grep -qx 'maxretry = 4' "$jail"
 grep -qx 'findtime = 900' "$jail"
 grep -qx 'bantime = 7200' "$jail"
 grep -q 'fail2ban-client <reload> <--restart> <server-guard-sshd>' "$GUARD_TEST_ROOT/fixture/log"
 [[ -f $GUARD_TEST_ROOT/fixture/foreign-nft ]]
 ! grep -q '^flush ruleset$' "$(backup_dir)"/nft.apply 2>/dev/null
 ok "$backend port management and SSH synchronization coexist with the separate Fail2ban nft table"
done
reset_fixture ufw
touch "$GUARD_TEST_ROOT/fixture/unknown-nft"
reject apply firewall-allow --port 8443 --apply
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Unrecognized extra nft tables remain rejected before writes'
for failure in port-occupied new-sshd-invalid; do
 reset_fixture ufw
 touch "$GUARD_TEST_ROOT/fixture/$failure"
 before=$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config" "$GUARD_TEST_ROOT/fixture/v4")
 reject apply ssh-port --port 2299 --apply
 [[ $before == "$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config" "$GUARD_TEST_ROOT/fixture/v4")" ]]
done
reset_fixture ufw
touch "$GUARD_TEST_ROOT/fixture/ssh-listener-missing"
reject apply ssh-port --port 2299 --apply
grep -q 'SSH新端口未监听' "$work/reject.log"
[[ $(cat "$(backup_dir)/result") == failed ]]
ok 'Occupied ports and invalid candidates reject early; missing SSH listeners cannot report success'
reset_fixture ufw
touch "$GUARD_TEST_ROOT/fixture/socket" "$GUARD_TEST_ROOT/fixture/socket-runtime"
run plan ssh-port --port 2299 > "$work/socket-plan"
grep -q 'ssh.socket' "$work/socket-plan"
[[ -f $GUARD_TEST_ROOT/fixture/socket ]]
run apply ssh-port --port 2299 --apply >/dev/null
[[ ! -f $GUARD_TEST_ROOT/fixture/socket ]]
[[ ! -f $GUARD_TEST_ROOT/fixture/socket-runtime ]]
grep -q 'systemctl <disable> <--now> <ssh.socket>' "$GUARD_TEST_ROOT/fixture/log"
grep -q 'systemctl <disable> <--runtime> <--now> <ssh.socket>' "$GUARD_TEST_ROOT/fixture/log"
grep -q 'systemctl <restart> <ssh.service>' "$GUARD_TEST_ROOT/fixture/log"
for fault in ssh-kill-group ssh-send-hup ssh-service-masked; do
 reset_fixture ufw
 touch "$GUARD_TEST_ROOT/fixture/socket" "$GUARD_TEST_ROOT/fixture/$fault"
 reject apply ssh-port --port 2299 --apply
 ! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
done
ok 'Socket activation migrates only with session-preserving KillMode and an unmasked SSH service'
reset_fixture ufw
run apply fail2ban-enable --apply >/dev/null
run apply fail2ban-whitelist --ip 198.51.100.9 --apply >/dev/null
run apply fail2ban-whitelist --ip 2001:db8::99 --apply >/dev/null
run apply fail2ban-enable --maxretry 8 --apply >/dev/null
run apply ssh-port --port 2299 --apply >/dev/null
jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
grep -q '198.51.100.9' "$jail"; grep -q '2001:db8::99' "$jail"
grep -qx 'maxretry = 8' "$jail"
run apply fail2ban-unban --ip 198.51.100.7 --apply >/dev/null
grep -q 'fail2ban-client <set> <server-guard-sshd> <unbanip> <198.51.100.7>' "$GUARD_TEST_ROOT/fixture/log"
run apply fail2ban-restart --apply >/dev/null
SSH_CONNECTION='' run fail2ban-status > "$work/fail2ban-status"
grep -q 'Currently banned' "$work/fail2ban-status"
SSH_CONNECTION='' run fail2ban-logs > "$work/fail2ban-logs"
grep -q 'Ban 198.51.100.7' "$work/fail2ban-logs"
ok 'Persistent IPv4/IPv6 whitelist survives policy edits and SSH sync; status/logs/unban/restart work'
run apply fail2ban-disable --apply >/dev/null
run apply ssh-port --port 2399 --apply >/dev/null
grep -qx 'enabled = false' "$jail"
grep -q '2399' "$jail"
run apply fail2ban-enable --apply >/dev/null
echo 0 > "$GUARD_TEST_ROOT/fixture/services/fail2ban.active"
run apply ssh-port --port 2499 --apply >/dev/null
[[ $(cat "$GUARD_TEST_ROOT/fixture/services/fail2ban.active") == 0 ]]
grep -q '2499' "$jail"
ok 'SSH sync preserves disabled-jail and stopped-service states'
for value in '' 999.1.1.1 '1.2.3.4;id' '1:2' '2001:::1' '1.2.3.4/0'; do
 reject plan fail2ban-unban --ip "$value"
 reject plan fail2ban-whitelist --ip "$value"
done
reject fail2ban-status --apply
reject fail2ban-logs --port 22
ok 'Invalid IPs and mutation options on read-only queries are rejected'
reset_fixture ufw
printf '1\n2\nN\n3\nN\n4\nN\n0\n4\n1\n8\n0\n0\n' | run menu > "$work/lifecycle-menu"
grep -q '关闭防火墙（保留已保存规则）' "$work/lifecycle-menu"
grep -q 'Fail2ban 防护管理' "$work/lifecycle-menu"
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Lifecycle cancellation and Fail2ban navigation/query do not write configuration'

# Preserve administrator settings and report a protection-sync failure honestly.
reset_fixture ufw
run apply fail2ban-enable --apply >/dev/null
printf 'bantime.increment = true\n\n[custom-jail]\nenabled = false\nport = 443\n' >> "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
run apply ssh-port --port 2299 --apply >/dev/null
jail=$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local
grep -qx 'bantime.increment = true' "$jail"
grep -qx '\[custom-jail\]' "$jail"
grep -qx 'port = 443' "$jail"
touch "$GUARD_TEST_ROOT/fixture/fail2ban-reload-fail"
reject apply ssh-port --port 2399 --apply
[[ $(cat "$(backup_dir)/result") == failed ]]
grep -q '2399' "$jail"
no_recovery
ok 'Unknown jail settings and other sections survive; Fail2ban sync failure cannot report SSH operation success'
reset_fixture ufw
run apply ssh-port --port 2299 --apply >/dev/null
before=$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config")
run apply ssh-port --port 2299 --apply >/dev/null
[[ $before == "$(sha256sum "$GUARD_TEST_ROOT/etc/ssh/sshd_config")" ]]
ok 'Repeating the same SSH port does not grow duplicate global Port directives'
