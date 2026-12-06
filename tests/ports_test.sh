#!/usr/bin/env bash
# shellcheck disable=SC2154 # Loaded by guard_test.sh with fixture state.
reset_fixture firewalld
echo 0 > "$GUARD_TEST_ROOT/fixture/services/firewalld.active"
run ports --backend firewalld > "$work/stopped-fw-ports"
grep -qx 'firewall-state=inactive' "$work/stopped-fw-ports"
SSH_CONNECTION='' run rules --backend firewalld > "$work/stopped-fw-rules"
grep -q '仅显示已保存区域规则' "$work/stopped-fw-rules"
grep -q '22/tcp' "$work/stopped-fw-rules"
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Stopped firewalld ports/rules can inspect saved configuration without starting services'
reset_fixture ufw
echo 0 > "$GUARD_TEST_ROOT/fixture/services/ufw.active"
touch "$GUARD_TEST_ROOT/fixture/missing-netfilter-persistent"
run ports > "$work/ports"
grep -qx 'backend=ufw' "$work/ports"
grep -qx 'protected-ssh tcp 2222' "$work/ports"
printf '2\n1\n0\n0\n' | run menu > "$work/menu-ufw"
grep -q '防火墙后端：ufw' "$work/menu-ufw"
! grep -q '端口查询失败' "$work/menu-ufw"
run plan firewall-allow --port 8443 > "$work/plan"
grep -q '^防火墙：ufw' "$work/plan"
! grep -q 'systemctl <cat> <netfilter-persistent>' "$GUARD_TEST_ROOT/fixture/log"
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
reject ports --backend iptables
grep -q 'requested backend conflicts with active manager' "$work/reject.log"
for service in firewalld nftables netfilter-persistent; do
 echo 1 > "$GUARD_TEST_ROOT/fixture/services/$service.active"
 reject ports
 grep -q 'conflicting firewall managers' "$work/reject.log"
 echo 0 > "$GUARD_TEST_ROOT/fixture/services/$service.active"
done
ok 'Active UFW with inactive systemd unit supports menu/ports/plan without iptables-persistent; conflicts still refused'

reset_fixture
touch "$GUARD_TEST_ROOT/fixture/missing-netfilter-persistent"
run ports > "$work/ports"
grep -qx 'backend=iptables' "$work/ports"
reject plan firewall-allow --port 8443
grep -q 'install iptables-persistent explicitly for persistence' "$work/reject.log"
ok 'Standalone iptables inspection needs no persistence service; changes still require it'

reset_fixture ufw
echo 0 > "$GUARD_TEST_ROOT/fixture/ufw-active"
touch "$GUARD_TEST_ROOT/fixture/foreign-nft" "$GUARD_TEST_ROOT/fixture/missing-iptables-restore"
run ports > "$work/ports"
grep -qx 'backend=ufw' "$work/ports"
grep -qx 'firewall-state=inactive' "$work/ports"
printf '2\n1\n0\n0\n' | run menu > "$work/menu-ufw-inactive"
grep -q '防火墙状态：未启用' "$work/menu-ufw-inactive"
! grep -q '端口查询失败' "$work/menu-ufw-inactive"
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
reject plan firewall-allow --port 8443
ok 'Inactive UFW and foreign Fail2ban nft tables do not block read-only ports/menu; mutations remain guarded'

for family in ubuntu rocky; do
 for backend in iptables nftables ufw firewalld; do
  reset_fixture "$backend"
  printf 'ID=%s\nVERSION_ID="24"\n' "$family" > "$GUARD_TEST_ROOT/etc/os-release"
  run apply firewall-allow --port 8443 --apply >/dev/null
  run apply firewall-allow --port 9443 --apply >/dev/null
  run ports > "$work/ports"
  grep -qx 'owned tcp 8443' "$work/ports"; grep -qx 'owned tcp 9443' "$work/ports"
  before=$(sha256sum "$(runtime_file "$backend")")
  run plan firewall-edit --port 8443 --to-port 8543 > "$work/plan"
  [[ $before == "$(sha256sum "$(runtime_file "$backend")")" ]]
  reject apply firewall-delete --port 2222 --apply
  reject apply firewall-delete --port 8080 --apply
  reject apply firewall-edit --port 8443 --to-port 2222 --apply
  reject apply firewall-edit --port 8443 --to-port 9443 --apply
  run apply firewall-edit --port 8443 --to-port 8543 --apply >/dev/null
  run apply firewall-delete --port 8543 --apply >/dev/null
  run ports > "$work/ports"
  ! grep -qx 'owned tcp 8443' "$work/ports"; ! grep -qx 'owned tcp 8543' "$work/ports"
  grep -qx 'owned tcp 9443' "$work/ports"
  for ssh in 2222 2200 2022; do grep -qx "protected-ssh tcp $ssh" "$work/ports"; done
  no_recovery
  ok "$family/$backend add/edit/delete persists immediately while protecting SSH and unrelated ports"
 done
done
reset_fixture firewalld
reject apply firewall-allow --port 8080 --apply
run apply firewall-allow --port 8443 --apply >/dev/null
reject apply firewall-edit --port 8443 --to-port 8080 --apply
printf 'invalid registry\n' >> "$GUARD_TEST_ROOT/var/lib/server-guard/firewalld.owned"
reject ports
ok 'External firewalld ports and corrupt ownership state remain rejected'
for backend in ufw iptables; do
 reset_fixture "$backend"
 if [[ $backend == ufw ]]; then
  printf '%s\n' '-I ufw-logging-deny -m conntrack --ctstate INVALID -j RETURN -m limit --limit 3/min --limit-burst 10' > "$GUARD_TEST_ROOT/etc/ufw/user.rules"
  sed 's/ufw-/ufw6-/g' "$GUARD_TEST_ROOT/etc/ufw/user.rules" > "$GUARD_TEST_ROOT/etc/ufw/user6.rules"
 fi
 run apply firewall-allow --port 8443 --apply >/dev/null
 # Real iptables-save normalizes TCP match modules; model that output.
 sed -i 's/^-A SG_INPUT -p tcp --dport /-A SG_INPUT -p tcp -m tcp --dport /' "$GUARD_TEST_ROOT/fixture/v4" "$GUARD_TEST_ROOT/fixture/v6"
 run ports > "$work/normalized-ports"
 grep -qx 'owned tcp 8443' "$work/normalized-ports"
 run apply firewall-allow --port 9443 --apply >/dev/null
 run ports > "$work/normalized-preserved"
 grep -qx 'owned tcp 8443' "$work/normalized-preserved"
 sed -i 's/^-A SG_INPUT -p tcp --dport /-A SG_INPUT -p tcp -m tcp --dport /' "$GUARD_TEST_ROOT/fixture/v4" "$GUARD_TEST_ROOT/fixture/v6"
 run apply firewall-edit --port 8443 --to-port 8543 --apply >/dev/null
 sed -i 's/^-A SG_INPUT -p tcp --dport /-A SG_INPUT -p tcp -m tcp --dport /' "$GUARD_TEST_ROOT/fixture/v4" "$GUARD_TEST_ROOT/fixture/v6"
 run apply firewall-delete --port 8543 --apply >/dev/null
 run ports > "$work/normalized-final"
 ! grep -Eq '^owned tcp (8443|8543)$' "$work/normalized-final"
 grep -qx 'owned tcp 9443' "$work/normalized-final"
 ok "$backend recognizes native TCP match modules and preserves other managed ports across add/edit/delete"
done
reset_fixture ufw
for unsafe in '-I ufw-before-input -j DROP' '-I ufw-logging-deny -j ACCEPT' '-I ufw-logging-deny -m conntrack --ctstate INVALID -j DROP'; do
 printf '%s\n' "$unsafe" > "$GUARD_TEST_ROOT/etc/ufw/user.rules"
 reject apply firewall-allow --port 8443 --apply
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
done
ok 'Supporting the standard UFW logging insertion still rejects unsafe insertions'
for backend in ufw iptables; do
 reset_fixture "$backend"
 for family in v4 v6; do
  awk '/^-A INPUT / && !added++ {print ":f2b-existing - [0:0]"; print "-A INPUT -p tcp -m multiport --dports 2222 -j f2b-existing"; print "-A f2b-existing -j RETURN"} {print}' "$GUARD_TEST_ROOT/fixture/$family" > "$work/with-ban"
  cp "$work/with-ban" "$GUARD_TEST_ROOT/fixture/$family"
 done
 run apply firewall-allow --port 8443 --apply >/dev/null
 run apply firewall-edit --port 8443 --to-port 8543 --apply >/dev/null
 run apply firewall-delete --port 8543 --apply >/dev/null
 for family in v4 v6; do
  awk '/^-A INPUT .* -j f2b-existing$/ {ban=NR} /^-A INPUT -j SG_INPUT$/ {guard=NR} END {exit !(ban && guard>ban)}' "$GUARD_TEST_ROOT/fixture/$family"
  grep -qx -- '-A f2b-existing -j RETURN' "$GUARD_TEST_ROOT/fixture/$family"
 done
 ok "$backend add/edit/delete keeps existing dual-stack Fail2ban jumps ahead of managed SSH allows"
done
for backend in iptables nftables ufw firewalld; do
 reset_fixture "$backend"
 run apply firewall-allow --port 51820 --proto udp --apply >/dev/null
 run apply firewall-allow --port 443 --proto both --apply >/dev/null
 run ports > "$work/udp-ports-$backend"
 grep -qx 'owned udp 51820' "$work/udp-ports-$backend"
 grep -qx 'owned tcp 443' "$work/udp-ports-$backend"
 grep -qx 'owned udp 443' "$work/udp-ports-$backend"
 run apply firewall-edit --port 51820 --to-port 51821 --proto udp --apply >/dev/null
 run apply firewall-delete --port 51821 --proto udp --apply >/dev/null
 run ports > "$work/udp-after-$backend"
 ! grep -Eq '^owned udp (51820|51821)$' "$work/udp-after-$backend"
 grep -qx 'owned udp 443' "$work/udp-after-$backend"
 run apply firewall-clear --apply >/dev/null
 run ports > "$work/udp-cleared-$backend"
 ! grep -q '^owned ' "$work/udp-cleared-$backend"
 grep -qx 'protected-ssh tcp 2222' "$work/udp-cleared-$backend"
 ok "$backend supports UDP and dual-protocol allow/edit/delete/clear while protecting SSH"
done
reject plan firewall-allow --port 51820 --proto icmp
reject plan ssh-port --port 2299 --proto udp
reject plan ssh-port --port 30000-30010
reject plan firewall-allow --port 30010-30000 --proto udp
reject plan firewall-allow --port 30000-30000 --proto udp
ok 'Invalid and misplaced --proto and port-range options are rejected'
for backend in iptables nftables ufw firewalld; do
 reset_fixture "$backend"
 run apply firewall-allow --port 30000-30010 --proto udp --apply >/dev/null
 run apply firewall-allow --port 31000-31010 --proto tcp --apply >/dev/null
 run apply firewall-allow --port 32000-32010 --proto both --apply >/dev/null
 run ports > "$work/range-ports-$backend"
 grep -qx 'owned udp 30000-30010' "$work/range-ports-$backend"
 grep -qx 'owned tcp 31000-31010' "$work/range-ports-$backend"
 grep -qx 'owned tcp 32000-32010' "$work/range-ports-$backend"
 grep -qx 'owned udp 32000-32010' "$work/range-ports-$backend"
 run apply firewall-edit --port 30000-30010 --to-port 30020-30030 --proto udp --apply >/dev/null
 run apply firewall-delete --port 30020-30030 --proto udp --apply >/dev/null
 reject apply firewall-edit --port 31000-31010 --to-port 2220-2230 --proto tcp --apply
 run ports > "$work/range-after-$backend"
 ! grep -Eq '^owned udp (30000-30010|30020-30030)$' "$work/range-after-$backend"
 grep -qx 'owned tcp 31000-31010' "$work/range-after-$backend"
 run apply firewall-clear --apply >/dev/null
 run ports > "$work/range-clear-$backend"
 ! grep -q '^owned ' "$work/range-clear-$backend"
 grep -qx 'protected-ssh tcp 2222' "$work/range-clear-$backend"
 ok "$backend supports TCP/UDP/both port ranges across allow/edit/delete/clear and protects SSH"
done
