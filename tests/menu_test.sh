#!/usr/bin/env bash
# shellcheck disable=SC2154 # Sourced by guard_test.sh.
reset_fixture
printf '0\n' | run > "$work/menu-default"
grep -q '服务器保护菜单' "$work/menu-default"
grep -q '防火墙  ：iptables' "$work/menu-default"
grep -q 'SSH     ：端口' "$work/menu-default"
grep -q 'Fail2ban：' "$work/menu-default"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
for language in zh en; do
 printf '0\n' | run menu --lang "$language" > "$work/menu-order-$language"
 numbers=$(awk '/^( 1| 2| 3| 4| 5| 6| 7| 0) / {print $1}' "$work/menu-order-$language" | tr '\n' ' ')
 [[ $numbers == "1 2 3 4 5 6 7 0 " ]]
done
run --help > "$work/help-zh"; grep -q 'backups-prune' "$work/help-zh"
run --help --lang en > "$work/help-en"; grep -q 'ssh-key-delete' "$work/help-en"
run --version > "$work/version"; grep -q '^VPS Guard ' "$work/version"
! grep -q '14 确认变更\|15 手工回退\|13 恢复防火墙\|21 公钥' "$work/menu-default"
if printf '0\n' | run menu --dry-run > "$work/menu-rejected" 2>&1; then exit 1; fi
if printf '0\n' | run menu --backend nftables > "$work/menu-rejected" 2>&1; then exit 1; fi
ok 'Main menu displays read-only dashboard with seven grouped modules and rejects ignored command options'
reset_fixture
printf 'no\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
printf '7\n1\n0\n0\n' | run menu > "$work/menu-time-check"
grep -q 'NTPSynchronized=no' "$work/menu-time-check"
! grep -q 'apt-get\|timedatectl <set-ntp>' "$GUARD_TEST_ROOT/fixture/log"
printf '7\n2\nn\n0\n0\n' | run menu > "$work/menu-time-cancel"
! grep -q 'apt-get\|timedatectl <set-ntp>' "$GUARD_TEST_ROOT/fixture/log"
printf '7\n2\ny\n0\n0\n' | run menu > "$work/menu-time-repair"
grep -q 'NTPSynchronized=yes' "$work/menu-time-repair"
ok 'Time submenu separates read-only check from confirmed repair'
reset_fixture
printf '2\n1\n0\n0\n' | run menu > "$work/menu-view"
grep -q 'SSH 保护端口' "$work/menu-view"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
printf '2\n1\n0\n0\n' | run menu --lang en > "$work/menu-en"
grep -q 'Protected SSH port' "$work/menu-en"
! grep -q 'SSH 保护端口' "$work/menu-en"
for answer in n N ''; do
 reset_fixture
 printf '2\n2\n8443\n%s\n0\n0\n' "$answer" | run menu > "$work/cancel"
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
done
ok 'Read-only labels and the pre-operation Y/N cancel behavior are retained in TCP port submenu'
reset_fixture
printf '2\n2\n8443\nbad\nY\n2\n9443\ny\n0\n0\n' | run menu > "$work/menu-add"
grep -q '请输入 Y 或 N' "$work/menu-add"
grep -q 8443 "$GUARD_TEST_ROOT/fixture/v4"; grep -q 9443 "$GUARD_TEST_ROOT/fixture/v4"
no_recovery
! grep -q 'pending /' "$work/menu-add"
ok 'Two submenu port changes apply immediately in the same session after their initial Y/N prompts'
reset_fixture
printf '4\n3\n3\n600\n3600\nN\n0\n0\n' | run menu > "$work/menu-policy"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
printf '4\n3\n\n\n\ny\n3\n6\n900\n7200\ny\n0\n5\n3\n0\n0\n' | run menu > "$work/menu-policy-twice"
grep -qx 'maxretry = 6' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
grep -qx 'bantime = 7200' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
printf '4\n3\n\n\n\ny\n0\n0\n' | run menu > "$work/menu-policy-keep"
grep -qx 'maxretry = 6' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
grep -qx 'findtime = 900' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
grep -qx 'bantime = 7200' "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
grep -q 'status=applied integrity=ok' "$work/menu-policy-twice"
! grep -q 'one pending transaction' "$work/menu-policy-twice"
no_recovery
ok 'Repeated Fail2ban configuration stays inside submenu 4 without confirmation ID or rollback'
printf '8\n12\n21\n0\n' | run menu > "$work/menu-removed"
[[ $(grep -c '选项无效' "$work/menu-removed") == 3 ]]
printf '5\n1\n0\n0\n' | run menu > "$work/menu-status"
grep -q '无需二次确认' "$work/menu-status"
grep -q '本工具 jail 运行中' "$work/menu-status"
reset_fixture ufw
printf '5\n2\n0\n0\n' | run menu > "$work/menu-rules"
grep -q '8080/tcp' "$work/menu-rules"
ok 'Status and native rules live in submenu 5; out-of-range top-level entries are rejected'
for choice in 1 2 3 4 5 6; do
 reset_fixture ufw
 printf '1\n%s\nN\n0\n0\n' "$choice" | run menu > "$work/fw-cancel"
 grep -q '已取消' "$work/fw-cancel"
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
 ! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
done
for choice in 2 4; do
 reset_fixture ufw
 printf '4\n%s\nN\n0\n0\n' "$choice" | run menu > "$work/f2b-cancel"
 grep -q '已取消' "$work/f2b-cancel"
 [[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
 ! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
done
reset_fixture ufw
printf '3\n1\n3\n2299\nN\n0\n4\n1\n8\n0\n0\n' | run menu > "$work/submenu-navigation"
grep -q 'SSH 与公钥管理' "$work/submenu-navigation"
grep -q 'Fail2ban 防护管理' "$work/submenu-navigation"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Hierarchical lifecycle, SSH, cleanup and Fail2ban submenus retain confirmation and read-only navigation'
reset_fixture ufw
printf '2\n2\n8443\ny\n3\n8443\n8543\ny\n4\n8543\ny\n0\n3\n3\n2299\ny\n0\n0\n' | run menu > "$work/submenu-actions"
run ports > "$work/submenu-ports"
! grep -Eq '^owned tcp (8443|8543)$' "$work/submenu-ports"
grep -qx 'Port 2299' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
grep -qx 'protected-ssh tcp 2222' "$work/submenu-ports"
no_recovery
ok 'TCP submenu 2/3/4 performs add/edit/delete; SSH submenu 3 adds port while preserving protected ports'
reset_fixture
touch "$GUARD_TEST_ROOT/fixture/conflict"
printf '0\n' | run menu > "$work/menu-conflict"
grep -q '管理器冲突' "$work/menu-conflict"
(unset SSH_CONNECTION; run ssh-status) > "$work/ssh-status"
grep -q 'passwordauthentication = yes' "$work/ssh-status"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
! grep -Eq 'iptables-save|nft <|ufw <|firewall-cmd|MUTATE' "$GUARD_TEST_ROOT/fixture/log"
for option in --apply --dry-run '--port 2222' '--backend ufw' '--scope all'; do
 # Deliberate splitting: each fixed test case is a list of CLI arguments.
 reject ssh-status $option
done
ok 'Dashboard handles firewall conflict cleanly; SSH status stays read-only and rejects mutation flags'
reset_fixture ufw
printf '2\n4\n0\n0\n' | run menu > "$work/empty-delete"
grep -q '暂无本工具管理的普通端口' "$work/empty-delete"
printf '2\n2\n80,443,80,443/tcp,51820/udp,30000-30010/udp\ny\n0\n0\n' | run menu > "$work/batch-add"
grep -q '以上 4 项端口变更' "$work/batch-add"
run ports > "$work/batch-ports"
grep -qx 'owned tcp 80' "$work/batch-ports"
grep -qx 'owned tcp 443' "$work/batch-ports"
grep -qx 'owned udp 51820' "$work/batch-ports"
grep -qx 'owned udp 30000-30010' "$work/batch-ports"
printf '1\n6\ny\nN\n0\n0\n' | run menu > "$work/clear-guard"
grep -q '请输入 CLEAR' "$work/clear-guard"
grep -q '已取消' "$work/clear-guard"
printf '6\n0\n0\n' | run menu > "$work/wizard-ro"
grep -q '新机加固向导' "$work/wizard-ro"
run plan backups-prune --keep 1 > "$work/prune-plan"
grep -q 'remove=3' "$work/prune-plan"
(exec 9> "$GUARD_TEST_ROOT/var/lib/server-guard/lock"; flock -n 9
 reject apply backups-prune --keep 1 --apply
 grep -q 'holds the lock' "$work/reject.log")
[[ $(find "$GUARD_TEST_ROOT/var/lib/server-guard/transactions" -mindepth 1 -maxdepth 1 -type d | wc -l) == 4 ]]
run apply backups-prune --keep 1 --apply > "$work/prune-apply"
grep -q '已清理旧备份：3' "$work/prune-apply"
[[ $(find "$GUARD_TEST_ROOT/var/lib/server-guard/transactions" -mindepth 1 -maxdepth 1 -type d | wc -l) == 1 ]]
mkdir -p "$GUARD_TEST_ROOT/opt/vg/lib/vpsmanager/server-guard" "$GUARD_TEST_ROOT/opt/vg/bin"
printf 'vpsmanager-server-guard-v1\n' > "$GUARD_TEST_ROOT/opt/vg/lib/vpsmanager/server-guard/.vpsmanager-guard"
touch "$GUARD_TEST_ROOT/opt/vg/lib/vpsmanager/server-guard/server-guard.sh"
printf '#!/bin/bash\n# vpsmanager-server-guard-launcher-v1\n' > "$GUARD_TEST_ROOT/opt/vg/bin/vps-guard"
run plan uninstall --prefix /opt/vg > "$work/uninstall-plan"
[[ -f $GUARD_TEST_ROOT/opt/vg/bin/vps-guard ]]
run apply uninstall --prefix /opt/vg --apply > "$work/uninstall-apply"
[[ ! -e $GUARD_TEST_ROOT/opt/vg/bin/vps-guard && ! -e $GUARD_TEST_ROOT/opt/vg/lib/vpsmanager/server-guard ]]
reset_fixture ufw
printf 'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=60,fd=5))\n' > "$GUARD_TEST_ROOT/fixture/exposed-tcp"
printf 'UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* users:(("wg",pid=61,fd=6))\n' > "$GUARD_TEST_ROOT/fixture/exposed-udp"
mkdir -p "$GUARD_TEST_ROOT/proc/sys/net/ipv4/conf/all" "$GUARD_TEST_ROOT/etc/apt/apt.conf.d"
echo 1 > "$GUARD_TEST_ROOT/proc/sys/net/ipv4/tcp_syncookies"
echo bbr > "$GUARD_TEST_ROOT/proc/sys/net/ipv4/tcp_congestion_control"
echo 0 > "$GUARD_TEST_ROOT/proc/sys/net/ipv4/conf/all/accept_redirects"
printf 'APT::Periodic::Unattended-Upgrade "1";\n' > "$GUARD_TEST_ROOT/etc/apt/apt.conf.d/20auto-upgrades"
(unset SSH_CONNECTION; run audit) > "$work/audit-cli"
grep -q '\[WARN\] tcp.*3306' "$work/audit-cli"
grep -q 'udp.*51820' "$work/audit-cli"
grep -q 'tcp_congestion_control = bbr' "$work/audit-cli"
grep -q '自动安全更新：已启用' "$work/audit-cli"
reject audit --apply
printf '5\n4\n0\n0\n' | run menu > "$work/audit-menu"
grep -q '公网监听端口与基础安全体检' "$work/audit-menu"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
echo 0 > "$GUARD_TEST_ROOT/fixture/ufw-active"
printf '6\n0\n0\n' | run menu > "$work/wizard-inactive"
grep -q '启动防火墙（已安装但未启用）' "$work/wizard-inactive"
reset_fixture nftables
run apply firewall-clear --scope all --apply >/dev/null
printf '0\n' | run menu > "$work/dashboard-permissive"
grep -q '已启用｜默认放行' "$work/dashboard-permissive"
ok 'Batch dedup, ranges, CLEAR guard, audit, permissive dashboard, inactive wizard, backups-prune and uninstall work safely'
reset_fixture
run apply firewall-allow --port 8443 --apply >/dev/null
printf '2\n3\n8443\n8543/udp\n0\n0\n' | run menu > "$work/edit-protocol"
grep -q '修改端口不支持同时切换协议' "$work/edit-protocol"
run ports > "$work/edit-protocol-ports"
grep -qx 'owned tcp 8443' "$work/edit-protocol-ports"
! grep -q '8543' "$work/edit-protocol-ports"
printf '4\n3\n5\n18446744073709551617s\n1h\n0\n0\n' | run menu > "$work/overflow-duration" 2>&1
grep -q '封禁参数须为范围内的整数' "$work/overflow-duration"
ok 'Port editing refuses a changed protocol and duration input cannot overflow into an accepted value'
reset_fixture
printf '[server-guard-sshd]\nenabled = true\n' > "$GUARD_TEST_ROOT/etc/fail2ban/jail.d/server-guard.local"
touch "$GUARD_TEST_ROOT/fixture/sshd-T"
printf '0\n' | run menu > "$work/dashboard-unknown"
grep -q 'SSH 认证状态未确认' "$work/dashboard-unknown"
! grep -q '基础防护已就绪\|提示：防护服务已启用' "$work/dashboard-unknown"
rm "$GUARD_TEST_ROOT/fixture/sshd-T"
printf 'port 2222\npasswordauthentication no\nkbdinteractiveauthentication yes\npubkeyauthentication yes\nauthenticationmethods any\n' > "$GUARD_TEST_ROOT/fixture/sshd-output"
printf '0\n' | run menu > "$work/dashboard-interactive"
grep -q '提示：SSH 已启用密码或键盘交互认证' "$work/dashboard-interactive"
! grep -q '基础防护已就绪\|提示：防护服务已启用' "$work/dashboard-interactive"
printf 'port 2222\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication no\nauthenticationmethods publickey\n' > "$GUARD_TEST_ROOT/fixture/sshd-output"
printf '0\n' | run menu > "$work/dashboard-no-key"
grep -q 'SSH 认证状态未确认' "$work/dashboard-no-key"
sed -i 's/pubkeyauthentication no/pubkeyauthentication yes/' "$GUARD_TEST_ROOT/fixture/sshd-output"
printf '0\n' | run menu > "$work/dashboard-key"
grep -q '全局配置：仅密钥登录' "$work/dashboard-key"
grep -q 'Match 规则及实际登录效果需单独核对' "$work/dashboard-key"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
ok 'Dashboard distinguishes unknown SSH status, keyboard-interactive authentication and global key-only settings without mutation'
