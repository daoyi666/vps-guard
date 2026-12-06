#!/usr/bin/env bash
# Independent SSH/firewall operations with backups. No panel dependency.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
LANGUAGE=zh ROOT='' ADAPTER='' MODE=${1:-menu} ACTION='' PORT='' TO_PORT='' ID='' SCOPE=owned APPLY=0 DRY=0 BACKEND_REQUEST='' MENU_EXTRA=0
F2B_MAXRETRY='' F2B_FINDTIME='' F2B_BANTIME='' F2B_OPTIONS=0
F2B_INCREMENT='' F2B_FACTOR='' F2B_MAXTIME=''
KEY_USER='' KEY_FILE='' KEY_URL='' KEY_GITHUB='' KEY_DIGEST='' KEY_OPTIONS=0
F2B_INSTALL=0 TARGET_IP='' FW_OFFLINE=0 SSH_SOCKET='' SSH_SERVICE=''
[[ $# == 0 ]] || shift
ui_printf() {
 local tone=$1 color='' reset=''
 shift
 # Decide for the actual output stream, including stderr redirects.
 if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR:-} ]]; then
  case $tone in
   title|info) color=$'\033[1;36m';;
   section) color=$'\033[1;34m';;
   success) color=$'\033[1;32m';;
   warning) color=$'\033[1;33m';;
   error) color=$'\033[1;31m';;
   prompt) color=$'\033[1;35m';;
   muted) color=$'\033[90m';;
  esac
  [[ -z $color ]] || reset=$'\033[0m'
 fi
 printf '%s' "$color"
 printf "$@"
 printf '%s' "$reset"
}
die() { ui_printf error 'ERROR / 错误: %s\n' "$*" >&2; exit 1; }
say() { if [[ $LANGUAGE == en ]]; then ui_printf "${3:-info}" '%s\n' "$1"; else ui_printf "${3:-info}" '%s\n' "$2"; fi; }
port_valid() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && ((10#$1 <= 65535)); }
id_valid() { [[ $1 =~ ^[0-9]{14}-[a-f0-9]{16}$ ]]; }
address_valid() {
 local a=$1 n rest left right; local -a oct
 if [[ $a == *:* ]]; then
  [[ $a =~ ^[a-fA-F0-9:]+$ ]] || return 1
  if [[ $a == *::* ]]; then
   left=${a%%::*}; right=${a#*::}; [[ $right != *::* ]] || return 1
   [[ -z $left || $left =~ ^[a-fA-F0-9]{1,4}(:[a-fA-F0-9]{1,4})*$ ]] || return 1
   [[ -z $right || $right =~ ^[a-fA-F0-9]{1,4}(:[a-fA-F0-9]{1,4})*$ ]] || return 1
   rest=${left:+$left:}$right; rest=${rest%:}; IFS=: read -r -a oct <<< "$rest"
   ((${#oct[@]} < 8))
  else [[ $a =~ ^([a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}$ ]]; fi
  return
 fi
 [[ $a =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
 IFS=. read -r -a oct <<< "$a"; for n in "${oct[@]}"; do [[ ${#n} -le 3 ]] && ((10#$n <= 255)) || return 1; done
}
while (($#)); do
 case $1 in
  --apply) APPLY=1; MENU_EXTRA=1; shift;;
  --dry-run) DRY=1; MENU_EXTRA=1; shift;;
  --user|--key-file|--key-url|--github|--key-sha256)
   (($# >= 2)) && [[ -n $2 ]] || die 'missing public key option value'
   case $1 in --user) KEY_USER=$2;; --key-file) KEY_FILE=$2;; --key-url) KEY_URL=$2;; --github) KEY_GITHUB=$2;; --key-sha256) KEY_DIGEST=$2;; esac
   KEY_OPTIONS=1; MENU_EXTRA=1; shift 2;;
  --lang|--port|--to-port|--scope|--backend|--maxretry|--findtime|--bantime|--increment|--ban-factor|--ban-maxtime|--ip)
   (($# >= 2)) || die 'missing option value / 缺少参数值'
   case $1 in --maxretry|--findtime|--bantime|--increment|--ban-factor|--ban-maxtime) [[ -n $2 ]] || die 'missing Fail2ban option value / 缺少封禁参数值';; esac
   case $1 in --lang) LANGUAGE=$2;; --port) PORT=$2; MENU_EXTRA=1;; --to-port) TO_PORT=$2; MENU_EXTRA=1;; --scope) SCOPE=$2; MENU_EXTRA=1;; --backend) BACKEND_REQUEST=$2; MENU_EXTRA=1;; --ip) TARGET_IP=$2; MENU_EXTRA=1;;
    --maxretry) F2B_MAXRETRY=$2; F2B_OPTIONS=1; MENU_EXTRA=1;;
    --findtime) F2B_FINDTIME=$2; F2B_OPTIONS=1; MENU_EXTRA=1;;
    --bantime) F2B_BANTIME=$2; F2B_OPTIONS=1; MENU_EXTRA=1;;
    --increment) F2B_INCREMENT=$2; F2B_OPTIONS=1; MENU_EXTRA=1;;
    --ban-factor) F2B_FACTOR=$2; F2B_OPTIONS=1; MENU_EXTRA=1;;
    --ban-maxtime) F2B_MAXTIME=$2; F2B_OPTIONS=1; MENU_EXTRA=1;;
   esac; shift 2;;
  ssh-key-import|firewall-setup|firewall-start|firewall-restart|firewall-allow|firewall-edit|firewall-delete|firewall-disable|firewall-clear|ssh-port|ssh-key-only|ssh-close-port|fail2ban-enable|fail2ban-disable|fail2ban-restart|fail2ban-unban|fail2ban-whitelist)
   [[ -z $ACTION ]] || die 'only one action / 每次仅一个动作'; ACTION=$1; shift;;
  *) die 'unknown argument / 未知参数';;
 esac
done
[[ $LANGUAGE == zh || $LANGUAGE == en ]] || die 'language must be zh/en'
[[ $SCOPE == owned || $SCOPE == all ]] || die 'scope must be owned/all'
[[ -z $PORT ]] || port_valid "$PORT" || die 'invalid port / 端口无效'
[[ -z $TO_PORT ]] || port_valid "$TO_PORT" || die 'invalid destination port / 新端口无效'
[[ -z $TO_PORT || $ACTION == firewall-edit ]] || die '--to-port is only for firewall-edit'
[[ $SCOPE == owned || $ACTION == firewall-clear ]] || die '--scope all is only for firewall-clear / 整机范围仅适用于清空防火墙规则'
if [[ -n $PORT ]]; then
 case $ACTION in firewall-allow|firewall-edit|firewall-delete|ssh-port|ssh-close-port) :;; *) die '--port is not used for this action / 此操作不接受端口参数';; esac
fi
[[ $MODE != plan || $APPLY == 0 ]] || die 'plan cannot take --apply / 预览不能同时指定执行'
[[ -z $BACKEND_REQUEST || $BACKEND_REQUEST =~ ^(nftables|iptables|ufw|firewalld)$ ]] || die 'invalid backend'
case $MODE in confirm|rollback) die 'Confirmation and rollback commands were removed; successful changes take effect immediately / 确认和回退命令已取消，成功执行后直接生效';; esac
[[ $MODE =~ ^(menu|status|ssh-status|ssh-keys|ports|rules|backups|fail2ban-status|fail2ban-logs|plan|apply|recover)$ ]] || die 'use menu/status/ssh-status/ssh-keys/ports/rules/backups/fail2ban-status/fail2ban-logs/plan/apply'
if ((KEY_OPTIONS)) || [[ $ACTION == ssh-key-import || $MODE == ssh-keys ]]; then
 [[ $ACTION == ssh-key-import && ($MODE == plan || $MODE == apply) || $MODE == ssh-keys && -z $ACTION ]] || die 'key options require ssh-keys or plan/apply ssh-key-import'
 [[ $KEY_USER =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || die '--user is required / 请指定目标账户--user'
 [[ -z $PORT$TO_PORT$TARGET_IP$BACKEND_REQUEST && $SCOPE == owned && $F2B_OPTIONS == 0 ]] || die 'public key management takes no firewall/Fail2ban options'
 [[ -z $KEY_DIGEST || $KEY_DIGEST =~ ^[a-f0-9]{64}$ ]] || die 'invalid key source SHA256'
 if [[ $MODE == ssh-keys ]]; then
  [[ -z $KEY_FILE$KEY_URL$KEY_GITHUB$KEY_DIGEST && $APPLY == 0 && $DRY == 0 ]] || die 'ssh-keys is read-only'
 else
  sources=0
  for source in "$KEY_FILE" "$KEY_URL" "$KEY_GITHUB"; do [[ -z $source ]] || sources=$((sources+1)); done
  [[ $sources == 1 ]] || die 'choose exactly one key source / 请选择一种公钥来源'
  [[ -z $KEY_GITHUB || $KEY_GITHUB =~ ^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$ ]] || die 'invalid GitHub username'
  [[ -z $KEY_URL || $KEY_URL == https://* ]] || die 'key URL must use HTTPS'
 fi
fi
if [[ $ACTION == fail2ban-unban || $ACTION == fail2ban-whitelist ]]; then
 address_valid "$TARGET_IP" || die '--ip requires a valid IPv4/IPv6 address / 请输入有效IPv4或IPv6地址'
else [[ -z $TARGET_IP ]] || die '--ip is only for fail2ban-unban/fail2ban-whitelist'; fi
case $ACTION in firewall-start|firewall-restart|firewall-disable|ssh-key-only|fail2ban-*) [[ -z $PORT$TO_PORT ]] || die 'this action takes no port options / 此操作不接受端口参数';; esac
if ((F2B_OPTIONS)); then
 [[ ($MODE == plan || $MODE == apply) && $ACTION == fail2ban-enable ]] || die 'Fail2ban options require plan/apply fail2ban-enable / 封禁参数仅用于启用Fail2ban'
 [[ -z $F2B_INCREMENT || $F2B_INCREMENT == true || $F2B_INCREMENT == false ]] || die '--increment must be true/false'
 [[ -z $F2B_FACTOR ]] || { [[ $F2B_FACTOR =~ ^[0-9]{1,3}(\.[0-9]{1,3})?$ ]] && awk -v n="$F2B_FACTOR" 'BEGIN {exit !(n>=1 && n<=100)}'; } || die '--ban-factor must be 1..100'
 for setting in "$F2B_MAXRETRY:100" "$F2B_FINDTIME:604800" "$F2B_BANTIME:31536000" "$F2B_MAXTIME:31536000"; do
  value=${setting%:*}; limit=${setting#*:}
  [[ -z $value ]] || { [[ $value =~ ^[1-9][0-9]{0,7}$ ]] && ((10#$value <= limit)); } || die 'invalid Fail2ban setting: maxretry 1..100, findtime 1..604800 seconds, bantime 1..31536000 seconds / 封禁参数须为范围内的整数（时间单位为秒）'
 done
fi
[[ $(id -u) == 0 ]] || die 'root required / 需要 root'
if [[ -n ${GUARD_TEST_ROOT:-} || -n ${GUARD_TEST_ADAPTER:-} ]]; then
 [[ -n ${GUARD_TEST_ROOT:-} && -n ${GUARD_TEST_ADAPTER:-} ]] || die 'test root and adapter must be paired'
 ROOT=$(realpath -e -- "$GUARD_TEST_ROOT")
 # Canonicalize BEFORE rejecting production roots, including // and /./.
 case $ROOT in /|/etc|/etc/*|/usr|/usr/*|/var|/var/*|/run|/run/*|/root|/home|/boot|/proc|/sys|/dev) die 'unsafe test root';; esac
 [[ -f $ROOT/.server-guard-test && ! -L $ROOT/.server-guard-test && $(cat "$ROOT/.server-guard-test") == server-guard-fixture-v1 ]] || die 'unmarked test root'
 [[ $(stat -c '%u:%a' "$ROOT") == 0:700 ]] || die 'test root must be root-owned 0700'
 ADAPTER=$(realpath -e -- "$GUARD_TEST_ADAPTER"); [[ -f $ADAPTER ]] || die 'adapter must be a regular file'
 case $ROOT$ADAPTER in *$'\n'*|*\"*|*\\*|*%*) die 'test paths contain unsupported systemd characters';; esac
 export GUARD_TEST_ROOT=$ROOT GUARD_TEST_ADAPTER=$ADAPTER
fi
os() { if [[ -n $ADAPTER ]]; then bash "$ADAPTER" "$@"; else command "$@"; fi; }
has() { if [[ -n $ADAPTER ]]; then os command-exists "$1"; else command -v "$1" >/dev/null 2>&1; fi; }
need() { has "$1" || die "missing $1; install explicitly: apt install $2 / dnf install $3 (不会自动安装)"; }
STATE=$ROOT/var/lib/server-guard
UNITS=$ROOT/etc/systemd/system
CONFIG_PATHS=(etc/nftables.conf etc/iptables etc/sysconfig/iptables etc/sysconfig/ip6tables etc/ufw etc/default/ufw etc/firewalld etc/ssh/sshd_config etc/fail2ban/jail.d/server-guard.local var/lib/server-guard/firewalld.owned var/lib/server-guard/firewall.backend)
# shellcheck source=backends.sh
source "$HERE/backends.sh"
# shellcheck source=selinux.sh
source "$HERE/selinux.sh"
secure_paths() {
 local p parent link unit
 for p in "$STATE" "$UNITS" "$UNITS/multi-user.target.wants" "$UNITS/timers.target.wants" "$UNITS/server-guard-boot.service" "$UNITS/server-guard-rollback.service" "$UNITS/server-guard-rollback.timer" "${CONFIG_PATHS[@]/#/$ROOT/}"; do
  parent=$p
  while [[ ! -e $parent && ! -L $parent ]]; do parent=${parent%/*}; [[ -n $parent ]] || parent=/; done
  [[ $(realpath -e -- "$parent") == "$parent" ]] || die "symlink path refused: $parent"
  # systemd legitimately owns symlinks throughout its unit directory. Inspect
  # only paths we write there; state/config backups remain recursively strict.
  if [[ -d $p && $p != "$UNITS" && $p != "$UNITS/"* ]]; then [[ -z $(find "$p" -type l -print -quit) ]] || die "symlink tree refused: $p"; fi
 done
 for unit in server-guard-boot.service server-guard-rollback.service server-guard-rollback.timer; do
  [[ ! -e $UNITS/$unit || -f $UNITS/$unit ]] || die 'owned unit must be a regular file'
 done
 for link in multi-user.target.wants/server-guard-boot.service timers.target.wants/server-guard-rollback.timer; do
  if [[ -e $UNITS/$link || -L $UNITS/$link ]]; then
   [[ -L $UNITS/$link && $(realpath -m -- "$UNITS/$link") == "$UNITS/${link##*/}" ]] || die 'unsafe server-guard enable link'
  fi
 done
 if [[ -e $STATE ]]; then
  [[ $(stat -c '%u:%a' "$STATE") == 0:700 ]] || die 'state must be root-owned 0700'
  [[ -z $(find "$STATE" \( ! -user root -o -perm /077 \) -print -quit) ]] || die 'unsafe state permissions'
 fi
}
platform() {
 local distro version
 [[ -f $ROOT/etc/os-release ]] || die 'missing os-release'
 distro=$(sed -n 's/^ID=//p' "$ROOT/etc/os-release" | tr -d '"')
 version=$(sed -n 's/^VERSION_ID=//p' "$ROOT/etc/os-release" | tr -d '"'); version=${version%%.*}
 [[ $version =~ ^[0-9]+$ ]] || die 'unknown distribution version'
 FAMILY=debian
 case $distro in
  debian) ((version >= 11)) || die 'Debian 11+ required';;
  ubuntu) ((version >= 22)) || die 'Ubuntu 22.04+ required';;
  rocky|almalinux|rhel) FAMILY=rhel; ((version >= 8)) || die 'RHEL family 8+ required';;
  centos) FAMILY=rhel; ((version >= 9)) || die 'CentOS 7 unsupported; CentOS Stream 9+ required';;
  *) die 'unsupported distribution / 不支持此发行版';;
 esac
}
session() {
 local extra
 read -r CLIENT CLIENT_PORT SERVER SESSION_PORT extra <<< "${SSH_CONNECTION:-}"
 [[ -n ${CLIENT:-} && -n ${SESSION_PORT:-} && -z ${extra:-} ]] || die 'SSH_CONNECTION required; use sudo --preserve-env=SSH_CONNECTION (不能猜测22端口)'
 address_valid "$CLIENT" && address_valid "$SERVER" && port_valid "$CLIENT_PORT" && port_valid "$SESSION_PORT" || die 'invalid SSH_CONNECTION'
}
established() {
 local output localaddr peer rest; local found=0
 output=$(os ss -H -tn state established) || die 'cannot verify SSH connection'
 while read -r _ _ localaddr peer rest; do
  localaddr=${localaddr//\[/}; localaddr=${localaddr//\]/}; peer=${peer//\[/}; peer=${peer//\]/}
  [[ $localaddr != "$SERVER:$SESSION_PORT" || $peer != "$CLIENT:$CLIENT_PORT" ]] || found=1
 done <<< "$output"
 [[ $found == 1 ]] || die 'SSH connection is not established / 未找到此SSH连接'
}
discover() {
 local config listeners p output
 session; established
 need sshd openssh-server openssh-server; need ss iproute2 iproute
 config=$(os sshd -T -f "$ROOT/etc/ssh/sshd_config") || die 'sshd -T failed; refusing / 无法读取有效SSH配置'
 listeners=$(os ss -H -ltnp) || die 'ss failed; refusing / 无法读取监听端口'
 output=$(awk '$1=="port" {print $2}' <<< "$config")
 [[ -n $output ]] || die 'no effective SSH ports'
 PORTS=(); while read -r p; do port_valid "$p" || die 'invalid effective SSH port'; PORTS+=("$p"); done <<< "$output"
 output=$(awk '/"sshd"/ {a=$4; sub(/^.*:/,"",a); print a}' <<< "$listeners")
 [[ -n $output ]] || die 'no identifiable sshd listener / 无法确认sshd监听'
 while read -r p; do port_valid "$p" || die 'invalid listener port'; PORTS+=("$p"); done <<< "$output"
 PORTS+=("$SESSION_PORT")
 mapfile -t PORTS < <(printf '%s\n' "${PORTS[@]}" | sort -nu)
 PROTECTED_PORTS=("${PORTS[@]}")
 case $ACTION in firewall-allow|ssh-port) [[ -z $PORT ]] || PORTS+=("$PORT");; firewall-edit) [[ -z $TO_PORT ]] || PORTS+=("$TO_PORT");; esac
 mapfile -t PORTS < <(printf '%s\n' "${PORTS[@]}" | sort -nu)
}
preflight() {
 if [[ $ACTION == ssh-key-import ]]; then platform; secure_paths; key_target; return; fi
 platform; secure_paths; discover
 if [[ $ACTION == fail2ban-* || $ACTION == ssh-key-only ]]; then
  [[ -z $BACKEND_REQUEST ]] || die '--backend is not used for this action / 此操作不接受防火墙后端'
  BACKEND=none
 else
  detect_backend; backend_preflight
 fi
 if [[ $BACKEND == firewalld ]]; then
  case $ACTION in
   firewall-allow) fw_port_unowned_or_inconsistent "$PORT" && die 'firewalld port is external or ownership is inconsistent / 端口非本工具所有或状态不一致';;
   firewall-edit) fw_port_unowned_or_inconsistent "$TO_PORT" && die 'destination firewalld port is external or inconsistent / 新端口非本工具所有或状态不一致';;
  esac
 fi
 if [[ $ACTION == firewall-edit || $ACTION == firewall-delete ]]; then
  [[ $SCOPE == owned && -n $PORT ]] || die 'owned --port required / 只允许管理自有普通端口'
  protected_port "$PORT" && die 'protected SSH port cannot be edited/deleted / SSH保护端口不可改删'
  backend_port_owned "$PORT" || die 'port is not consistently tool-owned in runtime and persistent rules / 端口不完全属于本工具'
  if [[ $ACTION == firewall-edit ]]; then
   [[ -n $TO_PORT && $TO_PORT != "$PORT" ]] || die 'a different --to-port is required'
   protected_port "$TO_PORT" && die 'destination is protected SSH port / 新端口是SSH保护端口'
   ! backend_owned_ports | grep -qx "$TO_PORT" || die 'destination port already tool-owned / 新端口已有自有规则'
  fi
 fi
 if [[ $ACTION == ssh-port ]]; then
  [[ -n $PORT ]] || die '--port required'
  ssh_service_preflight
  se_preflight || die 'SELinux preflight failed / SELinux预检失败'
  os sshd -t -f "$ROOT/etc/ssh/sshd_config" || die 'sshd -t failed'
  ssh_port_available
  if [[ -f $ROOT/etc/fail2ban/jail.d/server-guard.local ]]; then
   need fail2ban-client fail2ban fail2ban-server
   os fail2ban-client -t >/dev/null || die 'Fix Fail2ban configuration before changing SSH ports / 请先修复Fail2ban配置再修改SSH端口'
  fi
 fi
 if [[ $ACTION == ssh-key-only || $ACTION == ssh-close-port ]]; then ssh_harden_preflight; fi
 F2B_INSTALL=0
 if [[ $ACTION == fail2ban-* ]]; then
  if [[ $ACTION == fail2ban-enable || $ACTION == fail2ban-restart ]]; then
   local status; status=$(os systemctl is-enabled fail2ban 2>/dev/null || true)
   [[ $status != masked* ]] || die 'Fail2ban was masked by administrator / Fail2ban已被管理员屏蔽，请先检查'
  fi
  if has fail2ban-client; then
   os fail2ban-client -t >/dev/null || die 'existing Fail2ban configuration invalid / 已有Fail2ban配置无效，请先修复'
  elif [[ $ACTION == fail2ban-enable ]]; then
   if [[ $FAMILY == debian ]]; then need apt-get apt apt; else need dnf dnf dnf; fi
   F2B_INSTALL=1
   say 'Fail2ban is missing; after confirmation, install its server and systemd journal bindings, then enable the SSH jail.' '未安装Fail2ban；确认后将安装服务端及systemd日志依赖，再启用SSH防爆破。' warning
  else need fail2ban-client fail2ban fail2ban; fi
  if [[ $ACTION == fail2ban-restart || $ACTION == fail2ban-unban || $ACTION == fail2ban-whitelist ]]; then
   [[ -f $ROOT/etc/fail2ban/jail.d/server-guard.local ]] || die 'Enable the tool SSH protection first / 请先安装并启用本工具SSH防护'
  fi
  if [[ $ACTION == fail2ban-unban ]]; then
   os fail2ban-client status server-guard-sshd >/dev/null || die 'SSH jail is not running / SSH防护未运行'
  fi
 fi
 if [[ $ACTION == fail2ban-enable ]] || { [[ $ACTION == ssh-port || $ACTION == ssh-close-port ]] && [[ $(fail2ban_value enabled) == true ]]; }; then
  fail2ban_default_action >/dev/null
 fi
 if [[ $ACTION == fail2ban-enable && $F2B_INCREMENT == true ]] && has fail2ban-client; then
  local dump; dump=$(os fail2ban-client -d) || die 'Cannot inspect Fail2ban database configuration'
  ! grep -Eq "'dbfile',[[:space:]]*(None|'None'|':memory:')" <<< "$dump" || die 'Incremental bans require a persistent Fail2ban database / 递增封禁需要持久数据库'
 fi
 [[ $ACTION != firewall-allow || -n $PORT ]] || die '--port required'
}
install_fail2ban() (
 local masked=0 enabled
 enabled=$(os systemctl is-enabled fail2ban 2>/dev/null || true)
 [[ $enabled != masked* ]] || die 'Fail2ban was masked by administrator / Fail2ban已被管理员屏蔽，请先检查'
 if os systemctl is-active --quiet fail2ban; then die 'Fail2ban is active but its client is missing; repair the package first / Fail2ban服务运行中但客户端缺失，请先修复软件包'; fi
 install_cleanup() {
  local rc=$?
  if ((masked)); then
   if [[ $enabled != enabled ]] && has fail2ban-client; then os systemctl disable fail2ban || rc=1; fi
   os systemctl unmask --runtime fail2ban || rc=1
  fi
  exit "$rc"
 }
 trap install_cleanup EXIT
 masked=1
 os systemctl mask --runtime fail2ban || die 'cannot mask Fail2ban during installation / 无法临时屏蔽Fail2ban，停止安装'
 if [[ $FAMILY == debian ]]; then
  os apt-get update || die 'package index update failed / 软件源索引更新失败'
  DEBIAN_FRONTEND=noninteractive os apt-get -y install fail2ban python3-systemd || die 'Fail2ban installation failed / Fail2ban安装失败'
 else
  os dnf -y install fail2ban-server python3-systemd || die 'Fail2ban installation failed; check enabled repositories (EPEL on RHEL family) / 安装失败，请检查已启用的软件源，RHEL系列通常需要EPEL'
 fi
 need fail2ban-client fail2ban fail2ban-server
 # Keep the service stopped until its configuration has been prepared.
 if [[ $enabled != enabled ]]; then os systemctl disable fail2ban || die 'cannot preserve disabled Fail2ban state / 无法保留Fail2ban停用状态'; fi
 os fail2ban-client -t >/dev/null || die 'Installed Fail2ban configuration is invalid; package retained, service not started / 安装后配置校验失败，保留软件包且未启动服务，请检查其他jail配置'
 os systemctl unmask --runtime fail2ban || die 'cannot remove temporary Fail2ban mask / 无法移除Fail2ban临时屏蔽'
 masked=0
 say 'Fail2ban installed; preparing the configuration change.' 'Fail2ban已安装，正在准备配置变更。' success
)
lock_state() {
 mkdir -p "$STATE/transactions"; chmod 700 "$STATE" "$STATE/transactions"
 exec 9> "$STATE/lock"; flock -n 9 || die 'another server-guard process holds the lock'
}
valid_backup() {
 id_valid "$1" || die 'invalid backup id'
 local saved=$STATE/transactions/$1
 [[ -f $saved/meta && -f $saved/config.tar && -f $saved/services && -f $saved/checksums ]] || die 'backup incomplete'
 (cd "$saved" && sha256sum --check --status checksums) || die 'backup checksum mismatch / 备份完整性校验失败'
 if [[ $(sed -n '5p' "$saved/meta") =~ ^schema-[234]$ && $(sed -n '1p' "$saved/meta") == ssh-port ]]; then
  local f
  for f in meta full local export target target-local; do
   [[ -f $saved/selinux.$f ]] && grep -Eq "^[a-f0-9]{64}  selinux\.$f$" "$saved/checksums" || die 'SELinux snapshot incomplete / SELinux快照不完整'
  done
  if [[ $(sed -n '5p' "$saved/meta") =~ ^schema-[34]$ ]]; then
   for f in active target-active; do
    [[ -f $saved/selinux.$f ]] && grep -Eq "^[a-f0-9]{64}  selinux\.$f$" "$saved/checksums" || die 'SELinux complete context snapshot missing / SELinux完整上下文快照缺失'
   done
  fi
 fi
 tar -tf "$saved/config.tar" >/dev/null || die 'invalid configuration backup'
}
list_backups() {
 local saved transaction action backend status pending='' found=0
 [[ ! -f $STATE/pending ]] || pending=$(cat "$STATE/pending")
 say 'Backup IDs begin with their UTC creation time. Backups contain the state before each operation.' '备份编号前14位为UTC创建时间；备份保存每次操作前的状态。'
 for saved in "$STATE"/transactions/*; do
  [[ -d $saved ]] || continue
  transaction=${saved##*/}; id_valid "$transaction" || continue
  found=1
  if ! (valid_backup "$transaction") >/dev/null 2>&1; then
   ui_printf error 'id=%s integrity=invalid\n' "$transaction"
   continue
  fi
  action=$(sed -n '1p' "$saved/meta"); backend=$(sed -n '2p' "$saved/meta")
  # Do not render arbitrary backup metadata as terminal text.
  case $action in ssh-key-import|firewall-start|firewall-restart|firewall-allow|firewall-edit|firewall-delete|firewall-clear|firewall-disable|ssh-port|ssh-key-only|ssh-close-port|fail2ban-enable|fail2ban-disable|fail2ban-restart|fail2ban-unban|fail2ban-whitelist) :;; *) action=unknown;; esac
  case $backend in nftables|iptables|ufw|firewalld|none) :;; *) backend=unknown;; esac
  status=saved
  if [[ -f $STATE/audit.log ]]; then
   status=$(awk -v id="$transaction" '$3==id && $2~/^(applied|failed|retained|confirmed|rolled-back|rollback-failed)$/ {s=$2} END {print (s=="" ? "saved" : s)}' "$STATE/audit.log")
  fi
  if [[ -f $saved/result ]]; then
   local result; result=$(cat "$saved/result")
   case $result in running|applied|failed) status=$result;; esac
  fi
  [[ $transaction != "$pending" ]] || status=pending
  local tone=info
  case $status in pending|running) tone=warning;; applied|retained|confirmed) tone=success;; failed|rollback-failed) tone=error;; esac
  ui_printf "$tone" 'id=%s action=%s backend=%s status=%s integrity=ok\n' "$transaction" "$action" "$backend" "$status"
 done
 ((found)) || say 'No backups.' '暂无备份。'
}
save_services() {
 local s active enabled
 for s in nftables netfilter-persistent iptables ip6tables ufw firewalld fail2ban ssh sshd ssh.socket sshd.socket; do
  active=0; enabled=0
  os systemctl is-active --quiet "$s" && active=1
  os systemctl is-enabled --quiet "$s" && enabled=1
  printf '%s %s %s\n' "$s" "$active" "$enabled"
 done > "$TX/services"
}
snapshot() {
 local p; local -a paths=()
 for p in "${CONFIG_PATHS[@]}"; do [[ ! -e $ROOT/$p ]] || paths+=("$p"); done
 printf '%s\n' "${paths[@]}" > "$TX/paths"
 os tar --selinux -C "${ROOT:-/}" -cf "$TX/config.tar" -- "${paths[@]}"
 save_services; backend_snapshot; se_snapshot
 (
  cd "$TX"
  sha256sum meta family config.tar paths services > checksums
  if [[ $ACTION == ssh-port ]]; then sha256sum selinux.meta selinux.full selinux.local selinux.export selinux.target selinux.target-local selinux.active selinux.target-active >> checksums; fi
  case $BACKEND in
   nftables) sha256sum nft.runtime >> checksums;;
   iptables|ufw) sha256sum ipv4.runtime ipv6.runtime >> checksums;;
   firewalld) sha256sum fw.zones >> checksums; find firewalld -type f -exec sha256sum {} + >> checksums;;
  esac
 )
}
retire_legacy_recovery() {
 local unit changed=0 pending='' archived
 # Only cancel this tool's legacy jobs; never restore firewall/SSH state.
 for unit in server-guard-rollback.timer server-guard-rollback.service server-guard-boot.service; do
  [[ -f $UNITS/$unit ]] || continue
  case $unit in
   *.timer|server-guard-boot.service) os systemctl disable --now "$unit" || return;;
   *) os systemctl stop "$unit" || return;;
  esac
  changed=1
 done
 if [[ -f $STATE/pending ]]; then
  pending=$(cat "$STATE/pending") || return
  archived=$(mktemp "$STATE/legacy-pending.XXXXXXXX") || return
  mv -- "$STATE/pending" "$archived" || return
  id_valid "$pending" || pending=unknown
  printf '%s retained %s\n' "$(date -u +%FT%TZ)" "$pending" >> "$STATE/audit.log" || return
  changed=1
 fi
 if ((changed)); then
  printf 'immediate-v1\n' > "$STATE/workflow" || return
  say 'Legacy confirmation/recovery jobs retired; current settings and backups retained.' '旧确认及回退任务已停用，保留当前配置和备份。' success
 fi
}
legacy_recovery_present() {
 [[ -f $STATE/pending ]] && return 0
 if [[ -f $STATE/workflow && $(cat "$STATE/workflow") == immediate-v1 ]]; then return 1; fi
 local unit
 for unit in server-guard-rollback.timer server-guard-rollback.service server-guard-boot.service; do
  [[ ! -f $UNITS/$unit ]] || return 0
 done
 return 1
}
apply_change() (
 # The lock prevents two running operations, not successive completed changes.
 lock_state
 if legacy_recovery_present; then retire_legacy_recovery || die 'Cannot retire legacy recovery jobs / 无法停用旧回退任务'; fi
 preflight
 if ((F2B_INSTALL)); then install_fail2ban; preflight; fi
 ID=$(date -u +%Y%m%d%H%M%S)-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
 TX=$STATE/transactions/$ID; mkdir "$TX"
 printf '%s\n%s\n%s\n%s\nschema-4\n' "$ACTION" "$BACKEND" "$PORT" "${SSH_CONNECTION:-}" > "$TX/meta"
 printf '%s\n' "$FAMILY" > "$TX/family"
 operation_failed() {
  local rc=$?
  trap - EXIT
  if ((rc)); then
   printf 'failed\n' > "$TX/result"
   printf '%s failed %s %s\n' "$(date -u +%FT%TZ)" "$ID" "$ACTION" >> "$STATE/audit.log"
   say "Operation failed; no automatic rollback. Backup: $ID" "操作失败，未自动回退。备份编号：$ID" error >&2
  fi
  exit "$rc"
 }
 trap operation_failed EXIT
 snapshot
 se_labels
 printf 'running\n' > "$TX/result"
 printf '%s\n' "$ID" > "$STATE/latest"
 sync -f "$STATE"
 mutate
 if [[ $ACTION == ssh-port ]]; then se_verify || die 'SELinux verification failed / SELinux授权核对失败'; fi
 printf 'applied\n' > "$TX/result"
 printf '%s applied %s %s\n' "$(date -u +%FT%TZ)" "$ID" "$ACTION" >> "$STATE/audit.log"
 trap - EXIT
 say "Applied. Backup: $ID" "已生效。备份编号：$ID" success
)
ssh_service_preflight() {
 local socket status
 SSH_SOCKET='' SSH_SERVICE=''
 for socket in ssh.socket sshd.socket; do
  if os systemctl is-active --quiet "$socket" || os systemctl is-enabled --quiet "$socket"; then
   [[ -z $SSH_SOCKET ]] || die 'Multiple SSH sockets are enabled / 多个SSH socket冲突'
   SSH_SOCKET=$socket
  fi
 done
 if [[ -n $SSH_SOCKET ]]; then
  SSH_SERVICE=${SSH_SOCKET%.socket}.service
  [[ $(os systemctl show -p KillMode --value "$SSH_SERVICE") == process ]] || die 'Socket migration requires KillMode=process to preserve current sessions / SSH服务需使用KillMode=process才支持保留连接切换'
  [[ $(os systemctl show -p SendSIGHUP --value "$SSH_SERVICE") == no ]] || die 'Socket migration requires SendSIGHUP=no / SSH服务需关闭SendSIGHUP以保留当前会话'
  status=$(os systemctl is-enabled "$SSH_SERVICE" 2>/dev/null || true)
  [[ $status != masked* ]] || die 'SSH service was masked by administrator / SSH服务已被管理员屏蔽'
 fi
}
reload_ssh() {
 if [[ -n $SSH_SOCKET ]]; then
  say 'Switching socket activation to the SSH service; existing session processes are retained.' '正在从socket激活切换为SSH服务监听，保留现有会话进程。' warning
  os systemctl disable --now "$SSH_SOCKET"
  os systemctl disable --runtime --now "$SSH_SOCKET"
  os systemctl enable "$SSH_SERVICE"
  os systemctl restart "$SSH_SERVICE"
 elif os systemctl is-active --quiet ssh; then os systemctl reload ssh
 elif os systemctl is-active --quiet sshd; then os systemctl reload sshd
 else return 1; fi
}
ssh_port_available() {
 local output localaddr rest
 output=$(os ss -H -ltnp) || die 'Cannot inspect TCP listeners / 无法检查TCP端口占用'
 while read -r _ _ _ localaddr rest; do
  [[ ${localaddr##*:} != "$PORT" || $rest == *'"sshd"'* ]] || die "TCP port $PORT is occupied by another process / 新端口已被其他进程占用"
 done <<< "$output"
}
ssh_verify_listener() {
 local output localaddr rest attempt
 for attempt in {1..5}; do
  output=$(os ss -H -ltnp) || return 1
  while read -r _ _ _ localaddr rest; do
   [[ ${localaddr##*:} != "$PORT" || $rest != *'"sshd"'* ]] || return 0
  done <<< "$output"
  sleep 1
 done
 die "SSH did not listen on TCP $PORT / SSH新端口未监听，请保留当前连接检查"
}
# Sensitive SSH changes require evidence from this process's live SSH ancestry,
# not an environment variable or a user-entered acknowledgement alone.
ssh_login_proof() {
 local pid=$$ comm parent records match depth
 SSH_LOGIN_USER='' SSH_LOGIN_FINGERPRINT=''
 for ((depth=0; depth<64 && pid>1; depth++)); do
  comm=$(os ps -p "$pid" -o comm=) || die 'Cannot inspect SSH ancestry / 无法检查SSH会话进程'
  comm=${comm//[[:space:]]/}
  if [[ $comm == sshd || $comm == sshd-session ]]; then
   records=$(os journalctl -b --since '5 minutes ago' --no-pager -o cat "_PID=$pid") || die 'Cannot read SSH authentication journal / 无法读取SSH认证日志'
   match=$(awk -v ip="$CLIENT" -v port="$CLIENT_PORT" -v action="$ACTION" '
    $1=="Accepted" && $3=="for" && $5=="from" && $6==ip && $7=="port" && $8==port && $9 ~ /^ssh2:?$/ {
     if (action=="ssh-key-only") {
      if ($2=="publickey" && $10 ~ /^(ED25519|RSA|ECDSA)$/ && $11 ~ /^SHA256:[A-Za-z0-9+\/]+$/) print $4, $11
     } else if ($2 ~ /^(publickey|password|keyboard-interactive\/pam)$/) print $4, "-"
    }' <<< "$records")
   if [[ -n $match && $match != *$'\n'* ]]; then
    read -r SSH_LOGIN_USER SSH_LOGIN_FINGERPRINT <<< "$match"
    [[ $SSH_LOGIN_USER =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || die 'Unsupported SSH account name / 不支持此SSH用户名'
    return 0
   fi
  fi
  parent=$(os ps -p "$pid" -o ppid=) || die 'Cannot inspect SSH parent / 无法检查SSH父进程'
  parent=${parent//[[:space:]]/}
  [[ $parent =~ ^[0-9]+$ && $parent != "$pid" ]] || die 'Invalid SSH ancestry / SSH进程链无效'
  pid=$parent
 done
 die 'Open a NEW direct SSH connection within five minutes (public key required for key-only), then run this action there; journal evidence is required. Do not use tmux/screen or a reused multiplexed connection. / 请在5分钟内新建独立SSH连接后执行；仅密钥操作必须用公钥登录，需有journal认证记录。勿使用tmux/screen或复用旧连接。'
}
ssh_scan_config() {
 # Read-only traversal. Refuse Match rather than silently leaving an exception
 # that re-enables passwords; never rewrite administrator Include files.
 local file=$1 depth=${2:-0} line keyword pattern included
 local -a words
 ((depth < 16)) || die 'SSH Include cycle/depth refused / SSH Include嵌套过深或循环'
 [[ -f $file && -r $file ]] || die 'Unreadable SSH configuration / SSH配置不可读'
 while IFS= read -r line || [[ -n $line ]]; do
  line=${line%%#*}; line=${line/=/ }
  read -r -a words <<< "$line"; ((${#words[@]})) || continue
  keyword=${words[0],,}
  [[ $keyword != match ]] || die 'Match configuration needs manual review before key-only mode / 存在Match条件配置，请人工整理后再启用仅密钥登录'
  [[ $keyword == include ]] || continue
  for pattern in "${words[@]:1}"; do
   [[ $pattern != *[\"\'\\]* ]] || die 'Quoted/escaped SSH Include is unsupported / 暂不支持引号或转义的SSH Include路径'
   [[ $pattern == /* ]] || pattern=/etc/ssh/$pattern
   while IFS= read -r included; do ssh_scan_config "$included" "$((depth+1))"; done < <(compgen -G "$ROOT$pattern" || true)
  done
 done < "$file"
}
ssh_effective() {
 os sshd -T -f "$1" -C "user=$SSH_LOGIN_USER,addr=$CLIENT,host=$CLIENT,laddr=$SERVER,lport=$SESSION_PORT"
}
ssh_key_still_authorized() {
 local effective=$1 account name password uid gid gecos homedir shell paths path entry info owner mode fingerprints found=0
 account=$(os getent passwd "$SSH_LOGIN_USER") || die 'SSH account not found / SSH用户不存在'
 IFS=: read -r name password uid gid gecos homedir shell <<< "$account"
 [[ $name == "$SSH_LOGIN_USER" && $uid =~ ^[0-9]+$ && $homedir == /* ]] || die 'Unsupported SSH account / SSH用户信息无效'
 paths=$(awk '$1=="authorizedkeysfile" {$1=""; sub(/^ /,""); print}' <<< "$effective")
 [[ -n $paths && $paths != none ]] || die 'A local authorized_keys file is required / 需要本地authorized_keys文件'
 for path in $paths; do
  path=${path//%h/$homedir}; path=${path//%u/$name}; path=${path//%U/$uid}
  [[ $path != *%* ]] || die 'Unsupported AuthorizedKeysFile token / 不支持此公钥路径占位符'
  [[ $path == /* ]] || path=$homedir/$path
  path=$ROOT$path
  [[ -f $path ]] || continue
  [[ $(realpath -e -- "$path") == "$path" ]] || die 'Symlink/noncanonical key path refused / 公钥路径不可为符号链接或非规范路径'
  entry=$path
  while [[ $entry != "${ROOT:-/}" ]]; do
   info=$(os stat -c '%u %a' -- "$entry") || die 'Cannot check key permissions / 无法检查公钥权限'
   read -r owner mode <<< "$info"
   [[ ($owner == 0 || $owner == "$uid") && $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0022) == 0 )) || die 'Unsafe authorized_keys ownership/permissions / 公钥或上级目录的属主、写入权限不安全'
   entry=${entry%/*}; [[ -n $entry ]] || entry=/
  done
  fingerprints=$(os ssh-keygen -l -E sha256 -f "$path") || die 'Cannot validate authorized_keys / 无法校验公钥文件'
  if awk -v fp="$SSH_LOGIN_FINGERPRINT" '$2==fp {found=1} END {exit !found}' <<< "$fingerprints"; then found=1; fi
 done
 ((found)) || die 'The key used for this login is no longer in authorized_keys / 当前登录使用的公钥不在有效authorized_keys文件中'
}
ssh_harden_candidate() {
 if [[ $ACTION == ssh-key-only ]]; then
  printf '%s\n' '# VPS Guard: public key authentication only' 'AuthenticationMethods publickey' 'PubkeyAuthentication yes' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' 'ChallengeResponseAuthentication no'
  # No Match blocks are supported by this action, including in Include files.
  awk 'tolower($0) ~ /^[[:space:]]*(authenticationmethods|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication)([[:space:]]|=)/ {next} $0=="# VPS Guard: public key authentication only" {next} {print}' "$ROOT/etc/ssh/sshd_config"
 else
  local p
  for p in "${PORTS[@]}"; do printf 'Port %s\n' "$p"; done
  awk 'tolower($0) ~ /^[[:space:]]*match[[:space:]]/ {matched=1} !matched && tolower($0) ~ /^[[:space:]]*port([[:space:]]|=)/ {next} {print}' "$ROOT/etc/ssh/sshd_config"
 fi
}
ssh_harden_preflight() {
 local service pid command effective candidate p rootpolicy enforcement
 [[ $SCOPE == owned && -z $BACKEND_REQUEST ]] || die 'SSH hardening takes no scope/backend override / SSH加固不接受scope/backend覆盖'
 enforcement=$(se_mode && printf '%s' "$SE_MODE") || die 'Cannot determine SELinux mode / 无法判断SELinux状态'
 SSH_METADATA_FORMAT='%u:%g:%a'
 [[ $enforcement == Disabled ]] || SSH_METADATA_FORMAT+=':%C'
 ssh_service_preflight
 [[ -z $SSH_SOCKET ]] || die 'Use SSH menu (3 -> 3) to migrate socket activation first / 请先在“SSH 与公钥管理”（3→3）切换SSH socket激活模式'
 SSH_SERVICE=''
 for service in ssh sshd; do
  if os systemctl is-active --quiet "$service"; then SSH_SERVICE=$service; break; fi
 done
 [[ -n $SSH_SERVICE ]] || die 'No active SSH service / 未找到运行中的SSH服务'
 pid=$(os systemctl show -p MainPID --value "$SSH_SERVICE")
 [[ $pid =~ ^[1-9][0-9]*$ ]] || die 'Cannot identify SSH service / 无法识别SSH服务进程'
 command=$(os ps -ww -p "$pid" -o args=) || die 'Cannot inspect SSH invocation / 无法检查SSH启动参数'
 [[ $command == *sshd* && ! $command =~ (^|[[:space:]])-[^[:space:]]*[fop] ]] || die 'Custom SSH -f/-o/-p options require manual review / 自定义SSH启动配置或端口参数需人工处理'
 ssh_login_proof
 if [[ $ACTION == ssh-key-only ]]; then
  ssh_scan_config "$ROOT/etc/ssh/sshd_config"
  effective=$(ssh_effective "$ROOT/etc/ssh/sshd_config") || die 'Cannot evaluate SSH authentication / 无法读取SSH认证配置'
  rootpolicy=$(awk '$1=="permitrootlogin" {print $2}' <<< "$effective")
  [[ $SSH_LOGIN_USER != root || $rootpolicy == yes || $rootpolicy == prohibit-password || $rootpolicy == without-password ]] || die 'Root key login is restricted by existing policy / 现有配置限制root密钥登录'
  ssh_key_still_authorized "$effective"
 else
  [[ -n $PORT && $PORT != "$SESSION_PORT" ]] || die 'Cannot close the current SSH port; connect through the new port first / 不可关闭当前连接端口，请先从新端口登录'
  protected_port "$PORT" || die 'The old port is not an identified SSH port / 旧端口不是已识别的SSH端口'
  local -a retained=()
  for p in "${PORTS[@]}"; do [[ $p == "$PORT" ]] || retained+=("$p"); done
  PORTS=("${retained[@]}"); PROTECTED_PORTS=("${retained[@]}")
  SSH_REMOVE_OWNED=0
  if backend_port_owned "$PORT"; then SSH_REMOVE_OWNED=1; fi
  if [[ -f $ROOT/etc/fail2ban/jail.d/server-guard.local ]]; then
   need fail2ban-client fail2ban fail2ban-server
   os fail2ban-client -t >/dev/null || die 'Fix Fail2ban configuration first / 请先修复Fail2ban配置'
  fi
 fi
 candidate=$(ssh_harden_candidate)
 os sshd -t -f /dev/stdin <<< "$candidate" || die 'Candidate SSH configuration invalid / 候选SSH配置无效'
 effective=$(ssh_effective /dev/stdin <<< "$candidate") || die 'Cannot evaluate candidate SSH configuration / 无法核对候选SSH配置'
 awk -v server="$SERVER" -v port="$SESSION_PORT" '
  $1=="listenaddress" {
   endpoint=$2; sub(/^.*:/,"",endpoint); if(endpoint!=port) next
   address=$2; sub(/:[^:]*$/,"",address); gsub(/[\[\]]/,"",address)
   if(address==server || (index(server,":")==0 && address=="0.0.0.0") || (index(server,":")>0 && address=="::")) found=1
  } END {exit !found}' <<< "$effective" || die 'Candidate would lose the current SSH address/port / 候选配置不会监听当前SSH地址和端口'
 if [[ $ACTION == ssh-key-only ]]; then
  for p in 'authenticationmethods publickey' 'pubkeyauthentication yes' 'passwordauthentication no' 'kbdinteractiveauthentication no'; do
   grep -qx "$p" <<< "$effective" || die 'Key-only configuration was overridden / 仅密钥配置被其他设置覆盖'
  done
 else
  ! awk -v p="$PORT" '$1=="port" && $2==p {found=1} $1=="listenaddress" && $2 ~ (":" p "$") {found=1} END {exit !found}' <<< "$effective" || die 'Old port remains in Include/ListenAddress configuration; edit it manually first / Include或ListenAddress仍指定旧端口，请先人工整理'
  grep -qx "port $SESSION_PORT" <<< "$effective" || die 'Candidate loses current SSH port / 候选配置缺少当前连接端口'
 fi
 SSH_CANDIDATE=$candidate
}
ssh_harden_apply() {
 # Preflight ran again under the operation lock. No restart/socket conversion:
 # reload preserves established sessions. Prepare on the same filesystem with
 # the existing metadata, then rename; never truncate the live config in place.
 local staged original_metadata staged_metadata
 printf '%s\n' "$SSH_CANDIDATE" > "$TX/sshd.new"
 os sshd -t -f "$TX/sshd.new"
 staged=$(mktemp "$ROOT/etc/ssh/.server-guard.XXXXXXXX")
 if ! cp --preserve=all -- "$ROOT/etc/ssh/sshd_config" "$staged" ||
    ! cat "$TX/sshd.new" > "$staged" || ! os sshd -t -f "$staged" ||
    ! original_metadata=$(stat -c "$SSH_METADATA_FORMAT" "$ROOT/etc/ssh/sshd_config") ||
    ! staged_metadata=$(stat -c "$SSH_METADATA_FORMAT" "$staged") ||
    [[ $original_metadata != "$staged_metadata" ]] ||
    ! mv -f -- "$staged" "$ROOT/etc/ssh/sshd_config"; then
  rm -f -- "$staged"
  die 'Cannot install validated SSH configuration / 无法写入已校验的SSH配置'
 fi
 os systemctl reload "$SSH_SERVICE"
 ( PORT=$SESSION_PORT; ssh_verify_listener )
 if [[ $ACTION == ssh-close-port ]]; then
  local output localaddr rest attempt closed=0
  for attempt in {1..5}; do
   output=$(os ss -H -ltnp) || die 'Cannot verify closed port / 无法核对旧端口'
   closed=1
   while read -r _ _ _ localaddr rest; do
    if [[ ${localaddr##*:} == "$PORT" ]]; then closed=0; fi
   done <<< "$output"
   ((closed)) && break
   sleep 1
  done
  ((closed)) || die 'Old TCP port still listening; firewall was not removed / 旧TCP端口仍有监听，尚未删除防火墙放行'
  if ((SSH_REMOVE_OWNED)); then ( ACTION=firewall-delete; backend_change );
  else say 'No consistently tool-owned rule to remove; external firewall/security-group rules remain.' '旧端口没有可安全删除的完整自有规则；外部防火墙及云安全组规则保持原样。' warning; fi
  # The firewall write uses the pre-operation snapshot; finish it before
  # rebuilding Fail2ban actions or it would restore their stale port rules.
  fail2ban_sync_ssh
  say 'Old SSH listener closed; current SSH port retained.' '旧SSH监听已关闭，保留当前SSH端口。' success
 else
  say 'Public-key-only authentication enabled. Keep this session and verify another fresh login.' '已启用仅公钥认证；请保留当前连接，再验证一次全新登录。' success
 fi
}
fail2ban_value() {
 local key=$1 file=$ROOT/etc/fail2ban/jail.d/server-guard.local
 [[ -f $file ]] || return 0
 awk -v key="$key" '
  function clean(part) {sub(/[[:space:]]+;.*$/,"",part); sub(/[[:space:]]*$/,"",part); return part}
  function emit() {
   if(!selected)return
   sub(/^[[:space:]]*/,"",value)
   sub(/[[:space:]]*$/,"",value)
   if(key=="enabled") {value=tolower(value); if(value ~ /^(1|yes|on)$/)value="true"; if(value ~ /^(0|no|off)$/)value="false"}
   print value; selected=0
  }
  /^[[:space:]]*([#;]|$)/ {next}
  {
   match($0,/^[[:space:]]*/); indent=RLENGTH
   if(selected && indent>option_indent) {part=$0; sub(/^[[:space:]]*/,"",part); value=value " " clean(part); next}
   emit()
  }
  /^[[:space:]]*\[/ {section=$0; sub(/^[[:space:]]*/,"",section); sub(/\].*$/,"]",section); own=(section=="[server-guard-sshd]")}
  own && /^[[:space:]]*[^#;][^=]*=/ {name=$0; sub(/=.*/,"",name); gsub(/[[:space:]]/,"",name); if(name==key){value=$0; sub(/^[^=]*=[[:space:]]*/,"",value); value=clean(value); selected=1; option_indent=indent}}
  END {emit()}
 ' "$file"
}
fail2ban_default_action() {
 # Preserve explicit administrator actions; otherwise avoid distro defaults whose
 # executable may be absent even though fail2ban-client -t and jail status pass.
 [[ -z $(fail2ban_value action) && -z $(fail2ban_value banaction) ]] || return 0
 if has nft; then printf '%s\n' nftables-multiport
 elif has iptables && has ip6tables; then printf '%s\n' iptables-multiport
 else die 'No usable Fail2ban ban command; install nftables or both iptables/ip6tables first / 缺少可用的封禁命令，请先安装nftables或iptables/ip6tables'; fi
}
fail2ban_update() {
 local mode=$1 file=$ROOT/etc/fail2ban/jail.d/server-guard.local enabled ignore key value default_action=''
 mkdir -p "${file%/*}"
 enabled=$(fail2ban_value enabled); enabled=${enabled:-false}; enabled=${enabled,,}
 case $mode in enable) enabled=true;; disable) enabled=false;; esac
 if [[ $enabled == true ]]; then default_action=$(fail2ban_default_action); fi
 ignore=$(fail2ban_value ignoreip)
 ignore="${ignore:+$ignore }127.0.0.1/8 ::1 $CLIENT"
 [[ $mode != whitelist ]] || ignore+=" $TARGET_IP"
 ignore=$(awk '{for(i=1;i<=NF;i++)if(!seen[$i]++){printf "%s%s",sep,$i;sep=" "}} END {print ""}' <<< "$ignore")
 if [[ -f $file ]]; then
  # Preserve other sections and every unknown setting in the tool jail.
  awk '/^[[:space:]]*\[/ {section=$0; sub(/^[[:space:]]*/,"",section); sub(/\].*$/,"]",section); own=(section=="[server-guard-sshd]")} !own' "$file" > "$TX/fail2ban.new"
  awk '
   /^[[:space:]]*\[/ {section=$0; sub(/^[[:space:]]*/,"",section); sub(/\].*$/,"]",section); own=(section=="[server-guard-sshd]"); skip=0; next}
   !own {next}
   /^[[:space:]]*([#;]|$)/ {print; next}
   {
    match($0,/^[[:space:]]*/); indent=RLENGTH
    if(skip && indent>option_indent)next
    skip=0
    if($0 ~ /^[[:space:]]*(filter|backend|enabled|port|ignoreip)[[:space:]]*=/) {skip=1; option_indent=indent; next}
    print
   }
  ' "$file" > "$TX/fail2ban.policy"
 else : > "$TX/fail2ban.new"; : > "$TX/fail2ban.policy"; fi
 {
  printf '\n[server-guard-sshd]\nfilter = sshd\nbackend = systemd\nenabled = %s\n' "$enabled"
  printf 'port = %s\nignoreip = %s\n' "$(IFS=,; echo "${PORTS[*]}")" "$ignore"
  cat "$TX/fail2ban.policy"
  [[ -z $default_action ]] || printf 'banaction = %s\n' "$default_action"
 } >> "$TX/fail2ban.new"
 for key in maxretry findtime bantime bantime.increment bantime.factor bantime.maxtime; do
  case $key in
   maxretry) value=$F2B_MAXRETRY;; findtime) value=$F2B_FINDTIME;; bantime) value=$F2B_BANTIME;;
   bantime.increment) value=${F2B_INCREMENT:-};;
   bantime.factor) value=${F2B_FACTOR:-}; [[ -n $value || ${F2B_INCREMENT:-} != true || -n $(fail2ban_value "$key") ]] || value=1;;
   bantime.maxtime) value=${F2B_MAXTIME:-}; [[ -n $value || ${F2B_INCREMENT:-} != true || -n $(fail2ban_value "$key") ]] || value=604800;;
  esac
  local pattern=${key//./\\.}
  if [[ -z $value && $mode == enable ]] && ! grep -Eq "^[[:space:]]*$pattern[[:space:]]*=" "$TX/fail2ban.policy"; then
   case $key in maxretry) value=5;; findtime) value=600;; bantime) value=3600;; esac
  fi
  if [[ -n $value ]]; then
   # The appended jail is last; remove only its previous value.
   awk -v key="$key" '
    /^[[:space:]]*\[/ {section=$0; sub(/^[[:space:]]*/,"",section); sub(/\].*$/,"]",section); own=(section=="[server-guard-sshd]"); skip=0}
    /^[[:space:]]*([#;]|$)/ {print; next}
    {
     match($0,/^[[:space:]]*/); indent=RLENGTH
     if(skip && indent>option_indent)next
     skip=0
     option=$0; sub(/=.*/,"",option); gsub(/[[:space:]]/,"",option)
     if(own && index($0,"=") && option==key) {skip=1; option_indent=indent; next}
     print
    }
   ' "$TX/fail2ban.new" > "$TX/fail2ban.edit"
   mv "$TX/fail2ban.edit" "$TX/fail2ban.new"
   printf '%s = %s\n' "$key" "$value" >> "$TX/fail2ban.new"
  fi
 done
 cat "$TX/fail2ban.new" > "$file"
 os fail2ban-client -t >/dev/null || die 'Fail2ban configuration validation failed / Fail2ban配置校验失败'
}
fail2ban_ready() {
 local attempt
 for attempt in {1..10}; do
  if os fail2ban-client status server-guard-sshd >/dev/null 2>&1; then return 0; fi
  sleep 1
 done
 die 'Fail2ban SSH jail did not start / Fail2ban SSH防护未启动'
}
fail2ban_sync_ssh() {
 local file=$ROOT/etc/fail2ban/jail.d/server-guard.local
 if [[ ! -f $file ]]; then
  say 'Tool Fail2ban jail is not configured; enable it from Fail2ban menu (4 -> 2). Check other SSH jails separately.' '尚未配置本工具Fail2ban防护；可在“Fail2ban 防护”（4→2）启用，其他jail请自行检查端口。' warning
  return 0
 fi
 say 'Synchronizing Fail2ban SSH ports.' '正在同步Fail2ban SSH防护端口。'
 fail2ban_update sync
 if os systemctl is-active --quiet fail2ban && [[ $(fail2ban_value enabled) == true ]]; then
  # A plain reload can update the reported port without rebuilding existing
  # action rules. Restart only this jail, retaining unexpired persistent bans.
  os fail2ban-client reload --restart server-guard-sshd
  [[ $(fail2ban_value enabled) != true ]] || fail2ban_ready
 else say 'Fail2ban port configuration saved; protection activation is unchanged.' 'Fail2ban端口已保存，保留原防护启停状态。' warning; fi
}
fail2ban_status() {
 if ! has fail2ban-client; then say 'Fail2ban: not installed. Use Fail2ban menu (4 -> 2) to install and enable protection.' 'Fail2ban：未安装，可在“Fail2ban 防护”（4→2）安装并启用防护。' warning; return 0; fi
 if ! os systemctl is-active --quiet fail2ban; then say 'Fail2ban: service stopped.' 'Fail2ban：服务未运行。' warning; return 0; fi
 say 'Fail2ban: service active.' 'Fail2ban：服务运行中。' success
 if os fail2ban-client status server-guard-sshd; then
  say 'Tool SSH jail is running.' '本工具 jail 运行中。' success
  local key value
  for key in port maxretry findtime bantime bantime.increment bantime.factor bantime.maxtime ignoreip; do value=$(fail2ban_value "$key"); ui_printf info '%s = %s\n' "$key" "${value:-inherit}"; done
 else say 'This tool SSH jail is not running. Enable it from Fail2ban menu (4 -> 2).' '本工具SSH防护未运行，可在“Fail2ban 防护”（4→2）启用。' warning; fi
}
fail2ban_logs() {
 need journalctl systemd systemd
 os journalctl -u fail2ban --no-pager -n 80 || die 'Cannot read Fail2ban journal / 无法读取Fail2ban日志'
 if [[ -f $ROOT/var/log/fail2ban.log ]]; then
  say 'Recent file log (last 40 lines):' '最近文件日志（40行）：'
  tail -n 40 -- "$ROOT/var/log/fail2ban.log"
 fi
}
mutate() {
 if [[ $ACTION == ssh-key-import ]]; then key_install; return; fi
 if [[ $ACTION == ssh-key-only || $ACTION == ssh-close-port ]]; then ssh_harden_apply; return; fi
 if [[ $ACTION == ssh-port ]]; then
  local p
  {
   for p in "${PORTS[@]}"; do printf 'Port %s\n' "$p"; done
   # Normalize global Port directives instead of growing duplicate headers on
   # every operation. Keep Include, comments and Match sections unchanged.
   awk 'tolower($0) ~ /^[[:space:]]*match[[:space:]]/ {matched=1} !matched && tolower($0) ~ /^[[:space:]]*port([[:space:]]|=)/ {next} {print}' "$ROOT/etc/ssh/sshd_config"
  } > "$TX/sshd.new"
  os sshd -t -f "$TX/sshd.new"
  se_apply
 fi
 backend_change
 case $ACTION in
  ssh-port)
   # Prepend global Ports before any Include/Match; preserve all existing ports.
   cp -- "$TX/sshd.new" "$ROOT/etc/ssh/sshd_config"
   se_restore_context
   os sshd -t -f "$ROOT/etc/ssh/sshd_config"
   say 'Reloading SSH and checking its new listener.' '正在重载SSH并核对新端口监听。'
   reload_ssh
   ssh_verify_listener
   fail2ban_sync_ssh
   say "SSH TCP $PORT is listening; previous SSH ports remain available." "SSH TCP $PORT 已监听，原SSH端口继续保留；请在云安全组放行新端口。" success;;
  fail2ban-enable|fail2ban-disable)
   fail2ban_update "${ACTION#fail2ban-}"
   if [[ $ACTION == fail2ban-enable ]]; then
    os systemctl enable fail2ban
    if os systemctl is-active --quiet fail2ban; then
     os fail2ban-client reload --restart --if-exists server-guard-sshd
    else os systemctl start fail2ban; fi
    fail2ban_ready
   elif os systemctl is-active --quiet fail2ban; then os fail2ban-client reload --if-exists server-guard-sshd; fi;;
  fail2ban-restart)
   os systemctl restart fail2ban
   [[ $(fail2ban_value enabled) != true ]] || fail2ban_ready;;
  fail2ban-unban) os fail2ban-client set server-guard-sshd unbanip "$TARGET_IP";;
  fail2ban-whitelist)
   fail2ban_update whitelist
   if os systemctl is-active --quiet fail2ban && [[ $(fail2ban_value enabled) == true ]]; then
    os fail2ban-client reload server-guard-sshd
    if [[ $(fail2ban_value enabled) == true ]]; then fail2ban_ready; os fail2ban-client set server-guard-sshd unbanip "$TARGET_IP"; fi
   fi;;
 esac
}
key_target() {
 local account name password gecos homedir shell effective paths path found=0 entry owner mode
 account=$(os getent passwd "$KEY_USER") || die 'Target account not found / 目标账户不存在'
 IFS=: read -r name password KEY_UID KEY_GID gecos homedir shell <<< "$account"
 [[ $name == "$KEY_USER" && $KEY_UID =~ ^[0-9]+$ && $KEY_GID =~ ^[0-9]+$ && $homedir == /* && $homedir != / && $account != *$'\n'* ]] || die 'Invalid target account'
 need ssh-keygen openssh-client openssh-clients
 # Imports require an unambiguous global local-file authorization path.
 [[ $ACTION != ssh-key-import ]] || ssh_scan_config "$ROOT/etc/ssh/sshd_config"
 effective=$(os sshd -T -f "$ROOT/etc/ssh/sshd_config") || die 'Cannot read SSH configuration'
 paths=$(awk '$1=="authorizedkeysfile" {$1=""; print}' <<< "$effective")
 KEY_DIR=$ROOT$homedir/.ssh; KEY_TARGET=$KEY_DIR/authorized_keys
 for path in $paths; do
  path=${path//%h/$homedir}; path=${path//%u/$name}; path=${path//%U/$KEY_UID}
  [[ $path == /* ]] || path=$homedir/$path
  [[ $path != "$homedir/.ssh/authorized_keys" ]] || found=1
 done
 ((found)) || die 'The account standard authorized_keys path is not enabled in SSH configuration / SSH未启用该账户的标准公钥路径'
 if [[ $ACTION == ssh-key-import ]]; then
  se_mode
  [[ $SE_MODE == Disabled ]] || need restorecon policycoreutils policycoreutils
 fi
 [[ -d $ROOT$homedir && ! -L $ROOT$homedir ]] || die 'Account homedir directory is missing or linked'
 [[ ! -e $KEY_DIR || -d $KEY_DIR ]] && [[ ! -e $KEY_TARGET || -f $KEY_TARGET ]] || die 'Public key target must be a directory and regular file'
 for entry in "$ROOT$homedir" "$KEY_DIR" "$KEY_TARGET"; do
  [[ ! -L $entry ]] || die 'Linked public key path refused'
  [[ -e $entry ]] || continue
  [[ $(realpath -e -- "$entry") == "$entry" ]] || die 'Noncanonical public key path refused'
  while [[ $entry != "${ROOT:-/}" ]]; do
   read -r owner mode <<< "$(stat -c '%u %a' -- "$entry")"
   [[ ($owner == 0 || $owner == "$KEY_UID") && $mode =~ ^[0-7]{3,4}$ ]] && (((8#$mode & 8#022)==0)) || die 'Unsafe public key path ownership or permissions / 公钥路径属主或权限不安全'
   entry=${entry%/*}; [[ -n $entry ]] || entry=/
  done
 done
 BACKEND=none
 CONFIG_PATHS=(etc/ssh/sshd_config "${KEY_TARGET#"$ROOT"/}")
}
key_fingerprints() {
 local file=$1 line result number=0
 while IFS= read -r line || [[ -n $line ]]; do
  number=$((number+1))
  [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
  printf '%s\n' "$line" > "$KEY_WORK/line"
  if result=$(os ssh-keygen -l -E sha256 -f "$KEY_WORK/line" 2>/dev/null); then
   printf 'line=%s %s\n' "$number" "$result" | tr -d '\000-\010\013-\037\177'
  else ui_printf warning 'line=%s invalid public key / 无效公钥行\n' "$number"; fi
 done < "$file"
}
key_prepare() {
 local url=$KEY_URL line type data rest fingerprint count=0
 if [[ -n $KEY_GITHUB ]]; then url=https://github.com/$KEY_GITHUB.keys; fi
 if [[ -n $KEY_FILE ]]; then
  [[ -f $KEY_FILE && -r $KEY_FILE ]] || die 'Cannot read public key source file'
  [[ $(stat -c %s -- "$KEY_FILE") -le 262144 ]] || die 'Public key source is too large'
  cp -- "$KEY_FILE" "$KEY_WORK/source"
 else
  need curl curl curl
  os curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 45 --max-filesize 262144 --output "$KEY_WORK/source" -- "$url" || die 'Public key download failed / 公钥下载失败'
 fi
 [[ $(stat -c %s "$KEY_WORK/source") -le 262144 ]] || die 'Public key source is too large'
 LC_ALL=C tr -d '\000-\010\013\014\016-\037\177' < "$KEY_WORK/source" > "$KEY_WORK/text"
 cmp -s "$KEY_WORK/source" "$KEY_WORK/text" || die 'Control characters in public key source'
 KEY_SOURCE_HASH=$(sha256sum "$KEY_WORK/source"); KEY_SOURCE_HASH=${KEY_SOURCE_HASH%% *}
 [[ -z $KEY_DIGEST || $KEY_DIGEST == "$KEY_SOURCE_HASH" ]] || die 'Public key source changed since preview / 公钥来源在预览后发生变化，请重新预览'
 : > "$KEY_WORK/validated"
 : > "$KEY_WORK/fingerprints"
 while IFS= read -r line || [[ -n $line ]]; do
  line=${line%$'\r'}
  [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
  [[ ! ${line//$'\t'/} =~ [[:cntrl:]] ]] || die 'Control characters in public key source'
  read -r type data rest <<< "$line"
  case $type in ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) :;; *) die 'Import plain public keys without options or certificates / 请导入无选项前缀的普通公钥，不能导入私钥或证书';; esac
  printf '%s\n' "$line" > "$KEY_WORK/line"
  fingerprint=$(os ssh-keygen -l -E sha256 -f "$KEY_WORK/line") || die 'Invalid public key in source / 来源包含无效公钥，未导入'
  [[ $fingerprint != *$'\n'* ]] || die 'Expected one public key per line'
  fingerprint=$(awk '{print $2}' <<< "$fingerprint")
  if ! grep -Fxq "$fingerprint" "$KEY_WORK/fingerprints"; then
   printf '%s\n' "$fingerprint" >> "$KEY_WORK/fingerprints"
   printf '%s\n' "$line" >> "$KEY_WORK/validated"
   count=$((count+1))
  fi
 done < "$KEY_WORK/source"
 ((count)) || die 'No valid public keys in source / 来源没有有效公钥'
 ui_printf info 'user=%s target=%s keys=%s\nkey-source-sha256=%s\n' "$KEY_USER" "${KEY_TARGET#"$ROOT"}" "$count" "$KEY_SOURCE_HASH"
 key_fingerprints "$KEY_WORK/validated"
}
key_install() (
 local candidate='' fingerprint line added=0
 trap '[[ -z $candidate ]] || rm -f -- "$candidate"' EXIT
 : > "$KEY_WORK/existing"
 if [[ -f $KEY_TARGET ]]; then
  os ssh-keygen -l -E sha256 -f "$KEY_TARGET" 2>/dev/null | awk '{print $2}' > "$KEY_WORK/existing" || true
 fi
 : > "$KEY_WORK/append"
 while IFS= read -r line; do
  printf '%s\n' "$line" > "$KEY_WORK/line"
  fingerprint=$(os ssh-keygen -l -E sha256 -f "$KEY_WORK/line" | awk '{print $2}')
  if ! grep -Fxq "$fingerprint" "$KEY_WORK/existing"; then
   printf '%s\n' "$line" >> "$KEY_WORK/append"
   added=$((added+1))
  fi
 done < "$KEY_WORK/validated"
 if ((added)); then
  [[ -d $KEY_DIR ]] || install -d -m 700 -o "$KEY_UID" -g "$KEY_GID" -- "$KEY_DIR"
  candidate=$(mktemp "$KEY_DIR/.server-guard.XXXXXXXX")
  if [[ -f $KEY_TARGET ]]; then cp --preserve=all -- "$KEY_TARGET" "$candidate"
  else chown "$KEY_UID:$KEY_GID" "$candidate"; chmod 600 "$candidate"; fi
  [[ ! -s $candidate ]] || printf '\n' >> "$candidate"
  cat "$KEY_WORK/append" >> "$candidate"
  mv -T -- "$candidate" "$KEY_TARGET"; candidate=''
  se_mode
  [[ $SE_MODE == Disabled ]] || os restorecon "$KEY_DIR" "$KEY_TARGET"
 fi
 ui_printf success 'Added public keys / 新增公钥：%s\n' "$added"
 say 'Keep this session and verify a new key login before using key-only mode.' '请保留当前连接并验证全新密钥登录，再启用仅密钥登录。' warning
)
key_command() (
 KEY_WORK=$(mktemp -d)
 trap 'rm -rf -- "$KEY_WORK"' EXIT
 secure_paths; key_target
 if [[ $MODE == ssh-keys ]]; then
  ui_printf info 'user=%s target=%s\n' "$KEY_USER" "${KEY_TARGET#"$ROOT"}"
  if [[ -f $KEY_TARGET ]]; then key_fingerprints "$KEY_TARGET"; else say 'No authorized_keys file.' '尚无authorized_keys文件。'; fi
 else
  key_prepare
  if [[ $MODE == plan || $DRY == 1 ]]; then
   say 'Append validated keys, preserving current authorizations. No files changed.' '仅预览：追加已校验公钥，保留现有授权；未修改文件。'
  else
   [[ $APPLY == 1 ]] || die 'key import requires --apply'
   apply_change
  fi
 fi
)
menu_invoke() { bash "$HERE/server-guard.sh" "$@" --lang "$LANGUAGE"; }
menu_read() { IFS= read -r REPLY; }
menu_pause() {
 # Pause only on an interactive terminal so piped/scripted invocations do not block.
 [[ -t 0 && -t 1 ]] || return 0
 if [[ $LANGUAGE == en ]]; then ui_printf muted '\nPress Enter to continue... '
 else ui_printf muted '\n按回车键继续... '; fi
 menu_read || true
}
menu_confirm() {
 while :; do
  if [[ $LANGUAGE == en ]]; then ui_printf warning '%s [y/N] (default: No): ' "$1"; else ui_printf warning '%s [y/N]（默认否）：' "$2"; fi
  menu_read || return 1
  case ${REPLY,,} in
   y) return 0;;
   n|'') return 1;;
   *) say 'Please enter Y or N.' '请输入 Y 或 N。' warning;;
  esac
 done
}
menu_ports() {
 local output kind protocol port line
 output=$(menu_invoke ports) || return 1
 while IFS= read -r line; do
  if [[ $line == backend=* ]]; then
   if [[ $LANGUAGE == en ]]; then ui_printf info 'Firewall backend: %s\n' "${line#backend=}"; else ui_printf info '防火墙后端：%s\n' "${line#backend=}"; fi
   continue
  fi
  if [[ $line == firewall-state=* ]]; then
   local tone=warning; [[ ${line#firewall-state=} != active ]] || tone=success
   if [[ $LANGUAGE == en ]]; then ui_printf "$tone" 'Firewall state: %s\n' "${line#firewall-state=}"
   elif [[ ${line#firewall-state=} == active ]]; then ui_printf "$tone" '防火墙状态：已启用\n'
   else ui_printf "$tone" '防火墙状态：未启用\n'; fi
   continue
  fi
  read -r kind protocol port <<< "$line"
  case $kind in
   protected-ssh) if [[ $LANGUAGE == en ]]; then ui_printf info 'Protected SSH port: %s/%s\n' "$port" "$protocol"; else ui_printf info 'SSH 保护端口：%s/%s\n' "$port" "$protocol"; fi;;
   owned) if [[ $LANGUAGE == en ]]; then ui_printf success 'Managed port: %s/%s\n' "$port" "$protocol"; else ui_printf success '本工具管理端口：%s/%s\n' "$port" "$protocol"; fi;;
  esac
 done <<< "$output"
}
menu_change() {
 local -a args=("$@")
 if ! menu_invoke plan "${args[@]}"; then
  say 'Action failed.' '操作失败。' error
  menu_pause
  return 1
 fi
 if ! menu_confirm 'Apply these changes?' '是否执行以上变更？'; then
  say 'Cancelled.' '已取消。' muted
  return 0
 fi
 if ! menu_invoke apply "${args[@]}" --apply; then
  say 'Action failed.' '操作失败。' error
  menu_pause
  return 1
 fi
 menu_pause
}
menu_fail2ban_policy() {
 local retries window duration
 local -a args=()
 retries=$(fail2ban_value maxretry); retries=${retries:-5}
 window=$(fail2ban_value findtime); window=${window:-600}
 duration=$(fail2ban_value bantime); duration=${duration:-3600}
 say "Configure SSH protection. Blank keeps: retries=$retries / window=$window / ban=$duration. Enter new times in seconds." "配置SSH防爆破：回车保留当前值，失败次数=$retries、统计窗口=$window、封禁=$duration；新输入的时间单位为秒。"
 say 'Saving these parameters also enables this tool SSH jail.' '确认保存参数时，也会启用本工具SSH防护。' warning
 say 'Maximum retries (1..100):' '最大失败次数（1..100）：' prompt
 menu_read || return 0; [[ -z $REPLY ]] || args+=(--maxretry "$REPLY")
 say 'Failure window in seconds (1..604800):' '统计窗口秒数（1..604800）：' prompt
 menu_read || return 0; [[ -z $REPLY ]] || args+=(--findtime "$REPLY")
 say 'Ban duration in seconds (1..31536000):' '封禁秒数（1..31536000）：' prompt
 menu_read || return 0; [[ -z $REPLY ]] || args+=(--bantime "$REPLY")
 menu_change fail2ban-enable "${args[@]}"
}
menu_fail2ban_increment() {
 local enabled
 local -a args=()
 enabled=$(fail2ban_value bantime.increment); enabled=${enabled:-false}
 say 'Saving incremental settings also enables the tool SSH jail. Times use seconds.' '保存递增封禁设置也会启用本工具SSH防护，时间单位为秒。' warning
 say "Incremental bans true/false (blank keeps $enabled):" "递增封禁 true/false（回车保留$enabled）：" prompt
 menu_read || return 0; enabled=${REPLY:-$enabled}
 args+=(--increment "$enabled")
 if [[ $enabled == true ]]; then
  say 'Factor 1..100 (blank keeps current, first use 1):' '增长系数1..100（回车保留，首次为1）：' prompt
  menu_read || return 0
  [[ -z $REPLY ]] || args+=(--ban-factor "$REPLY")
  [[ -n $REPLY || -n $(fail2ban_value bantime.factor) ]] || args+=(--ban-factor 1)
  say 'Maximum ban seconds 1..31536000 (blank keeps current, first use 604800):' '封禁上限秒数1..31536000（回车保留，首次为604800秒）：' prompt
  menu_read || return 0
  [[ -z $REPLY ]] || args+=(--ban-maxtime "$REPLY")
  [[ -n $REPLY || -n $(fail2ban_value bantime.maxtime) ]] || args+=(--ban-maxtime 604800)
 fi
 menu_change fail2ban-enable "${args[@]}"
}
menu_public_keys() {
 local account choice value output digest option
 say 'Target account (blank uses root):' '目标账户（回车采用root）：' prompt
 menu_read || return 0; account=${REPLY:-root}
 while :; do
  if [[ $LANGUAGE == en ]]; then
   ui_printf title '\n=== Public key management (%s) ===\n' "$account"
   ui_printf info ' 1 View fingerprints\n'
   ui_printf success ' 2 Import from local file\n 3 Import from HTTPS URL\n 4 Import from GitHub user\n'
   ui_printf muted ' 0 Back\n'; ui_printf prompt 'Choose: '
  else
   ui_printf title '\n=== 公钥管理（%s）===\n' "$account"
   ui_printf info ' 1 查看公钥指纹\n'
   ui_printf success ' 2 从本地文件导入\n 3 从 HTTPS 链接导入\n 4 从 GitHub 用户导入\n'
   ui_printf muted ' 0 返回上级\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0; choice=$REPLY
  case $choice in
   0) return;;
   1) menu_invoke ssh-keys --user "$account" || say 'Lookup failed.' '查询失败。' error; menu_pause; continue;;
   2) option=--key-file; say 'Local public key file path (blank cancels):' '本地公钥文件路径（留空取消）：' prompt;;
   3) option=--key-url; say 'HTTPS public key URL (blank cancels):' 'HTTPS 公钥链接（留空取消）：' prompt;;
   4) option=--github; say 'GitHub username (blank cancels):' 'GitHub 用户名（留空取消）：' prompt;;
   *) say 'Unknown choice.' '选项无效。' warning; continue;;
  esac
  menu_read || return 0; value=$REPLY
  [[ -n $value ]] || continue
  if output=$(menu_invoke plan ssh-key-import --user "$account" "$option" "$value"); then
   printf '%s\n' "$output"
   digest=$(awk -F= '$1=="key-source-sha256" {print $2}' <<< "$output")
   if menu_confirm 'Append these public keys?' '是否追加这些公钥？'; then
    menu_invoke apply ssh-key-import --user "$account" "$option" "$value" --key-sha256 "$digest" --apply || say 'Import failed.' '导入失败。' error
    menu_pause
   else say 'Cancelled.' '已取消。' muted; fi
  else
   say 'Import preview failed.' '导入预览失败。' error
   menu_pause
  fi
 done
}
menu_firewall() {
 local choice
 while :; do
  if [[ $LANGUAGE == en ]]; then
   ui_printf title '\n=== Firewall management ===\n'
   ui_printf success ' 1 Install and enable firewall\n 2 Start firewall (load saved rules)\n 3 Restart/reload firewall\n'
   ui_printf warning ' 4 Stop firewall (keep saved rules)\n'
   ui_printf error ' 5 Clear tool-owned ports (keep SSH)\n 6 Clear all supported rules\n'
   ui_printf muted ' 0 Back to main menu\n'; ui_printf prompt 'Choose: '
  else
   ui_printf title '\n=== 防火墙管理 ===\n'
   ui_printf success ' 1 安装并启用防火墙\n 2 启动防火墙（加载已保存规则）\n 3 重启/重载防火墙\n'
   ui_printf warning ' 4 关闭防火墙（保留已保存规则）\n'
   ui_printf error ' 5 清空本工具端口（保留 SSH）\n 6 清空全部受支持规则\n'
   ui_printf muted ' 0 返回主菜单\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0; choice=$REPLY
  case $choice in
   0) return 0;;
   1) menu_change firewall-setup || true;;
   2) menu_change firewall-start || true;;
   3) menu_change firewall-restart || true;;
   4) menu_change firewall-disable || true;;
   5) menu_change firewall-clear || true;;
   6) menu_change firewall-clear --scope all || true;;
   *) say 'Unknown choice.' '选项无效。' warning;;
  esac
 done
}
menu_tcp_ports() {
 local choice first second
 while :; do
  if [[ $LANGUAGE == en ]]; then
   ui_printf title '\n=== TCP port management ===\n'
   ui_printf info ' 1 View ports (SSH and managed)\n'
   ui_printf success ' 2 Add TCP port\n 3 Edit managed TCP port\n'
   ui_printf error ' 4 Delete managed TCP port\n'
   ui_printf muted ' 0 Back to main menu\n'; ui_printf prompt 'Choose: '
  else
   ui_printf title '\n=== TCP 端口管理 ===\n'
   ui_printf info ' 1 查看端口（SSH 与本工具端口）\n'
   ui_printf success ' 2 添加 TCP 端口\n 3 修改本工具 TCP 端口\n'
   ui_printf error ' 4 删除本工具 TCP 端口\n'
   ui_printf muted ' 0 返回主菜单\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0; choice=$REPLY
  case $choice in
   0) return 0;;
   1) menu_ports || say 'Port lookup failed.' '端口查询失败。' error; menu_pause;;
   2|4)
    menu_ports || true
    if [[ $LANGUAGE == en ]]; then ui_printf prompt 'TCP port (blank cancels): '; else ui_printf prompt 'TCP端口（留空取消）：'; fi
    menu_read || return 0; first=$REPLY
    [[ -n $first ]] || continue
    if [[ $choice == 2 ]]; then menu_change firewall-allow --port "$first" || true
    else menu_change firewall-delete --port "$first" || true; fi;;
   3)
    menu_ports || true
    if [[ $LANGUAGE == en ]]; then ui_printf prompt 'Current port (blank cancels): '; else ui_printf prompt '原端口（留空取消）：'; fi
    menu_read || return 0; first=$REPLY
    [[ -n $first ]] || continue
    if [[ $LANGUAGE == en ]]; then ui_printf prompt 'New port (blank cancels): '; else ui_printf prompt '新端口（留空取消）：'; fi
    menu_read || return 0; second=$REPLY
    [[ -n $second ]] || continue
    menu_change firewall-edit --port "$first" --to-port "$second" || true;;
   *) say 'Unknown choice.' '选项无效。' warning;;
  esac
 done
}
menu_fail2ban() {
 local choice address
 while :; do
  say '=== Fail2ban protection ===' '=== Fail2ban 防护管理 ===' title
  if [[ $LANGUAGE == en ]]; then
   ui_printf info ' 1 Status and bans         '; ui_printf success '2 Install/enable  3 Configure and enable\n'
   ui_printf warning ' 4 Disable tool SSH jail   5 Restart Fail2ban service\n'
   ui_printf success ' 6 Unban IP                7 Add whitelist IP\n'
   ui_printf info ' 8 Logs                    9 Incremental bans\n'
   ui_printf muted ' 0 Back to main menu\n'; ui_printf prompt 'Choose: '
  else
   ui_printf info ' 1 状态与封禁列表  '; ui_printf success '2 安装并启用      3 配置参数并启用\n'
   ui_printf warning ' 4 停用本工具防护  5 重启Fail2ban服务\n'
   ui_printf success ' 6 解封 IP         7 添加白名单 IP\n'
   ui_printf info ' 8 查看日志        9 递增封禁设置\n'
   ui_printf muted ' 0 返回主菜单\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0; choice=$REPLY
  case $choice in
   0) return 0;;
   1) menu_invoke fail2ban-status || say 'Status lookup failed.' '状态查询失败。' error; menu_pause;;
   2) menu_change fail2ban-enable || true;;
   3) menu_fail2ban_policy || true;;
   4) menu_change fail2ban-disable || true;;
   5) menu_change fail2ban-restart || true;;
   6|7)
    if [[ $choice == 6 ]]; then menu_invoke fail2ban-status || true; fi
    say 'IPv4/IPv6 address (blank cancels):' 'IPv4/IPv6地址（留空取消）：' prompt
    menu_read || return 0; address=$REPLY
    [[ -n $address ]] || continue
    if [[ $choice == 6 ]]; then menu_change fail2ban-unban --ip "$address" || true
    else menu_change fail2ban-whitelist --ip "$address" || true; fi;;
   8) menu_invoke fail2ban-logs || say 'Log lookup failed.' '日志查询失败。' error; menu_pause;;
   9) menu_fail2ban_increment || true;;
   *) say 'Unknown choice.' '选项无效。' warning;;
  esac
 done
}
ssh_status() {
 local config ports key value peer source_port destination current_port extra
 config=$(os sshd -T -f "$ROOT/etc/ssh/sshd_config") || { say 'Cannot read effective SSH configuration.' '无法读取SSH有效配置。' error; return 1; }
 ports=$(awk '$1=="port" {printf "%s ", $2}' <<< "$config")
 say "SSH configured TCP ports: $ports" "SSH配置TCP端口：$ports"
 read -r peer source_port destination current_port extra <<< "${SSH_CONNECTION:-}"
 if [[ -n ${current_port:-} && -z ${extra:-} ]] && port_valid "$current_port"; then
  say "Current session port: $current_port (cannot close it here)." "当前会话端口：$current_port（不能在此连接中关闭）。"
 fi
 say 'Global SSH authentication settings (Match blocks may override; this is not a login verification):' 'SSH全局认证配置（Match条件可能覆盖；此查询不代表已验证登录）：'
 for key in authenticationmethods pubkeyauthentication passwordauthentication kbdinteractiveauthentication permitrootlogin; do
  value=$(awk -v key="$key" '$1==key {$1=""; sub(/^ /,""); print}' <<< "$config")
  ui_printf info '  %s = %s\n' "$key" "${value:-unknown}"
 done
}
menu_ssh() {
 local kind=$1 port
 if ! menu_invoke ssh-status; then
  say 'Action failed.' '操作失败。' error
  menu_pause
  return 1
 fi
 case $kind in
  add)
   say 'Keep old ports. Allow the new port in the cloud security group, then verify a NEW connection before closing anything.' '本步保留旧端口；请先放行云安全组，新增后用新连接验证，再关闭原登录方式。' warning
   say 'New SSH TCP port (blank cancels):' '新增SSH TCP端口（留空取消）：' prompt;;
  key-only)
   say 'Use a fresh public-key SSH connection made within five minutes. Keep the original session; no keys are created or imported.' '请从5分钟内新建的公钥SSH连接执行，保留原会话；本操作不生成或导入密钥。' warning
   menu_change ssh-key-only; return;;
  close)
   say 'Run through the NEW SSH port in a fresh connection. Keep the original session; enter the OLD port to close (blank cancels):' '请从新SSH端口的新连接执行，保留原会话；输入要关闭的旧端口（留空取消）：' prompt;;
 esac
 menu_read || return 0; port=$REPLY
 [[ -n $port ]] || return 0
 if [[ $kind == add ]]; then menu_change ssh-port --port "$port"
 else menu_change ssh-close-port --port "$port"; fi
}
menu_ssh_manage() {
 local choice
 while :; do
  if [[ $LANGUAGE == en ]]; then
   ui_printf title '\n=== SSH and public keys ===\n'
   ui_printf muted 'Recommended: Import key -> Add port -> Verify new login -> Key-only -> Close old port\n'
   ui_printf info ' 1 View SSH status\n 2 Public key fingerprints/import\n'
   ui_printf success ' 3 Add SSH port (keep old ports)\n 4 Public-key-only login\n'
   ui_printf warning ' 5 Close an old SSH port\n'
   ui_printf muted ' 0 Back to main menu\n'; ui_printf prompt 'Choose: '
  else
   ui_printf title '\n=== SSH 与公钥管理 ===\n'
   ui_printf muted '推荐顺序：导入公钥 → 新增端口 → 新连接验证 → 仅密钥登录 → 关闭旧端口\n'
   ui_printf info ' 1 查看 SSH 状态\n 2 公钥指纹与导入\n'
   ui_printf success ' 3 新增 SSH 端口（保留旧端口）\n 4 仅使用密钥登录\n'
   ui_printf warning ' 5 关闭旧 SSH 端口\n'
   ui_printf muted ' 0 返回主菜单\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0; choice=$REPLY
  case $choice in
   0) return 0;;
   1) menu_invoke ssh-status || say 'SSH status lookup failed.' 'SSH状态查询失败。' error; menu_pause;;
   2) menu_public_keys;;
   3) menu_ssh add || true;;
   4) menu_ssh key-only || true;;
   5) menu_ssh close || true;;
   *) say 'Unknown choice.' '选项无效。' warning;;
  esac
 done
}
menu_status_maintenance() {
 local choice
 while :; do
  if [[ $LANGUAGE == en ]]; then
   ui_printf title '\n=== Status and backups ===\n'
   ui_printf info ' 1 View overall status\n 2 Complete firewall rules\n 3 Backups and results\n'
   ui_printf muted ' 0 Back to main menu\n'; ui_printf prompt 'Choose: '
  else
   ui_printf title '\n=== 状态与备份 ===\n'
   ui_printf info ' 1 查看综合状态\n 2 查看完整防火墙规则\n 3 查看备份与执行结果\n'
   ui_printf muted ' 0 返回主菜单\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0; choice=$REPLY
  case $choice in
   0) return 0;;
   1) menu_invoke status || say 'Guard status incomplete.' '保护工具状态查询不完整。' warning; menu_pause;;
   2) menu_invoke rules || say 'Rule lookup failed.' '规则查询失败。' error; menu_pause;;
   3) menu_invoke backups || say 'Backup lookup failed.' '备份查询失败。' error; menu_pause;;
   *) say 'Unknown choice.' '选项无效。' warning;;
  esac
 done
}
protection_status() {
 say 'Changes take effect immediately; no confirmation or automatic rollback.' '操作成功后直接生效，无需二次确认，不自动回退。' success
 (
  detect_backend
  local state=inactive
  case $BACKEND in
   ufw) [[ $(os ufw status) != 'Status: active'* ]] || state=active;;
   firewalld) ! os systemctl is-active --quiet firewalld || state=active;;
   nftables) [[ -z $(os nft list table inet filter 2>/dev/null) ]] || state=active;;
   iptables) if os systemctl is-active --quiet netfilter-persistent || os systemctl is-active --quiet iptables || os systemctl is-active --quiet ip6tables; then state=active; fi;;
  esac
  say "Firewall: $BACKEND ($state)" "防火墙：$BACKEND（$state）"
 ) || say 'Firewall manager unavailable or conflicting; check native rules.' '防火墙管理器未识别或存在冲突，请检查实际规则。' warning
 ssh_status || say 'SSH status lookup failed.' 'SSH状态查询失败。' warning
 fail2ban_status
}
menu_dashboard() {
 # Strict read-only live summary; never fails the menu or creates state files.
 local fw_raw='' fw_tag='' fw_name='' fw_state='none'
 fw_raw=$( (
  detect_backend
  state=inactive
  case $BACKEND in
   ufw) [[ $(os ufw status) != 'Status: active'* ]] || state=active;;
   firewalld) ! os systemctl is-active --quiet firewalld || state=active;;
   nftables) [[ -z $(os nft list table inet filter 2>/dev/null) ]] || state=active;;
   iptables) if os systemctl is-active --quiet netfilter-persistent || os systemctl is-active --quiet iptables || os systemctl is-active --quiet ip6tables; then state=active; fi;;
  esac
  printf 'OK %s %s\n' "$BACKEND" "$state"
 ) 2>&1 ) || true
 if [[ $fw_raw == OK\ * ]]; then
  read -r fw_tag fw_name fw_state <<< "$fw_raw"
 elif [[ $fw_raw == *'conflicting firewall managers'* ]]; then
  fw_state=conflict
 fi
 case $fw_state in
  active)
   if [[ $LANGUAGE == en ]]; then ui_printf success '  Firewall: %s (active)\n' "$fw_name"
   else ui_printf success '  防火墙  ：%s（已启用）\n' "$fw_name"; fi;;
  inactive)
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  Firewall: %s (inactive)\n' "$fw_name"
   else ui_printf warning '  防火墙  ：%s（未启用）\n' "$fw_name"; fi;;
  conflict)
   if [[ $LANGUAGE == en ]]; then ui_printf error '  Firewall: conflicting managers (check rules)\n'
   else ui_printf error '  防火墙  ：管理器冲突（请检查完整规则）\n'; fi;;
  *)
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  Firewall: not configured\n'
   else ui_printf warning '  防火墙  ：未安装/未启用\n'; fi;;
 esac

 local ssh_cfg='' ssh_ports='' ssh_pw='' ssh_kbd='' ssh_key='' ssh_am='' ssh_sess='' ssh_extra='' ssh_ok=0 ssh_pw_open=0 ssh_sess_text=''
 if [[ -f $ROOT/etc/ssh/sshd_config ]] && ssh_cfg=$(os sshd -T -f "$ROOT/etc/ssh/sshd_config" 2>/dev/null); then
  ssh_ok=1
  ssh_ports=$(awk '$1=="port" {printf "%s%s", sep, $2; sep=","}' <<< "$ssh_cfg")
  ssh_pw=$(awk '$1=="passwordauthentication" {print $2; exit}' <<< "$ssh_cfg")
  ssh_kbd=$(awk '$1=="kbdinteractiveauthentication" {print $2; exit}' <<< "$ssh_cfg")
  ssh_key=$(awk '$1=="pubkeyauthentication" {print $2; exit}' <<< "$ssh_cfg")
  ssh_am=$(awk '$1=="authenticationmethods" {$1=""; sub(/^ /,""); print; exit}' <<< "$ssh_cfg")
 fi
 read -r _ _ _ ssh_sess ssh_extra <<< "${SSH_CONNECTION:-}"
 if ! [[ -n ${ssh_sess:-} && -z ${ssh_extra:-} ]] || ! port_valid "$ssh_sess"; then ssh_sess=''; fi
 if ((ssh_ok)); then
  if [[ -n $ssh_sess ]]; then
   if [[ $LANGUAGE == en ]]; then ssh_sess_text=" (session $ssh_sess)"; else ssh_sess_text="（当前连接 $ssh_sess）"; fi
  fi
  if [[ $ssh_am == publickey && $ssh_pw == no && $ssh_key == yes ]]; then
   if [[ $LANGUAGE == en ]]; then ui_printf success '  SSH     : ports %s%s | global config: key-only\n' "${ssh_ports:-?}" "$ssh_sess_text"
   else ui_printf success '  SSH     ：端口 %s%s｜全局配置：仅密钥登录\n' "${ssh_ports:-?}" "$ssh_sess_text"; fi
  elif [[ $ssh_pw == no && $ssh_kbd == no && $ssh_key == yes ]]; then
   if [[ $LANGUAGE == en ]]; then ui_printf success '  SSH     : ports %s%s | global config: password and keyboard-interactive off\n' "${ssh_ports:-?}" "$ssh_sess_text"
   else ui_printf success '  SSH     ：端口 %s%s｜全局配置：密码及键盘交互已禁用\n' "${ssh_ports:-?}" "$ssh_sess_text"; fi
  elif [[ $ssh_pw == yes || $ssh_kbd == yes ]]; then
   ssh_pw_open=1
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  SSH     : ports %s%s | global config: password or keyboard-interactive enabled\n' "${ssh_ports:-?}" "$ssh_sess_text"
   else ui_printf warning '  SSH     ：端口 %s%s｜全局配置：密码或键盘交互已启用\n' "${ssh_ports:-?}" "$ssh_sess_text"; fi
  else
   ssh_ok=0
   say '  SSH     : authentication settings need inspection' '  SSH     ：认证配置需进一步检查' warning
  fi
 else
  if [[ -n $ssh_sess ]]; then
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  SSH     : status unavailable (session %s)\n' "$ssh_sess"
   else ui_printf warning '  SSH     ：状态未读取（当前连接 %s）\n' "$ssh_sess"; fi
  else
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  SSH     : status unavailable\n'
   else ui_printf warning '  SSH     ：状态未读取\n'; fi
  fi
 fi

 local f2b_state=missing f2b_out='' f2b_banned=''
 if has fail2ban-client 2>/dev/null; then
  if os systemctl is-active --quiet fail2ban 2>/dev/null; then
   if f2b_out=$(os fail2ban-client status server-guard-sshd 2>/dev/null); then
    f2b_state=active
    f2b_banned=$(awk -F: '/Currently banned/ {gsub(/[[:space:]]/,"",$2); print $2; exit}' <<< "$f2b_out")
   else f2b_state=jail_off; fi
  else f2b_state=stopped; fi
 fi
 case $f2b_state in
  active)
   if [[ $f2b_banned =~ ^[0-9]+$ ]]; then
    if [[ $LANGUAGE == en ]]; then ui_printf success '  Fail2ban: active (%s banned)\n' "$f2b_banned"
    else ui_printf success '  Fail2ban：运行中（当前封禁 %s 个 IP）\n' "$f2b_banned"; fi
   else
    if [[ $LANGUAGE == en ]]; then ui_printf success '  Fail2ban: active\n'
    else ui_printf success '  Fail2ban：运行中\n'; fi
   fi;;
  jail_off)
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  Fail2ban: service active, tool jail off\n'
   else ui_printf warning '  Fail2ban：服务运行中，本工具防护未启用\n'; fi;;
  stopped)
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  Fail2ban: stopped\n'
   else ui_printf warning '  Fail2ban：服务未运行\n'; fi;;
  *)
   if [[ $LANGUAGE == en ]]; then ui_printf warning '  Fail2ban: not installed\n'
   else ui_printf warning '  Fail2ban：未安装\n'; fi;;
 esac

 if [[ $fw_state == conflict ]]; then
  say '  Hint: conflicting firewalls detected; inspect native rules in Status and backups.' '  提示：检测到防火墙冲突，请进入“状态与备份”查看完整规则。' warning
 elif [[ $fw_state != active ]]; then
  say '  Hint: firewall inactive; enter Firewall management to install or start it.' '  提示：防火墙未启用，建议进入“防火墙管理”安装或启动。' muted
 elif ((!ssh_ok)); then
  say '  Hint: SSH authentication status is uncertain; inspect SSH status before changing login settings.' '  提示：SSH 认证状态未确认，请先进入“SSH 与公钥管理”检查状态。' warning
 elif ((ssh_pw_open)); then
  say '  Hint: SSH password or keyboard-interactive authentication is enabled; inspect SSH and public keys.' '  提示：SSH 已启用密码或键盘交互认证，可进入“SSH 与公钥管理”检查并配置仅密钥登录。' muted
 elif [[ $f2b_state != active ]]; then
  say '  Hint: Fail2ban SSH jail is off; enter Fail2ban protection to enable it.' '  提示：Fail2ban SSH 防护未启用，可进入“Fail2ban 防护”启用。' muted
 else
  say '  Hint: services are active; SSH summary shows global settings. Match rules and actual login require separate checks.' '  提示：防护服务已启用；SSH 摘要仅显示全局配置，Match 规则及实际登录效果需单独核对。' muted
 fi
}
menu() {
 local choice
 if [[ ! -t 0 && -z $ADAPTER ]]; then die 'menu requires an interactive terminal / 菜单需要交互终端'; fi
 while :; do
  if [[ $LANGUAGE == en ]]; then
   ui_printf title '\n=== Server Guard ===\n'
   menu_dashboard
   ui_printf section '\n[Main menu]\n'
   ui_printf success ' 1 Firewall management     '; ui_printf muted '(install/start/reload/stop/clear)\n'
   ui_printf info    ' 2 TCP port management     '; ui_printf muted '(view/add/edit/delete ports)\n'
   ui_printf success ' 3 SSH and public keys     '; ui_printf muted '(status/keys/add port/key-only/close port)\n'
   ui_printf success ' 4 Fail2ban protection     '; ui_printf muted '(enable/policy/bans/whitelist/logs)\n'
   ui_printf info    ' 5 Status and backups      '; ui_printf muted '(overview/full rules/backups)\n'
   ui_printf muted   ' 0 Exit\n'; ui_printf prompt 'Choose: '
  else
   ui_printf title '\n╔══════════ 服务器保护菜单 ══════════╗\n'
   menu_dashboard
   ui_printf section '\n【主菜单】\n'
   ui_printf success ' 1 防火墙管理      '; ui_printf muted '（安装/启停/重载/清空规则）\n'
   ui_printf info    ' 2 TCP 端口管理    '; ui_printf muted '（查看/添加/修改/删除放行端口）\n'
   ui_printf success ' 3 SSH 与公钥管理  '; ui_printf muted '（状态/公钥导入/改端口/仅密钥/关旧端口）\n'
   ui_printf success ' 4 Fail2ban 防护   '; ui_printf muted '（安装/参数/递增封禁/解封/白名单/日志）\n'
   ui_printf info    ' 5 状态与备份      '; ui_printf muted '（综合状态/完整防火墙规则/配置备份）\n'
   ui_printf muted   ' 0 退出\n'; ui_printf prompt '请选择：'
  fi
  menu_read || return 0
  choice=$REPLY
  case $choice in
   0) return 0;;
   1) menu_firewall;;
   2) menu_tcp_ports;;
   3) menu_ssh_manage;;
   4) menu_fail2ban;;
   5) menu_status_maintenance;;
   *) say 'Unknown choice.' '选项无效。' warning;;
  esac
 done
}
if [[ $ACTION == ssh-key-import || $MODE == ssh-keys ]]; then key_command; exit; fi
if [[ $ACTION == firewall-setup ]]; then
 [[ $MODE == plan || $MODE == apply ]] || die 'firewall-setup requires plan/apply'
 [[ -z $PORT$TO_PORT$ID$BACKEND_REQUEST && $SCOPE == owned ]] || die 'firewall-setup takes no port/backend/id/scope'
 if [[ $MODE == apply && $APPLY == 1 && $DRY == 0 ]] && legacy_recovery_present; then
  (secure_paths; lock_state; retire_legacy_recovery) || die 'Cannot retire legacy recovery jobs / 无法停用旧回退任务'
 fi
 setup_firewall
 exit
fi
if [[ $MODE == menu ]]; then
 [[ -z $ACTION && $MENU_EXTRA == 0 ]] || die 'menu takes only --lang / 菜单仅接受--lang'
 if legacy_recovery_present; then
  (secure_paths; lock_state; retire_legacy_recovery) || die 'Cannot retire legacy recovery jobs / 无法停用旧回退任务'
 fi
 menu; exit
fi
if [[ $MODE == status ]]; then
 [[ -z $ACTION$PORT$TO_PORT$TARGET_IP$BACKEND_REQUEST && $APPLY == 0 && $DRY == 0 && $SCOPE == owned ]] || die 'status is read-only'
 secure_paths
 protection_status
 if legacy_recovery_present; then say 'Legacy recovery jobs will be retired on menu entry or the next apply.' '进入菜单或下次执行变更时将停用旧回退任务。' warning; fi
 exit
fi
if [[ $MODE == ssh-status ]]; then
 [[ -z $ACTION$PORT$TO_PORT$TARGET_IP$BACKEND_REQUEST && $APPLY == 0 && $DRY == 0 && $SCOPE == owned ]] || die 'ssh-status is read-only / SSH状态查询仅接受只读参数'
 secure_paths
 ssh_status
 exit
fi
if [[ $MODE == fail2ban-status || $MODE == fail2ban-logs ]]; then
 [[ -z $ACTION$PORT$TO_PORT$TARGET_IP$BACKEND_REQUEST && $APPLY == 0 && $DRY == 0 && $SCOPE == owned ]] || die 'Fail2ban queries are read-only / Fail2ban查询仅接受只读参数'
 secure_paths
 if [[ $MODE == fail2ban-status ]]; then fail2ban_status; else fail2ban_logs; fi
 exit
fi
if [[ $MODE == rules || $MODE == backups ]]; then
 [[ -z $ACTION$PORT$TO_PORT$ID && $APPLY == 0 && $DRY == 0 && $SCOPE == owned ]] || die 'rules/backups are read-only / 规则和备份查询只接受只读参数'
 [[ $MODE != backups || -z $BACKEND_REQUEST ]] || die 'backups takes no backend / 备份查询无需后端'
 secure_paths
 if [[ $MODE == backups ]]; then list_backups
 else detect_backend; backend_show_rules || die 'cannot read firewall rules / 无法读取防火墙规则'; fi
 exit
fi
if [[ $MODE == ports ]]; then
 [[ -z $ACTION$PORT$TO_PORT && $APPLY == 0 && $DRY == 0 ]] || die 'ports is read-only and takes no action/port / ports仅用于只读查看'
 platform; secure_paths; discover; detect_backend; backend_read_ports
 printf 'backend=%s\n' "$BACKEND"
 [[ $BACKEND != ufw ]] || printf 'firewall-state=%s\n' "$UFW_STATE"
 [[ $BACKEND != firewalld ]] || printf 'firewall-state=%s\n' "$FIREWALLD_STATE"
 for p in "${PROTECTED_PORTS[@]}"; do printf 'protected-ssh tcp %s\n' "$p"; done
 owned=$(backend_owned_ports) || die 'invalid owned firewall registry / 自有规则记录无效'
 while read -r p; do [[ -z $p ]] || protected_port "$p" || printf 'owned tcp %s\n' "$p"; done <<< "$owned"
 exit
fi
if [[ $MODE == recover ]]; then
 [[ -z $ACTION$PORT$TO_PORT$BACKEND_REQUEST && $SCOPE == owned ]] || die 'recover only retires legacy jobs; no action/port/backend options / recover仅清理旧任务，不接受动作、端口或后端参数'
 [[ $APPLY == 1 && $DRY == 0 ]] || die 'legacy cleanup requires --apply'
 secure_paths; [[ -d $STATE ]] || exit 0
 lock_state; retire_legacy_recovery
 exit
fi
[[ -n $ACTION ]] || die 'an action is required'
preflight
if [[ $MODE == plan || $DRY == 1 ]]; then
 if [[ $LANGUAGE == en ]]; then
  ui_printf section 'backend=%s action=%s port=%s to_port=%s scope=%s protected_ports=%s\n' "$BACKEND" "$ACTION" "$PORT" "$TO_PORT" "$SCOPE" "${PROTECTED_PORTS[*]}"
 else
  case $ACTION in
   firewall-start) description='启动防火墙';; firewall-restart) description='重启/重载防火墙';; firewall-disable) description='关闭防火墙（保留规则）';;
   firewall-allow) description='添加TCP放行端口';; firewall-edit) description='修改本工具TCP端口';; firewall-delete) description='删除本工具TCP端口';;
   firewall-clear) description='清空本工具端口'; [[ $SCOPE != all ]] || description='清空全部受支持防火墙规则';;
   ssh-port) description='修改SSH端口并同步防护';; fail2ban-enable) description='安装/启用SSH防爆破';; fail2ban-disable) description='停用本工具SSH防爆破';;
   ssh-key-only) description='仅使用公钥认证，关闭密码和键盘交互认证';; ssh-close-port) description='关闭旧SSH监听并同步本工具防护';;
   fail2ban-restart) description='重启Fail2ban服务';; fail2ban-unban) description='解封指定IP';; fail2ban-whitelist) description='添加防护白名单';;
  esac
  ui_printf section '操作预览：%s\n' "$description"
  [[ $BACKEND == none ]] || ui_printf info '防火墙：%s\n' "$BACKEND"
  [[ -z $PORT ]] || ui_printf info 'TCP端口：%s\n' "$PORT"
  [[ -z $TO_PORT ]] || ui_printf info '新TCP端口：%s\n' "$TO_PORT"
  ui_printf info '保留的SSH保护端口：%s\n' "${PROTECTED_PORTS[*]}"
 fi
 if [[ $ACTION == fail2ban-enable ]]; then
  retries=${F2B_MAXRETRY:-$(fail2ban_value maxretry)}
  window=${F2B_FINDTIME:-$(fail2ban_value findtime)}
  duration=${F2B_BANTIME:-$(fail2ban_value bantime)}
  ui_printf info 'fail2ban maxretry=%s findtime=%s bantime=%s\n' "${retries:-5}" "${window:-600}" "${duration:-3600}"
  ui_printf info 'increment=%s factor=%s maxtime=%s\n' "${F2B_INCREMENT:-$(fail2ban_value bantime.increment)}" "${F2B_FACTOR:-$(fail2ban_value bantime.factor)}" "${F2B_MAXTIME:-$(fail2ban_value bantime.maxtime)}"
  say 'New time values are seconds; existing Fail2ban time expressions are retained. First use defaults to 5 retries / 600s / 3600s.' '新输入的时间为秒，已有Fail2ban时间表达式原样保留；首次启用默认5次失败、600秒窗口、3600秒封禁。'
 fi
 case $ACTION in
  firewall-start|firewall-restart) say 'Prepare SSH allowances, then load saved rules. Restart reloads UFW/firewalld without stopping first.' '先准备SSH放行，再加载已保存规则；UFW/firewalld重启采用重载，避免先停后起。';;
  firewall-disable) say 'Stop filtering and disable autostart; keep saved rules for the next start.' '关闭过滤并禁用开机启动，保留已保存规则，供下次启动使用。' warning;;
  ssh-key-only) say 'Verified a recent public-key login and its authorized key. Require publickey, disable password/keyboard-interactive, validate then reload SSH. Keep your existing session.' '已核实近期公钥登录及对应授权公钥；强制publickey，关闭密码/键盘交互认证，校验后重载SSH。请保留现有连接。' warning;;
  ssh-close-port) say "Verified login through $SESSION_PORT. Close listener $PORT, check the retained listener, remove consistently tool-owned firewall rules, then synchronize Fail2ban." "已验证通过 $SESSION_PORT 登录；关闭 $PORT 监听，核对保留端口，仅删除完整自有的防火墙放行规则，最后同步Fail2ban。" warning;;
  firewall-clear) say 'Clear the selected firewall rules while retaining SSH access and recognized standard Fail2ban bans; use the Fail2ban menu to disable its protection.' '清理所选防火墙规则，保留SSH入口和可识别的标准Fail2ban封禁；停用防爆破请使用Fail2ban菜单。' warning;;
  ssh-port) say "Allow TCP $PORT, validate and reload SSH, check its listener, then synchronize the tool Fail2ban jail. Old SSH ports stay open." "自动放行TCP $PORT → 校验并重载SSH → 核对新端口监听 → 同步本工具Fail2ban防护；保留原SSH端口。"; say 'Allow the new TCP port in your cloud security group.' '请在云安全组放行新TCP端口。' warning
   [[ -z $SSH_SOCKET ]] || say "Disable $SSH_SOCKET and enable $SSH_SERVICE with KillMode=process to retain session processes." "同时停用 $SSH_SOCKET，改由 $SSH_SERVICE 监听；已核对KillMode=process以保留当前会话进程。" warning;;
  fail2ban-restart) say 'Restart the Fail2ban service, affecting all its jails.' '重启整个Fail2ban服务，会涉及其中全部jail。' warning;;
  fail2ban-unban) say "Unban $TARGET_IP from the tool SSH jail." "从本工具SSH防护中解封：$TARGET_IP。";;
  fail2ban-whitelist) say "Persist whitelist address $TARGET_IP and unban it from the tool SSH jail." "将 $TARGET_IP 加入本工具持久白名单，并解除本工具对它的封禁。";;
 esac
 say 'Plan only; no files, services or firewall rules changed.' '仅预览；未修改文件、服务或防火墙规则。'; exit
fi
[[ $APPLY == 1 ]] || die 'mutation requires explicit --apply / 实际变更需显式--apply'
apply_change
