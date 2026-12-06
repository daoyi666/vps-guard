#!/usr/bin/env bash
# Isolated Linux fixtures: real sshd configuration parser and key fingerprints;
# simulated journal/process ancestry/service/firewall commands only.
set -euo pipefail
R=${GUARD_TEST_ROOT:?}; F=$R/fixture
[[ -f $R/.server-guard-test && $R != / ]] || exit 98
case "$1" in
 sshd)
  shift; mode=$1; shift
  [[ $1 == -f ]] || exit 97
  file=$2; shift 2
  if [[ $file == /dev/stdin ]]; then cat > "$F/candidate-input"; file=$F/candidate-input; fi
  [[ ! -f $F/invalid-candidate || $file == "$R/etc/ssh/sshd_config" ]] || exit 1
  sed "s|Include /etc/ssh/|Include $R/etc/ssh/|" "$file" > "$F/parser-input"
  /usr/sbin/sshd "$mode" -f "$F/parser-input" -h "$F/hostkey" "$@"
  exit;;
 ps)
  case "${*: -1}" in
   comm=) if [[ -f $F/no-ancestry ]]; then echo bash; else echo sshd-session; fi;;
   ppid=) echo 1;;
   args=) if [[ -f $F/custom-start ]]; then echo 'sshd -D -o PasswordAuthentication=yes'; else echo '/usr/sbin/sshd -D [listener]'; fi;;
   *) exit 97;;
  esac
  exit;;
 journalctl)
  if [[ $2 == -b ]]; then
   [[ "$*" == *"--since 5 minutes ago"* && "$*" == *'_PID='* ]] || exit 97
   [[ ! -f $F/no-journal ]] || exit 0
   cat "$F/login-record"; exit
  fi;;
 getent) [[ $* == 'getent passwd root' ]] || exit 97; echo 'root:x:0:0:root:/root:/bin/bash'; exit;;
 stat) if [[ $3 == '%u %a' ]]; then shift; exec stat "$@"; fi;;
 ssh-keygen) shift; exec ssh-keygen "$@";;
 systemctl)
  if [[ $* == 'systemctl show -p MainPID --value ssh' ]]; then echo 123; exit; fi;;
 ss)
  if [[ $* == 'ss -H -ltnp' && -f $F/old-listener-stuck ]]; then
   printf 'LISTEN 0 128 [::]:2200 [::]:* users:(("sshd",pid=50,fd=3))\n'
  fi;;
esac
exec bash "$(dirname -- "$0")/adapter.sh" "$@"
