#!/usr/bin/env bash
# Download a fixed, checksummed version before installing VPS Guard.
set -euo pipefail
umask 077
[[ $# == 0 || ($# == 1 && $1 == --check) ]] || { echo '用法: bootstrap.sh [--check]' >&2; exit 1; }
for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "缺少依赖: $tool" >&2; exit 1; }; done
stage=$(mktemp -d "${TMPDIR:-/tmp}/vpsguard.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
base='https://raw.githubusercontent.com/daoyi666/vps-guard/491957d07a46ba768461b6d8ce77577786430b20'
for file in server-guard.sh backends.sh selinux.sh time-sync.sh install.sh; do
 curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --output "$stage/$file" "$base/$file"
done
(cd "$stage" && sha256sum --check --status <<'SUMS'
39bb7187f9962ca835daad2ffa341d495d16380ba201133503e1dd39bbe7bc63  server-guard.sh
0c71a3d9fb0b5012a552c19f622a25d1384f632d8e4c5f15f4cf60e3d2f44422  backends.sh
ffe32b8690fda6ef515555de35d7c0ed33622af0d1cc17e518b7e13969cb8195  selinux.sh
88b21f43d07d6c3d620d80036dc722a45b79d125c7e520526b421bec1c462198  time-sync.sh
fed693ebc21c882975328cb3e3325d9cabb9dec45e32dada5f68c72d2d6c666b  install.sh
SUMS
) || { echo '下载文件校验失败，已停止安装' >&2; exit 1; }
echo '加固脚本校验通过。'
[[ ${1:-} != --check ]] || exit 0
[[ -t 0 && -e /dev/tty ]] || { echo '请在 SSH 交互终端运行。' >&2; exit 1; }
if [[ $(id -u) == 0 ]]; then
 bash "$stage/install.sh" --launch < /dev/tty
else
 command -v sudo >/dev/null || { echo '需要 sudo 或 root' >&2; exit 1; }
 sudo --preserve-env=SSH_CONNECTION,NO_COLOR bash "$stage/install.sh" --launch < /dev/tty
fi
