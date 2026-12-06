#!/usr/bin/env bash
set -euo pipefail
if [[ $* == 'getent passwd alice' ]]; then
 echo 'alice:x:22222:22222:Test account:/home/alice:/bin/bash'
 exit
fi
if [[ $1 == restorecon && $# == 3 && $2 == "$GUARD_TEST_ROOT/"* && $3 == "$GUARD_TEST_ROOT/"* ]]; then
 printf 'KEY_CONTEXT_RESTORED\n' >> "$GUARD_TEST_ROOT/fixture/log"
 exit
fi
if [[ $1 == curl ]]; then
 [[ ! -e $GUARD_TEST_ROOT/fixture/download-fail ]] || exit 22
 dest=''
 while (($#)); do
  if [[ $1 == --output ]]; then dest=$2; shift; fi
  shift
 done
 [[ $dest == /tmp/* || $dest == "${TMPDIR:-/tmp}"/* ]] || exit 97
 cp "$GUARD_TEST_ROOT/fixture/download" "$dest"
 exit
fi
exec bash "$(dirname "$0")/ssh_hardening_adapter.sh" "$@"
