#!/usr/bin/env bash
# shellcheck disable=SC2154 # Sourced by guard_test.sh.
reset_fixture
printf 'no\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
if run time-check > "$work/time-check" 2>&1; then echo 'FAIL: unhealthy clock reported healthy'; exit 1; fi
grep -q 'NTPSynchronized=no' "$work/time-check"
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Time check is read-only and reports an unsynchronized clock'

reset_fixture
printf 'no\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
run plan time-repair > "$work/time-plan"
grep -q 'systemd-timesyncd' "$work/time-plan"
! grep -q '^MUTATE' "$GUARD_TEST_ROOT/fixture/log"
reject apply time-repair
run apply time-repair --apply > "$work/time-repair"
grep -q 'NTPSynchronized=yes' "$work/time-repair"
grep -q 'apt-get .*install.*systemd-timesyncd' "$GUARD_TEST_ROOT/fixture/log"
grep -q 'systemctl <enable> <--now> <systemd-timesyncd>' "$GUARD_TEST_ROOT/fixture/log"
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
run time-check > "$work/time-healthy"
grep -q 'NTPSynchronized=yes' "$work/time-healthy"
ok 'Repair is explicit, installs the Debian provider, and verifies sync'

reset_fixture
printf 'yes\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
printf 'yes\n' > "$GUARD_TEST_ROOT/fixture/time-ntp"
touch "$GUARD_TEST_ROOT/fixture/time-systemd-timesyncd-active" "$GUARD_TEST_ROOT/fixture/time-systemd-timesyncd-enabled"
run apply time-repair --apply > "$work/time-idempotent"
! grep -q 'apt-get\|timedatectl <set-ntp>\|systemctl <enable>' "$GUARD_TEST_ROOT/fixture/log"
reject time-check --apply
reject plan time-repair --port 80
ok 'Healthy clock is left untouched and time commands reject unrelated options'

reset_fixture
printf 'yes\n' > "$GUARD_TEST_ROOT/fixture/time-ntp"
printf 'yes\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
touch "$GUARD_TEST_ROOT/fixture/time-systemd-timesyncd-loaded" "$GUARD_TEST_ROOT/fixture/time-systemd-timesyncd-active"
reject time-check
grep -q 'autostart=no' "$work/reject.log"
run apply time-repair --apply > "$work/time-enable"
grep -q 'autostart=yes' "$work/time-enable"
! grep -q 'systemctl <restart>' "$GUARD_TEST_ROOT/fixture/log"
ok 'Check detects a service that is active but not enabled at boot'

reset_fixture
printf 'ID=rocky\nVERSION_ID=9\n' > "$GUARD_TEST_ROOT/etc/os-release"
printf 'no\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
run apply time-repair --apply > "$work/time-rhel"
grep -q 'dnf .*install.*chrony' "$GUARD_TEST_ROOT/fixture/log"
grep -q 'systemctl <enable> <--now> <chronyd>' "$GUARD_TEST_ROOT/fixture/log"
ok 'RHEL family uses chronyd'

reset_fixture
printf 'no\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
touch "$GUARD_TEST_ROOT/fixture/time-systemd-timesyncd-loaded" "$GUARD_TEST_ROOT/fixture/time-systemd-timesyncd-active"
run apply time-repair --apply > "$work/time-restart"
grep -q 'systemctl <restart> <systemd-timesyncd>' "$GUARD_TEST_ROOT/fixture/log"
! grep -q 'apt-get' "$GUARD_TEST_ROOT/fixture/log"
ok 'Repair restarts an existing but unsynchronized provider without reinstalling it'

reset_fixture
printf 'no\n' > "$GUARD_TEST_ROOT/fixture/time-synced"
touch "$GUARD_TEST_ROOT/fixture/time-other-active"
reject apply time-repair --apply
! grep -q 'apt-get\|dnf\|timedatectl <set-ntp>' "$GUARD_TEST_ROOT/fixture/log"
ok 'Repair does not replace another active time service'
