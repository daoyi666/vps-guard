#!/usr/bin/env bash
# Real OpenSSH key validation in the isolated fixture.
if ! declare -F reset_ssh_fixture >/dev/null; then source "$HERE/ssh_hardening_test.sh"; fi
reset_key_fixture() {
 reset_ssh_fixture
 export GUARD_TEST_ADAPTER=$HERE/keys_adapter.sh
 ssh-keygen -q -t ed25519 -N '' -C 'new authorization' -f "$GUARD_TEST_ROOT/fixture/newkey"
 keyfile=$GUARD_TEST_ROOT/fixture/newkey.pub
 target=$GUARD_TEST_ROOT/root/.ssh/authorized_keys
}
reset_key_fixture
before=$(sha256sum "$target")
run ssh-keys --user root > "$work/key-list"
grep -q 'SHA256:' "$work/key-list"
run plan ssh-key-import --user root --key-file "$keyfile" > "$work/import-plan"
[[ $before == "$(sha256sum "$target")" && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
digest=$(awk -F= '$1=="key-source-sha256" {print $2}' "$work/import-plan")
run apply ssh-key-import --user root --key-file "$keyfile" --key-sha256 "$digest" --apply > "$work/import-result"
grep -q '新增公钥：1' "$work/import-result"
grep -Fxq "$(cat "$keyfile")" "$target"
[[ $(ssh-keygen -lf "$target" | wc -l) == 2 ]]
run backups > "$work/key-backups"
grep -q 'action=ssh-key-import.*status=applied integrity=ok' "$work/key-backups"
before=$(sha256sum "$target")
run apply ssh-key-import --user root --key-file "$keyfile" --apply > "$work/repeated-import"
[[ $before == "$(sha256sum "$target")" ]]
grep -q '新增公钥：0' "$work/repeated-import"
! grep -Eq 'MUTATE (iptables|ip6tables|nft|ufw|firewall-cmd)|systemctl <(reload|restart)> <ssh' "$GUARD_TEST_ROOT/fixture/log"
ok 'Validated key import appends once, preserves existing keys, and produces verified backups'
reset_key_fixture
before=$(sha256sum "$target")
cat "$keyfile" > "$GUARD_TEST_ROOT/fixture/mixed"
echo 'ssh-ed25519 broken' >> "$GUARD_TEST_ROOT/fixture/mixed"
reject apply ssh-key-import --user root --key-file "$GUARD_TEST_ROOT/fixture/mixed" --apply
reject apply ssh-key-import --user root --key-file "$GUARD_TEST_ROOT/fixture/newkey" --apply
reject apply ssh-key-import --user root --key-file "$keyfile" --key-sha256 "$(printf '%064d' 0)" --apply
[[ $before == "$(sha256sum "$target")" && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Mixed malformed keys, private keys, and a changed source digest are rejected before any authorization writes'
reset_key_fixture
cp "$keyfile" "$GUARD_TEST_ROOT/fixture/download"
for source in --github --key-url; do
 value=sampleuser; [[ $source != --key-url ]] || value=https://example.test/keys
 run apply ssh-key-import --user root "$source" "$value" --apply >/dev/null
done
[[ $(ssh-keygen -lf "$target" | wc -l) == 2 ]]
reject plan ssh-key-import --user root --key-url http://example.test/keys
reject plan ssh-key-import --user root --github '../bad'
touch "$GUARD_TEST_ROOT/fixture/download-fail"
before=$(sha256sum "$target")
reject apply ssh-key-import --user root --github sampleuser --apply
[[ $before == "$(sha256sum "$target")" ]]
ok 'HTTPS and GitHub imports use bounded verified downloads and never truncate existing authorizations'
reset_key_fixture
before=$(sha256sum "$target")
printf '3\n2\nroot\n2\n%s\nN\n0\n0\n0\n' "$keyfile" | run menu > "$work/key-menu"
grep -q '已取消' "$work/key-menu"
[[ $before == "$(sha256sum "$target")" && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
printf '3\n2\nroot\n2\n%s\ny\n1\n0\n0\n0\n' "$keyfile" | run menu > "$work/key-menu-apply"
grep -q '新增公钥：1' "$work/key-menu-apply"
ok 'Public key menu previews, cancels, applies a digest-bound import, and lists fingerprints'
reset_key_fixture
chmod 777 "$GUARD_TEST_ROOT/root/.ssh"
reject apply ssh-key-import --user root --key-file "$keyfile" --apply
chmod 700 "$GUARD_TEST_ROOT/root/.ssh"
mv "$target" "$GUARD_TEST_ROOT/fixture/linked-key"
ln -s "$GUARD_TEST_ROOT/fixture/linked-key" "$target"
reject apply ssh-key-import --user root --key-file "$keyfile" --apply
rm "$target"
rmdir "$GUARD_TEST_ROOT/root/.ssh"
run apply ssh-key-import --user root --key-file "$keyfile" --apply >/dev/null
[[ $(stat -c %a "$GUARD_TEST_ROOT/root/.ssh") == 700 && $(stat -c %a "$target") == 600 ]]
ok 'Unsafe and linked authorization paths are rejected; first import creates private authorization files'
reset_key_fixture
mkdir -p "$GUARD_TEST_ROOT/home/alice"
chown 22222:22222 "$GUARD_TEST_ROOT/home/alice"
chmod 700 "$GUARD_TEST_ROOT/home/alice"
sed 's/ /\t/g' "$keyfile" > "$GUARD_TEST_ROOT/fixture/tabbed"
before=$(sha256sum "$target")
(unset SSH_CONNECTION; run apply ssh-key-import --user alice --key-file "$GUARD_TEST_ROOT/fixture/tabbed" --apply >/dev/null)
[[ $(stat -c %u:%g:%a "$GUARD_TEST_ROOT/home/alice/.ssh/authorized_keys") == 22222:22222:600 ]]
[[ $before == "$(sha256sum "$target")" ]]
run ssh-keys --user alice > "$work/alice-keys"
grep -q 'SHA256:' "$work/alice-keys"
ok 'Import targets the selected non-root account and works from a local console'
reset_key_fixture
oldkey=$(cat "$target")
printf 'from="192.0.2.0/24" %s\n' "$oldkey" > "$target"
before=$(sha256sum "$target")
run apply ssh-key-import --user root --key-file "$GUARD_TEST_ROOT/fixture/clientkey.pub" --apply > "$work/restricted-duplicate"
[[ $before == "$(sha256sum "$target")" ]]
grep -q '新增公钥：0' "$work/restricted-duplicate"
printf 'ssh-ed25519\000 corrupted\n' > "$GUARD_TEST_ROOT/fixture/control-key"
reject apply ssh-key-import --user root --key-file "$GUARD_TEST_ROOT/fixture/control-key" --apply
ok 'Duplicate imports preserve existing key restrictions and reject embedded control bytes'
reset_key_fixture
printf '\nMatch User root\n PasswordAuthentication yes\n' >> "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
run ssh-keys --user root > "$work/match-key-view"
grep -q 'SHA256:' "$work/match-key-view"
before=$(sha256sum "$target")
reject apply ssh-key-import --user root --key-file "$keyfile" --apply
[[ $before == "$(sha256sum "$target")" && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
reset_key_fixture
echo Enforcing > "$GUARD_TEST_ROOT/fixture/selinux"
touch "$GUARD_TEST_ROOT/fixture/missing-restorecon"
reject apply ssh-key-import --user root --key-file "$keyfile" --apply
[[ ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
rm "$GUARD_TEST_ROOT/fixture/missing-restorecon"
run apply ssh-key-import --user root --key-file "$keyfile" --apply >/dev/null
grep -q 'KEY_CONTEXT_RESTORED' "$GUARD_TEST_ROOT/fixture/log"
ok 'Key listing handles Match while imports require unambiguous paths and SELinux labeling dependencies'
reset_key_fixture
run apply ssh-key-import --user root --key-file "$keyfile" --apply >/dev/null
run plan ssh-key-delete --user root --key-line 1 > "$work/key-del-active-warn"
grep -q '高危警告' "$work/key-del-active-warn"
run plan ssh-key-delete --user root --key-line 2 > "$work/key-del-plan"
digest=$(awk -F= '$1=="key-source-sha256" {print $2}' "$work/key-del-plan")
reject apply ssh-key-delete --user root --key-line 2 --key-sha256 "$(printf '%064d' 0)" --apply
run apply ssh-key-delete --user root --key-line 2 --key-sha256 "$digest" --apply > "$work/key-del-apply"
grep -q '已删除公钥行：2' "$work/key-del-apply"
[[ $(ssh-keygen -lf "$target" | wc -l) == 1 ]]
sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
reject apply ssh-key-delete --user root --key-line 1 --apply
[[ $(ssh-keygen -lf "$target" | wc -l) == 1 ]]
run apply ssh-key-import --user root --key-file "$keyfile" --apply >/dev/null
printf '3\n2\nroot\n5\n2\ny\n6\nalice\n0\n0\n0\n' | run menu > "$work/key-del-menu"
grep -q '已删除公钥行：2' "$work/key-del-menu"
ok 'Public key deletion validates digest, prevents deleting the last key in key-only mode, and supports menu delete/account switch'
reset_key_fixture
before=$(sha256sum "$target")
sed -i 's/^PermitRootLogin yes$/PermitRootLogin prohibit-password/' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
reject apply ssh-key-delete --user root --key-line 1 --apply
[[ $before == "$(sha256sum "$target")" && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
sed -i 's/^PermitRootLogin prohibit-password$/PermitRootLogin yes/' "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
printf '\nAuthenticationMethods publickey,password\n' >> "$GUARD_TEST_ROOT/etc/ssh/sshd_config"
reject apply ssh-key-delete --user root --key-line 1 --apply
[[ $before == "$(sha256sum "$target")" && ! -e $GUARD_TEST_ROOT/var/lib/server-guard ]]
ok 'Last-key deletion is rejected for root password restrictions and authentication chains requiring a key'
export GUARD_TEST_ADAPTER=$HERE/adapter.sh
