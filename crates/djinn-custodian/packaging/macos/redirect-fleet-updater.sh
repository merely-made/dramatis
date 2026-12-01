#!/bin/bash
# Copyright 2026 Mark Alan Boykin
# SPDX-License-Identifier: MPL-2.0

# Move an enrolled Mac's update account to Luggage's dispatcher (Graphshell
# long-runs D38): one account serves every product listed in products.d, and
# a request naming no product reaches the custodian as before. Run after the
# installed receiver has been replaced with one that takes `--policies`.

set -Eeo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail 'Run as the target administrator.'
[ "$#" = 1 ] || fail 'usage: redirect-fleet-updater.sh DISPATCHER_SHA256'
receiver_sha=$1
[[ $receiver_sha =~ ^[0-9a-f]{64}$ ]] || fail 'Expected the dispatcher receiver SHA-256.'

user=_djinnupdates
receiver=/usr/local/libexec/luggage-ssh-update
adapter=/usr/local/libexec/djinn-custodian-upgrade
policy=/private/etc/luggage/djinn.json
products=/private/etc/luggage/products.d
product=djinn
custody_config=/private/etc/djinn-custodian/upgrade.json
ssh_config=/private/etc/ssh/sshd_config.d/190-djinn-fleet-updates.conf
sudo_config=/private/etc/sudoers.d/djinn-fleet-updates
old_forced="/usr/bin/sudo -n $receiver $policy"
forced="/usr/bin/sudo -n $receiver --policies $products --default $product"
old_rule="$user ALL=(root) NOPASSWD: $receiver $policy"
rule="$user ALL=(root) NOPASSWD: $receiver --policies $products --default $product"
keep="Defaults!$receiver env_keep += \"SSH_ORIGINAL_COMMAND\""

for file in "$receiver" "$adapter" "$policy" "$custody_config" "$ssh_config" "$sudo_config"; do
    [ -f "$file" ] && [ ! -L "$file" ] && [ "$(stat -f '%u' "$file")" = 0 ] ||
        fail "Expected an administrator-owned file at $file."
done
[ ! -e "$products" ] && [ ! -L "$products" ] || fail "Review the existing $products."
dscl . -read "/Users/$user" >/dev/null 2>&1 || fail "Account $user is not enrolled."
printf '%s  %s\n' "$receiver_sha" "$receiver" | shasum -a 256 -c -s ||
    fail 'Install the dispatcher receiver first.'
[ "$(cat "$sudo_config")" = "$old_rule" ] || fail "Review the existing $sudo_config."
[ "$(grep -c -Fx "    ForceCommand $old_forced" "$ssh_config")" = 1 ] ||
    fail "Review the existing $ssh_config."
owner=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["owner"])' "$custody_config")
[[ $owner =~ ^[a-z_][a-z0-9_-]*$ ]] || fail 'Invalid custodian owner.'

private=$(mktemp -d /private/var/tmp/djinn-redirect.XXXXXXXX)
cp -p "$sudo_config" "$private/sudo.before"
cp -p "$ssh_config" "$private/ssh.before"
changed=0
cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ] && [ "$changed" = 1 ]; then
        install -o root -g wheel -m 0440 "$private/sudo.before" "$sudo_config" || true
        install -o root -g wheel -m 0644 "$private/ssh.before" "$ssh_config" || true
        rm -f "$products/$product.json"
        rmdir "$products" 2>/dev/null || true
        printf 'Restored the previous update command.\n' >&2
    fi
    rm -rf "$private"
    exit "$status"
}
trap cleanup EXIT
trap 'printf "Redirect stopped at line %s while running %s.\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
trap 'exit 1' HUP INT TERM
cd "$private"
sshd -T -C "user=$owner,host=localhost,addr=127.0.0.1" > owner-ssh.before
"$adapter" running-version

changed=1
install -d -o root -g wheel -m 0755 "$products"
ln -s ../djinn.json "$products/$product.json"
[ "$(cd "$products" && cd "$(dirname "$(readlink "$product.json")")" && pwd -P)/djinn.json" = "$policy" ] ||
    fail 'The product link does not reach the policy.'

# Both commands are allowed while the configuration switches, then only the
# dispatcher. macOS starts sshd per connection, so no reload is needed.
printf '%s\n%s\n%s\n' "$keep" "$old_rule" "$rule" > sudo-both
printf '%s\n%s\n' "$keep" "$rule" > sudo-after
for file in sudo-both sudo-after; do visudo -cf "$file" >/dev/null; done
install -o root -g wheel -m 0440 sudo-both "$sudo_config"
visudo -c

sed "s#^    ForceCommand $old_forced\$#    ForceCommand $forced#" ssh.before > ssh-after
[ "$(grep -c -Fx "    ForceCommand $forced" ssh-after)" = 1 ] || fail 'Could not rewrite the update command.'
install -o root -g wheel -m 0644 ssh-after "$ssh_config"
sshd -t
sshd -T -C "user=$owner,host=localhost,addr=127.0.0.1" | cmp - owner-ssh.before
sshd -T -C "user=$user,host=localhost,addr=127.0.0.1" > effective-ssh
grep -Fxi "forcecommand $forced" effective-ssh
grep -Fxi 'disableforwarding yes' effective-ssh

install -o root -g wheel -m 0440 sudo-after "$sudo_config"
visudo -c
sudo -l -U "$user" | grep -F -- "$receiver --policies $products --default $product"
printf 'Moved %s to the Luggage dispatcher; product %s is the default.\n' "$user" "$product"
