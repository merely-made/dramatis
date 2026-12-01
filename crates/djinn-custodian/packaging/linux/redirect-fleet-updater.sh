#!/bin/bash
# Copyright 2026 Mark Alan Boykin
# SPDX-License-Identifier: MPL-2.0

# Move an enrolled host's update account to Luggage's dispatcher (Graphshell
# long-runs D38): one account serves every product listed in products.d, and
# a request naming no product reaches the custodian as before. Run after
# replace-fleet-receiver.sh has installed a receiver with `--policies`.

set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail 'Run as the target administrator.'
[ "$#" = 1 ] || fail 'usage: redirect-fleet-updater.sh DISPATCHER_SHA256'
receiver_sha=$1
[[ $receiver_sha =~ ^[0-9a-f]{64}$ ]] || fail 'Expected the dispatcher receiver SHA-256.'

user=djinn-updates
receiver=/usr/local/libexec/luggage-ssh-update
adapter=/usr/local/libexec/djinn-custodian-upgrade
policy=/etc/luggage/djinn.json
products=/etc/luggage/products.d
product=djinn
custody_config=/etc/djinn-custodian/upgrade.json
ssh_config=/etc/ssh/sshd_config.d/70-djinn-fleet-updates.conf
sudo_policy=/etc/sudoers.d/djinn-fleet-updates
old_forced="/usr/bin/sudo -n $receiver $policy"
forced="/usr/bin/sudo -n $receiver --policies $products --default $product"
old_rule="$user ALL=(root) NOPASSWD: $receiver $policy"
rule="$user ALL=(root) NOPASSWD: $receiver --policies $products --default $product"
keep="Defaults!$receiver env_keep += \"SSH_ORIGINAL_COMMAND\""

for file in "$receiver" "$adapter" "$policy" "$custody_config" "$ssh_config" "$sudo_policy"; do
    [ -f "$file" ] && [ ! -L "$file" ] && [ "$(stat -c %u -- "$file")" = 0 ] ||
        fail "Expected an administrator-owned file at $file."
done
[ ! -e "$products" ] && [ ! -L "$products" ] || fail "Review the existing $products."
getent passwd "$user" >/dev/null || fail "Account $user is not enrolled."
printf '%s  %s\n' "$receiver_sha" "$receiver" | sha256sum --check --status ||
    fail 'Install the dispatcher receiver with replace-fleet-receiver.sh first.'
[ "$(cat -- "$sudo_policy")" = "$old_rule" ] || fail "Review the existing $sudo_policy."
[ "$(grep -c -Fx "    ForceCommand $old_forced" "$ssh_config")" = 1 ] ||
    fail "Review the existing $ssh_config."
systemctl is-active --quiet sshd
owner=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["owner"])' "$custody_config")
[[ $owner =~ ^[a-z_][a-z0-9_-]*$ ]] || fail 'Invalid custodian owner.'

private=$(mktemp -d /run/djinn-redirect.XXXXXXXX)
cp -p -- "$sudo_policy" "$private/sudo.before"
cp -p -- "$ssh_config" "$private/ssh.before"
changed=false
reload_attempted=false
cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ] && $changed; then
        install -o root -g root -m 0440 -- "$private/sudo.before" "$sudo_policy" || true
        install -o root -g root -m 0644 -- "$private/ssh.before" "$ssh_config" || true
        if command -v restorecon >/dev/null; then restorecon "$sudo_policy" "$ssh_config" || true; fi
        rm -f -- "$products/$product.json"
        rmdir -- "$products" 2>/dev/null || true
        if $reload_attempted; then systemctl reload sshd || true; fi
        printf 'Restored the previous update command.\n' >&2
    fi
    rm -rf -- "$private"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd "$private"
sshd -T -C "user=$owner,host=localhost,addr=127.0.0.1" > owner-ssh.before
"$adapter" running-version

changed=true
install -d -o root -g root -m 0755 -- "$products"
ln -s -- ../djinn.json "$products/$product.json"
[ "$(readlink -f -- "$products/$product.json")" = "$policy" ] || fail 'The product link does not reach the policy.'

# Both commands are allowed while sshd switches, then only the dispatcher.
printf '%s\n%s\n%s\n' "$keep" "$old_rule" "$rule" > sudo-both
printf '%s\n%s\n' "$keep" "$rule" > sudo-after
for file in sudo-both sudo-after; do visudo -cf "$file" >/dev/null; done
install -o root -g root -m 0440 -- sudo-both "$sudo_policy"
visudo -c >/dev/null

sed "s#^    ForceCommand $old_forced\$#    ForceCommand $forced#" ssh.before > ssh-after
[ "$(grep -c -Fx "    ForceCommand $forced" ssh-after)" = 1 ] || fail 'Could not rewrite the update command.'
install -o root -g root -m 0644 -- ssh-after "$ssh_config"
if command -v restorecon >/dev/null; then restorecon "$sudo_policy" "$ssh_config"; fi
sshd -t
sshd -T -C "user=$owner,host=localhost,addr=127.0.0.1" | cmp - owner-ssh.before
sshd -T -C "user=$user,host=localhost,addr=127.0.0.1" > update-ssh
grep -Fxi "forcecommand $forced" update-ssh
grep -Fxi 'disableforwarding yes' update-ssh
reload_attempted=true
systemctl reload sshd

install -o root -g root -m 0440 -- sudo-after "$sudo_policy"
if command -v restorecon >/dev/null; then restorecon "$sudo_policy"; fi
visudo -c >/dev/null
sudo -l -U "$user" | grep -F -- "$receiver --policies $products --default $product"
printf 'Moved %s to the Luggage dispatcher; product %s is the default.\n' "$user" "$product"
